package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/crypt0rr/tailstate/internal/model"
	"github.com/crypt0rr/tailstate/internal/notify"
	"github.com/crypt0rr/tailstate/internal/textutil"
)

// ListHistory returns explainable event batches in descending order. History
// query orchestration lives in this file so the persistence and reconciliation
// code can evolve independently from the audit presentation path. History
// reads use the read-only pool and never wait behind a write transaction.
func (s *Store) ListHistory(ctx context.Context, filter HistoryFilter) (HistoryPage, error) {
	return s.listHistory(ctx, filter, s.StorageLimits().HistoryPageBytes, false)
}

func (s *Store) listHistory(ctx context.Context, filter HistoryFilter, byteLimit int64, includeLedgerPayload bool) (HistoryPage, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	// A newer-page request reads upwards from its cursor so the batches
	// nearest the current page are loaded (and budgeted) first; the result is
	// reversed below so every page is displayed newest first.
	ascending := filter.Cursor <= 0 && filter.After > 0
	where, args := historyBatchConditions(filter)
	order := "DESC"
	if filter.Cursor > 0 {
		where = append(where, "b.id < ?")
		args = append(args, filter.Cursor)
	} else if ascending {
		where = append(where, "b.id > ?")
		args = append(args, filter.After)
		order = "ASC"
	}
	args = append(args, limit+1)
	rows, err := s.readDB().QueryContext(ctx, `SELECT b.id,b.generation,b.observed_at,b.change_count,COALESCE(b.trigger_id,0),b.attribution_status
		FROM event_batches b WHERE `+strings.Join(where, " AND ")+` ORDER BY b.id `+order+` LIMIT ?`, args...)
	if err != nil {
		return HistoryPage{}, err
	}
	defer rows.Close()
	page := HistoryPage{Batches: make([]HistoryBatch, 0, limit), ByteLimit: byteLimit}
	candidates := make([]HistoryBatch, 0, limit+1)
	for rows.Next() {
		var batch HistoryBatch
		var observed string
		if err := rows.Scan(&batch.ID, &batch.Generation, &observed, &batch.ChangeCount, &batch.TriggerID, &batch.AttributionStatus); err != nil {
			return HistoryPage{}, err
		}
		batch.ObservedAt, err = time.Parse(time.RFC3339Nano, observed)
		if err != nil {
			return HistoryPage{}, fmt.Errorf("parse history batch timestamp: %w", err)
		}
		candidates = append(candidates, batch)
	}
	if err := rows.Err(); err != nil {
		return HistoryPage{}, err
	}
	if err := rows.Close(); err != nil {
		return HistoryPage{}, err
	}
	hasMoreByCount := len(candidates) > limit
	if hasMoreByCount {
		candidates = candidates[:limit]
	}
	loadedBatches := make([]HistoryBatch, 0, len(candidates))
	// accounted lists, in read order, the batches this page loads or names as
	// skipped. The cursors continue on either side of them.
	accounted := make([]int64, 0, len(candidates))
	stopped := false
	for _, batch := range candidates {
		estimate, estimateErr := s.historyBatchByteEstimate(ctx, batch.ID, filter, includeLedgerPayload)
		if estimateErr != nil {
			return HistoryPage{}, estimateErr
		}
		if byteLimit > 0 && estimate > byteLimit-page.BytesRead {
			page.Truncated = true
			// An evidence export ends its part here instead of skipping an
			// oversized batch, because a signed part must not leave out a
			// matching batch.
			if estimate <= byteLimit || (includeLedgerPayload && len(loadedBatches) > 0) {
				page.TruncationReason = "history page byte budget reached"
				stopped = true
				break
			}
			// The batch is larger than the whole budget, so no page can hold
			// it. Name it and carry on; a cursor that waits for it would
			// select it again forever.
			page.TruncationReason = "a batch is larger than the history page byte budget"
			page.SkippedBatches = append(page.SkippedBatches, batch.ID)
			accounted = append(accounted, batch.ID)
			if includeLedgerPayload {
				// The export refuses this batch by name and needs nothing else.
				break
			}
			continue
		}
		loaded, err := s.loadHistoryBatch(ctx, batch, filter, includeLedgerPayload)
		if err != nil {
			return HistoryPage{}, err
		}
		if len(loaded.Events) > 0 {
			if filter.Collector != "" || filter.EventType != "" || filter.ResourceID != "" || filter.Severity != "" {
				loaded.ChangeCount = len(loaded.Events)
			}
			loadedBatches = append(loadedBatches, loaded)
			accounted = append(accounted, loaded.ID)
			page.BytesRead += estimate
		}
	}
	page.Batches = loadedBatches
	hasMore := hasMoreByCount || stopped
	// Continue behind the last batch this page accounts for. When every
	// examined batch was empty by the time it was loaded, because its events
	// were removed after selection, continue behind the last examined batch so
	// the next request still advances; a zero cursor would loop.
	var continuation int64
	if len(accounted) > 0 {
		continuation = accounted[len(accounted)-1]
	} else if len(candidates) > 0 {
		continuation = candidates[len(candidates)-1].ID
	}
	if ascending {
		page.HasPrev = hasMore
		if hasMore {
			page.PrevCursor = continuation
		}
		slices.Reverse(page.Batches)
		slices.Reverse(page.SkippedBatches)
		oldest := filter.After + 1
		if len(accounted) > 0 {
			oldest = accounted[0]
		}
		if page.HasNext, err = s.historyHasBatch(ctx, filter, false, oldest); err != nil {
			return HistoryPage{}, err
		}
		if page.HasNext {
			page.NextCursor = oldest
		}
	} else {
		page.HasNext = hasMore
		if hasMore {
			page.NextCursor = continuation
		}
		if filter.Cursor > 0 {
			newest := filter.Cursor - 1
			if len(accounted) > 0 {
				newest = accounted[0]
			}
			if page.HasPrev, err = s.historyHasBatch(ctx, filter, true, newest); err != nil {
				return HistoryPage{}, err
			}
			if page.HasPrev {
				page.PrevCursor = newest
			}
		}
	}
	if page.Truncated {
		s.counters.historyTruncations.Add(1)
	}
	return page, nil
}

// historyBatchConditions returns the batch-level WHERE terms shared by page
// reads and the adjacent-page probes. Cursor terms are added by the caller.
func historyBatchConditions(filter HistoryFilter) ([]string, []any) {
	where := []string{"1=1"}
	args := make([]any, 0, 6)
	if filter.BatchID > 0 {
		where = append(where, "b.id = ?")
		args = append(args, filter.BatchID)
	}
	if !filter.From.IsZero() {
		where = append(where, "b.observed_at >= ?")
		args = append(args, observationBound(filter.From))
	}
	if !filter.Until.IsZero() {
		where = append(where, "b.observed_at < ?")
		args = append(args, observationBound(filter.Until))
	}
	// The event terms share one EXISTS so that a batch qualifies only when a
	// single event satisfies every filter, which is what loadHistoryBatch loads.
	// Separate EXISTS clauses would let different events match different
	// filters, listing a batch that has nothing to show.
	if terms, termArgs := historyEventTerms(filter, "e."); len(terms) > 0 {
		where = append(where, "EXISTS (SELECT 1 FROM events e WHERE e.batch_id=b.id AND "+strings.Join(terms, " AND ")+")")
		args = append(args, termArgs...)
	}
	return where, args
}

// historyEventTerms returns the event-level filter terms. Batch selection, the
// byte estimate, and the loaded events all use these terms so they agree on
// which events a filter selects. prefix qualifies the columns: "e." inside the
// batch EXISTS subquery and "" against the events table.
func historyEventTerms(filter HistoryFilter, prefix string) ([]string, []any) {
	var where []string
	var args []any
	if filter.Collector != "" {
		where = append(where, prefix+"collector=?")
		args = append(args, filter.Collector)
	}
	if filter.EventType != "" {
		where = append(where, prefix+"event_type=?")
		args = append(args, filter.EventType)
	}
	if filter.ResourceID != "" {
		where = append(where, "("+prefix+"resource_id LIKE ? ESCAPE '\\' OR "+prefix+"name LIKE ? ESCAPE '\\')")
		term := "%" + escapeLike(filter.ResourceID) + "%"
		args = append(args, term, term)
	}
	if filter.Severity != "" {
		where = append(where, prefix+"severity=?")
		args = append(args, filter.Severity)
	}
	return where, args
}

// historyHasBatch reports whether a batch matching filter exists with an ID
// above (newer) or below id. It drives the older/newer page links.
func (s *Store) historyHasBatch(ctx context.Context, filter HistoryFilter, newer bool, id int64) (bool, error) {
	where, args := historyBatchConditions(filter)
	if newer {
		where = append(where, "b.id > ?")
	} else {
		where = append(where, "b.id < ?")
	}
	args = append(args, id)
	var exists int
	if err := s.readDB().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM event_batches b WHERE `+strings.Join(where, " AND ")+`)`, args...).Scan(&exists); err != nil {
		return false, err
	}
	return exists == 1, nil
}

// historyBatchByteEstimate reads only SQLite length metadata before loading a
// batch. Stored snapshots and event values are already bounded at write time,
// so this keeps normal history reads within a predictable aggregate budget
// without pulling an unbounded provider body into memory first.
func (s *Store) historyBatchByteEstimate(ctx context.Context, batchID int64, filter HistoryFilter, includeLedgerPayload bool) (int64, error) {
	eventWhere := []string{"batch_id=?"}
	eventArgs := []any{batchID}
	terms, termArgs := historyEventTerms(filter, "")
	eventWhere = append(eventWhere, terms...)
	eventArgs = append(eventArgs, termArgs...)
	var eventBytes int64
	if err := s.readDB().QueryRowContext(ctx, `SELECT COALESCE(SUM(
		length(COALESCE(changes_json,'')) + length(COALESCE(before_json,'')) + length(COALESCE(after_json,'')) +
		length(collector) + length(event_type) + length(resource_id) + length(name) + length(attribution) + 128),0)
		FROM events WHERE `+strings.Join(eventWhere, " AND "), eventArgs...).Scan(&eventBytes); err != nil {
		return 0, err
	}
	var deliveryBytes int64
	if err := s.readDB().QueryRowContext(ctx, `SELECT COALESCE(SUM(length(COALESCE(o.last_error,'')) + length(COALESCE(o.status,'')) + length(COALESCE(d.name,'')) + 128),0)
		FROM outbox o LEFT JOIN notification_destinations d ON d.id=o.destination_id WHERE o.batch_id=?`, batchID).Scan(&deliveryBytes); err != nil {
		return 0, err
	}
	var ledgerBytes int64
	if includeLedgerPayload {
		// The signed payload contains every event in the batch, not only the
		// events selected by the display filter. Include conservative framing
		// and base64/marshal overhead before loading it so the export budget
		// cannot be bypassed by a narrow filter.
		if err := s.readDB().QueryRowContext(ctx, `SELECT COALESCE(SUM(
			length(COALESCE(changes_json,'')) + length(COALESCE(before_json,'')) + length(COALESCE(after_json,'')) +
			length(collector) + length(event_type) + length(resource_id) + length(name) + length(attribution) + 256),0)
			FROM events WHERE batch_id=?`, batchID).Scan(&ledgerBytes); err != nil {
			return 0, err
		}
		// LedgerPayload is base64 encoded in evidence exports. Add a
		// conservative factor for that encoding and the surrounding JSON.
		ledgerBytes = ledgerBytes*2 + 2048
	}
	// Include fixed batch/ledger metadata and a small allowance for JSON
	// indentation used by the authenticated history renderer.
	estimate := eventBytes + deliveryBytes + ledgerBytes + 1024
	return estimate, nil
}

func (s *Store) loadHistoryBatch(ctx context.Context, batch HistoryBatch, filter HistoryFilter, includeLedgerPayload bool) (HistoryBatch, error) {
	triggerRows, err := s.readDB().QueryContext(ctx, "SELECT trigger_id FROM event_batch_triggers WHERE batch_id=? ORDER BY trigger_id", batch.ID)
	if err != nil {
		return HistoryBatch{}, err
	}
	for triggerRows.Next() {
		var triggerID int64
		if err := triggerRows.Scan(&triggerID); err != nil {
			triggerRows.Close()
			return HistoryBatch{}, err
		}
		if triggerID > 0 {
			batch.TriggerIDs = append(batch.TriggerIDs, triggerID)
		}
	}
	if err := triggerRows.Err(); err != nil {
		triggerRows.Close()
		return HistoryBatch{}, err
	}
	if err := triggerRows.Close(); err != nil {
		return HistoryBatch{}, err
	}
	if len(batch.TriggerIDs) == 0 && batch.TriggerID > 0 {
		batch.TriggerIDs = []int64{batch.TriggerID}
	}
	if err := s.readDB().QueryRowContext(ctx, "SELECT sequence,prev_hash,entry_hash,signature,key_id FROM evidence_ledger WHERE batch_id=?", batch.ID).Scan(&batch.LedgerSequence, &batch.LedgerPrevHash, &batch.LedgerHash, &batch.LedgerSignature, &batch.LedgerKeyID); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return HistoryBatch{}, err
	}
	if includeLedgerPayload && batch.LedgerSequence > 0 {
		payload, _, payloadErr := evidenceLedgerPayload(ctx, s.db, batch.ID)
		if payloadErr != nil {
			return HistoryBatch{}, fmt.Errorf("load evidence ledger payload: %w", payloadErr)
		}
		batch.ledgerPayload = payload
	}
	eventWhere := []string{"batch_id=?"}
	eventArgs := []any{batch.ID}
	terms, termArgs := historyEventTerms(filter, "")
	eventWhere = append(eventWhere, terms...)
	eventArgs = append(eventArgs, termArgs...)
	rows, err := s.readDB().QueryContext(ctx, `SELECT id,batch_id,generation,observed_at,collector,event_type,resource_id,name,changes_json,before_json,after_json,before_hash,after_hash,before_bytes,after_bytes,before_truncated,after_truncated,severity,muted,attribution
		FROM events WHERE `+strings.Join(eventWhere, " AND ")+` ORDER BY id`, eventArgs...)
	if err != nil {
		return HistoryBatch{}, err
	}
	defer rows.Close()
	batch.Events = make([]HistoryEvent, 0, batch.ChangeCount)
	for rows.Next() {
		var event HistoryEvent
		var observed string
		var fieldsRaw, beforeRaw, afterRaw []byte
		var beforeTruncated, afterTruncated, muted int
		var attribution string
		if err := rows.Scan(&event.ID, &event.BatchID, &event.Generation, &observed, &event.Collector, &event.EventType, &event.ResourceID, &event.Name, &fieldsRaw, &beforeRaw, &afterRaw, &event.BeforeHash, &event.AfterHash, &event.BeforeBytes, &event.AfterBytes, &beforeTruncated, &afterTruncated, &event.Severity, &muted, &attribution); err != nil {
			return HistoryBatch{}, err
		}
		event.Muted = muted == 1
		if decoded, ok := model.UnmarshalAttribution(attribution); ok {
			event.Attribution = &decoded
		}
		event.ChangedBy = ChangedBy(event.Attribution, batch.AttributionStatus)
		event.BeforeTruncated = beforeTruncated == 1
		event.AfterTruncated = afterTruncated == 1
		// A marker describes the original value, so it always wins over the
		// row's own columns. When the previous snapshot was already a marker,
		// those columns describe the marker, and an evidence pack that repeats
		// them does not verify.
		if marker, ok := parseTruncationMarker(beforeRaw); ok {
			event.BeforeTruncated = true
			event.BeforeHash = marker.TailState.SHA256
			event.BeforeBytes = marker.TailState.Bytes
		}
		if marker, ok := parseTruncationMarker(afterRaw); ok {
			event.AfterTruncated = true
			event.AfterHash = marker.TailState.SHA256
			event.AfterBytes = marker.TailState.Bytes
		}
		if event.BeforeBytes == 0 && len(beforeRaw) > 0 {
			event.BeforeBytes = int64(len(beforeRaw))
		}
		if event.AfterBytes == 0 && len(afterRaw) > 0 {
			event.AfterBytes = int64(len(afterRaw))
		}
		if event.BeforeHash == "" && len(beforeRaw) > 0 && !event.BeforeTruncated {
			event.BeforeHash = valueHash(beforeRaw)
		}
		if event.AfterHash == "" && len(afterRaw) > 0 && !event.AfterTruncated {
			event.AfterHash = valueHash(afterRaw)
		}
		event.ObservedAt, err = time.Parse(time.RFC3339Nano, observed)
		if err != nil {
			return HistoryBatch{}, fmt.Errorf("parse history event timestamp: %w", err)
		}
		var fields []model.FieldChange
		if err := json.Unmarshal(fieldsRaw, &fields); err != nil && len(fieldsRaw) > 0 {
			var persisted persistedFields
			if envelopeErr := json.Unmarshal(fieldsRaw, &persisted); envelopeErr != nil {
				return HistoryBatch{}, fmt.Errorf("decode history fields: %w", err)
			}
			fields = persisted.Fields
			event.FieldsTruncated = persisted.FieldsTruncated
			event.TotalFields = persisted.TotalFields
		}
		if event.TotalFields == 0 {
			event.TotalFields = len(fields)
		}
		event.Fields = formatHistoryFields(fields)
		event.BeforeJSON = prettyJSON(beforeRaw)
		event.AfterJSON = prettyJSON(afterRaw)
		batch.Events = append(batch.Events, event)
	}
	if err := rows.Err(); err != nil {
		return HistoryBatch{}, err
	}
	if err := rows.Close(); err != nil {
		return HistoryBatch{}, err
	}
	rows, err = s.readDB().QueryContext(ctx, `SELECT o.id,o.destination_id,COALESCE(d.name,'Removed destination'),o.status,o.attempts,o.last_error,o.next_attempt,COALESCE(o.delivered_at,'')
		FROM outbox o LEFT JOIN notification_destinations d ON d.id=o.destination_id
		WHERE o.batch_id=? ORDER BY o.id`, batch.ID)
	if err != nil {
		return HistoryBatch{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var delivery HistoryDelivery
		var nextAttempt, deliveredAt string
		if err := rows.Scan(&delivery.ID, &delivery.DestinationID, &delivery.Destination, &delivery.Status, &delivery.Attempts, &delivery.LastError, &nextAttempt, &deliveredAt); err != nil {
			return HistoryBatch{}, err
		}
		if strings.TrimSpace(delivery.LastError) != "" {
			delivery.LastError = notify.SafeDeliveryMessage(delivery.LastError)
		}
		delivery.NextAttempt, err = parseOptionalTimeStrict(nextAttempt)
		if err != nil {
			return HistoryBatch{}, fmt.Errorf("parse notification next attempt: %w", err)
		}
		delivery.DeliveredAt, err = parseOptionalTimeStrict(deliveredAt)
		if err != nil {
			return HistoryBatch{}, fmt.Errorf("parse notification delivered timestamp: %w", err)
		}
		batch.Deliveries = append(batch.Deliveries, delivery)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return HistoryBatch{}, err
	}
	if err := rows.Close(); err != nil {
		return HistoryBatch{}, err
	}
	return batch, nil
}

func escapeLike(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `%`, `\%`)
	return strings.ReplaceAll(value, `_`, `\_`)
}

func formatHistoryFields(fields []model.FieldChange) []HistoryFieldChange {
	out := make([]HistoryFieldChange, 0, len(fields))
	for _, field := range fields {
		formatted := HistoryFieldChange{
			Field:  field.Field,
			HasOld: field.OldPresent || field.Old != nil,
			HasNew: field.NewPresent || field.New != nil,
		}
		if formatted.HasOld {
			if field.OldPresent && field.Old == nil {
				formatted.Old = "null"
			} else {
				formatted.Old = prettyValue(field.Old)
			}
		}
		if formatted.HasNew {
			if field.NewPresent && field.New == nil {
				formatted.New = "null"
			} else {
				formatted.New = prettyValue(field.New)
			}
		}
		out = append(out, formatted)
	}
	return out
}

func prettyJSON(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return string(raw)
	}
	return prettyValue(value)
}

func prettyValue(value any) string {
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(encoded)
}

func parseOptionalTimeStrict(value string) (*time.Time, error) {
	if value == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func truncate(value string, n int) string {
	return textutil.Truncate(value, n)
}

// decodeStoredFields reads a persisted field list in either the legacy bare
// array form or the envelope that records field truncation.
func decodeStoredFields(raw []byte) ([]model.FieldChange, bool, int, error) {
	if len(raw) == 0 {
		return nil, false, 0, nil
	}
	var fields []model.FieldChange
	if err := json.Unmarshal(raw, &fields); err == nil {
		return fields, false, 0, nil
	} else {
		var persisted persistedFields
		if envelopeErr := json.Unmarshal(raw, &persisted); envelopeErr != nil {
			return nil, false, 0, err
		}
		return persisted.Fields, persisted.FieldsTruncated, persisted.TotalFields, nil
	}
}

// classifyStoredEvent applies the built-in severity table to a persisted
// event. Undecodable field data is classified without fields (medium for a
// changed device) rather than failing the read.
func classifyStoredEvent(collector, kind string, changes []byte) model.Severity {
	fields, truncated, total, _ := decodeStoredFields(changes)
	return model.Classify(model.Change{Kind: kind, Collector: collector, Fields: fields, FieldsTruncated: truncated, TotalFields: total})
}
