package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/crypt0rr/tailstate/internal/model"
	"github.com/crypt0rr/tailstate/internal/notify"
)

type recordedChange struct {
	Change model.Change
	Before storedValue
	After  storedValue
}

type canonicalResource struct {
	raw  []byte
	hash string
}

type truncationLog struct {
	collector string
	resource  string
	valueHash string
	observed  int64
	limit     int64
	reason    string
}

type persistedFields struct {
	Fields          []model.FieldChange `json:"fields"`
	FieldsTruncated bool                `json:"fields_truncated,omitempty"`
	TotalFields     int                 `json:"total_fields,omitempty"`
}

const (
	// A previously baselined collector must not be demoted to a six-hour
	// unsupported window on one transient 403/404. Require a second
	// consecutive response before changing its capability state, while still
	// demoting collectors that have never produced a baseline immediately.
	unsupportedConfirmationMessage = "unsupported response pending confirmation"
	unsupportedRetryInterval       = 5 * time.Minute
	unsupportedDemotionInterval    = 6 * time.Hour
	// healthUnsupported and healthMassRemoval are the bounded health reasons
	// of the transitions ApplyBatch decides: a baselined collector confirmed
	// unsupported, and an engaged mass-removal guard.
	healthUnsupported  = "unsupported"
	healthMassRemoval  = "possible mass removal"
	removalGuardPrefix = "possible mass removal guarded"
	// unhealthyThreshold is the number of consecutive failures after which a
	// collector is reported as unhealthy.
	unhealthyThreshold = 3
	// removalGuardMetaPrefix prefixes the meta key that records, per
	// collector, the last successful poll before a mass-removal guard
	// engaged. The guard delays removals by up to two polls, so removals
	// confirmed after it releases are attributed from that time.
	removalGuardMetaPrefix = "removal_guard_since:"
	// usersSharedScopeMeta records the generation whose users snapshot was
	// collected with users?type=all. Older versions requested only members,
	// so the first type=all poll of an existing users baseline would otherwise
	// report every pre-existing shared (external) user as newly created.
	usersSharedScopeMeta = "users_shared_scope_generation"
)

func (s *Store) ApplyBatchWithBatch(ctx context.Context, generation int64, results []model.Collected, digest notify.DigestFunc, triggerIDs ...int64) (ChangeBatchResult, error) {
	return s.ApplyBatchWithOptions(ctx, generation, results, digest, BatchOptions{}, triggerIDs...)
}

// ApplyBatchWithOptions applies collector results like ApplyBatchWithBatch
// and, when options.Attribute is set, attributes the recorded changes to the
// configuration audit log. The lookup runs before the write transaction and
// within options.Budget; its failure never fails the batch.
//
// The work runs in named phases: canonicalisation and attribution outside
// the write transaction, then, inside it, each collector's result
// (unsupported handling, snapshot upserts, missing-resource reconciliation,
// and collector state), the change batch with its events, digest, and
// ledger entry, the baseline transition, and the notices of the collectors
// whose health changed.
func (s *Store) ApplyBatchWithOptions(ctx context.Context, generation int64, results []model.Collected, digest notify.DigestFunc, options BatchOptions, triggerIDs ...int64) (batchResult ChangeBatchResult, err error) {
	defer func() { err = storageWriteError(err) }()
	triggerIDs = uniquePositiveIDs(triggerIDs)
	// Canonicalise every resource before opening the write transaction. The
	// store uses a single SQLite connection, so CPU-bound normalisation inside
	// the transaction would delay health checks, metrics, and webhook intake.
	canonical, err := canonicalizeResults(results)
	if err != nil {
		return ChangeBatchResult{}, err
	}
	// Attribution needs the network, so it happens before the single writer
	// is taken and only within its budget.
	lookup, bounds := s.lookupAttribution(ctx, generation, results, canonical, options, time.Now().UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ChangeBatchResult{}, err
	}
	defer tx.Rollback()
	var activeGeneration int64
	if err := tx.QueryRowContext(ctx, "SELECT generation FROM settings WHERE id=1").Scan(&activeGeneration); err != nil {
		return ChangeBatchResult{}, err
	}
	if activeGeneration != generation {
		return ChangeBatchResult{}, nil
	}
	now := time.Now().UTC()
	notifiable, err := destinationEnabledTx(ctx, tx)
	if err != nil {
		return ChangeBatchResult{}, err
	}
	apply := &batchApply{ctx: ctx, tx: tx, generation: generation, now: now, notifiable: notifiable, observedAt: formatTimestamp(now), limits: s.StorageLimits(), fetched: make(map[string]time.Time, len(results))}
	for resultIndex, result := range results {
		if result.Error != nil {
			continue
		}
		apply.fetched[result.Collector] = apply.fetchedAt(result)
		if result.Unsupported {
			if err := apply.unsupportedCollector(result); err != nil {
				return ChangeBatchResult{}, err
			}
			continue
		}
		if err := apply.collector(result, canonical[resultIndex]); err != nil {
			return ChangeBatchResult{}, err
		}
	}
	result, err := s.recordChangeBatch(apply, results, digest, lookup, bounds, triggerIDs)
	if err != nil {
		return ChangeBatchResult{}, err
	}
	if err := apply.markBaselineReady(); err != nil {
		return ChangeBatchResult{}, err
	}
	if err := apply.queueHealthNotices(options.Messages); err != nil {
		return ChangeBatchResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return ChangeBatchResult{}, err
	}
	s.publishTruncations(apply)
	return result, nil
}

// canonicalizeResults returns the canonical form of every resource of every
// usable result, indexed like results and their resources.
func canonicalizeResults(results []model.Collected) ([][]canonicalResource, error) {
	canonical := make([][]canonicalResource, len(results))
	for i, result := range results {
		if result.Error != nil || result.Unsupported {
			continue
		}
		canonical[i] = make([]canonicalResource, len(result.Resources))
		for j, resource := range result.Resources {
			raw, hash, err := model.CanonicalFor(result.Collector, resource.Data)
			if err != nil {
				return nil, err
			}
			canonical[i][j] = canonicalResource{raw: raw, hash: hash}
		}
	}
	return canonical, nil
}

// batchApply is the state of one ApplyBatch write transaction: the changes
// recorded so far and the storage truncations to report after commit.
type batchApply struct {
	ctx        context.Context
	tx         *sql.Tx
	generation int64
	now        time.Time
	observedAt string
	limits     StorageLimits
	// notifiable reports whether any destination is enabled. A collector is
	// marked as reported unhealthy only when somebody can receive the notice.
	notifiable bool
	// fetched is each applied collector's fetch time (see fetchedAt).
	fetched map[string]time.Time

	changes     []model.Change
	recorded    []recordedChange
	truncations []truncationLog
	// unhealthy and recovered are the health transitions decided in the
	// batch, each queued as one grouped notice.
	unhealthy []notify.CollectorHealth
	recovered []string

	snapshotTruncations, eventTruncations, oversizedWrites uint64
}

// fetchedAt is when a result was fetched. It bounds the attribution of the
// result's changes and is recorded as the collector's last success; the
// apply time stands in for a result without a usable fetch time.
func (a *batchApply) fetchedAt(result model.Collected) time.Time {
	if result.ObservedAt.IsZero() || result.ObservedAt.After(a.now) {
		return a.now
	}
	return result.ObservedAt.UTC()
}

func (a *batchApply) record(change model.Change, before, after storedValue) {
	a.changes = append(a.changes, change)
	a.recorded = append(a.recorded, recordedChange{Change: change, Before: before, After: after})
}

func (a *batchApply) noteTruncation(collector, resource string, value storedValue, limit int64, snapshot bool) {
	if !value.truncated {
		return
	}
	if snapshot {
		a.snapshotTruncations++
	} else {
		a.eventTruncations++
	}
	if value.rejected {
		a.oversizedWrites++
	}
	a.truncations = append(a.truncations, truncationLog{collector: collector, resource: resource, valueHash: value.hash, observed: value.bytes, limit: limit, reason: value.reason})
}

// unsupportedCollector records an unsupported response. A baselined
// collector is demoted only on the second consecutive response, and that
// demotion is a health transition: change detection for an established
// baseline has stopped, so it is notified once (and its later recovery
// too). While no destination is enabled the notice stays pending, and the
// first later unsupported response that finds one reports it. A collector
// that never had a baseline is a plan-capability state and is demoted
// silently.
func (a *batchApply) unsupportedCollector(result model.Collected) error {
	ctx, tx := a.ctx, a.tx
	var supported, baseline, notified int
	var lastError string
	stateErr := tx.QueryRowContext(ctx, "SELECT supported,baseline,last_error,unhealthy_notified FROM collector_state WHERE generation=? AND collector=?", a.generation, result.Collector).Scan(&supported, &baseline, &lastError, &notified)
	if stateErr != nil && !errors.Is(stateErr, sql.ErrNoRows) {
		return stateErr
	}
	if stateErr == nil && supported == 1 && baseline == 1 && lastError != unsupportedConfirmationMessage {
		next := formatTimestamp(a.now.Add(unsupportedRetryInterval))
		_, err := tx.ExecContext(ctx, `UPDATE collector_state
					SET supported=1,last_error=?,failure_count=1,next_poll=?,partial=0,partial_error_count=0
					WHERE generation=? AND collector=?`, unsupportedConfirmationMessage, next, a.generation, result.Collector)
		return err
	}
	next := formatTimestamp(a.now.Add(unsupportedDemotionInterval))
	reason := strings.TrimSpace(result.UnsupportedReason)
	if reason == "" {
		reason = "unsupported"
	}
	// Reaching here with a baseline means this response confirmed the pending
	// one, or rechecked a collector demoted while nobody could be notified. A
	// collector already reported unhealthy keeps that notice and recovers once.
	if stateErr == nil && baseline == 1 && notified == 0 && a.notifiable {
		notified = 1
		a.unhealthy = append(a.unhealthy, notify.CollectorHealth{Collector: result.Collector, Reason: healthUnsupported, Detail: demotionDetail(reason)})
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO collector_state(generation,collector,supported,baseline,last_error,next_poll,partial,unhealthy_notified) VALUES(?,?,0,0,?,?,0,?) ON CONFLICT(generation,collector) DO UPDATE SET supported=0,last_error=excluded.last_error,next_poll=excluded.next_poll,partial=0,unhealthy_notified=excluded.unhealthy_notified`, a.generation, result.Collector, reason, next, boolInt(notified == 1))
	return err
}

// demotionDetail explains a baselined collector confirmed unsupported, from
// its bounded unsupported label such as "unsupported (insufficient OAuth
// scope or plan: HTTP 403)".
func demotionDetail(reason string) string {
	cause := strings.TrimSuffix(strings.TrimPrefix(reason, "unsupported ("), ")")
	if cause == reason || cause == "" {
		cause = "HTTP 403/404"
	}
	return cause + " on two consecutive polls; changes are not detected until it answers again, rechecked every 6 hours"
}

// collector applies one supported result: it upserts the returned
// resources, reconciles the stored resources the response omitted, and
// records the collector's state.
func (a *batchApply) collector(result model.Collected, canonical []canonicalResource) error {
	var baseline, notified int
	stateErr := a.tx.QueryRowContext(a.ctx, "SELECT baseline,unhealthy_notified FROM collector_state WHERE generation=? AND collector=?", a.generation, result.Collector).Scan(&baseline, &notified)
	if stateErr != nil && !errors.Is(stateErr, sql.ErrNoRows) {
		return stateErr
	}
	if notified == 1 && !result.Partial {
		// A complete response clears the notified flag below.
		a.recovered = append(a.recovered, result.Collector)
	}
	absorbSharedUsers, err := a.sharedUsersAbsorption(result, baseline)
	if err != nil {
		return err
	}
	// Device details describe a device whose appearance and removal are
	// already reported by the devices collector. Their snapshots are still
	// created and deleted (after the same two-poll confirmation), but only
	// field changes are reported, so one device change is one event.
	silentLifecycle := result.Collector == "device_details"
	seen := make(map[string]struct{}, len(result.Resources))
	for resourceIndex, resource := range result.Resources {
		seen[resource.ID] = struct{}{}
		if err := a.upsertResource(result.Collector, resource, canonical[resourceIndex], baseline == 1, silentLifecycle, absorbSharedUsers); err != nil {
			return err
		}
	}
	guarded, missingCount, err := a.massRemovalGuard(result, seen)
	if err != nil {
		return err
	}
	fetched := formatTimestamp(a.fetched[result.Collector])
	if result.Partial {
		err = a.recordUnread(result.Collector, seen, fetched)
	} else {
		err = a.clearUnread(result.Collector)
	}
	if err != nil {
		return err
	}
	if !guarded {
		pending := false
		if !result.Partial && missingCount > 0 {
			if pending, err = a.reconcileMissing(result.Collector, seen, baseline == 1, silentLifecycle); err != nil {
				return err
			}
		}
		if !result.Partial && !pending {
			// Every resource a guard held back is now removed or back, so
			// its attribution start is no longer needed.
			if _, err := a.tx.ExecContext(a.ctx, "DELETE FROM meta WHERE key=?", removalGuardMetaPrefix+result.Collector); err != nil {
				return err
			}
		}
		return a.recordCollectorSuccess(result.Collector, fetched)
	}
	if result.Partial {
		return a.recordCollectorPartial(result, fetched)
	}
	return a.recordRemovalGuard(result.Collector, baseline, missingCount, len(seen), fetched)
}

// sharedUsersAbsorption reports whether newly visible shared users are
// absorbed silently on this poll. When an established users baseline
// predates shared-user collection, they are a baseline extension on this one
// poll. Members keep normal created events, and a shared user that appears
// on any later poll is reported as created.
func (a *batchApply) sharedUsersAbsorption(result model.Collected, baseline int) (bool, error) {
	if result.Collector != "users" {
		return false, nil
	}
	var scopeGeneration string
	scopeErr := a.tx.QueryRowContext(a.ctx, "SELECT value FROM meta WHERE key=?", usersSharedScopeMeta).Scan(&scopeGeneration)
	if scopeErr != nil && !errors.Is(scopeErr, sql.ErrNoRows) {
		return false, scopeErr
	}
	absorb := baseline == 1 && scopeGeneration != fmt.Sprint(a.generation)
	if _, err := a.tx.ExecContext(a.ctx, "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", usersSharedScopeMeta, fmt.Sprint(a.generation)); err != nil {
		return false, err
	}
	return absorb, nil
}

// upsertResource stores one returned resource, recording a created or
// changed event when the collector has a baseline. An unchanged resource
// whose stored row is already byte-identical is not rewritten.
func (a *batchApply) upsertResource(collector string, resource model.Resource, canonical canonicalResource, baselined, silentLifecycle, absorbSharedUsers bool) error {
	ctx, tx, generation := a.ctx, a.tx, a.generation
	raw, hash := canonical.raw, canonical.hash
	var oldRaw []byte
	var oldHash, oldType, oldName string
	var missing, oldBytes, oldTruncated int64
	err := tx.QueryRowContext(ctx, "SELECT canonical_json,content_hash,resource_type,name,missing_count,content_bytes,content_truncated FROM snapshots WHERE generation=? AND collector=? AND resource_id=?", generation, collector, resource.ID).Scan(&oldRaw, &oldHash, &oldType, &oldName, &missing, &oldBytes, &oldTruncated)
	// Keep the row exactly as stored: the re-normalisation below
	// replaces oldRaw/oldHash for diffing, but deciding whether the row
	// needs a rewrite must compare against what is on disk.
	storedRaw, storedHash := oldRaw, oldHash
	oldValue := existingStoredValue(oldRaw, oldHash, oldBytes, oldTruncated == 1)
	if err == nil && oldHash != hash {
		var previous any
		if !oldValue.truncated && json.Unmarshal(oldRaw, &previous) == nil {
			normalizedOldRaw, normalizedOldHash, normalizeErr := model.CanonicalFor(collector, previous)
			if normalizeErr != nil {
				return normalizeErr
			}
			oldRaw = normalizedOldRaw
			oldHash = normalizedOldHash
			oldValue = existingStoredValue(oldRaw, oldHash, int64(len(oldRaw)), false)
		}
	}
	storedSnapshot := boundedValue(raw, hash, a.limits.SnapshotBytes, a.limits.RejectBytes)
	a.noteTruncation(collector, resource.ID, storedSnapshot, a.limits.SnapshotBytes, true)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if baselined && !silentLifecycle && !(absorbSharedUsers && isSharedUser(resource)) {
			a.record(model.Change{Kind: "created", Collector: collector, ResourceID: resource.ID, Type: resource.Type, Name: resource.Name, Created: model.CreatedStateOf(collector, raw)}, storedValue{}, existingStoredValue(raw, hash, int64(len(raw)), false))
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO snapshots(generation,collector,resource_id,resource_type,name,canonical_json,content_hash,content_bytes,content_truncated,missing_count,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, generation, collector, resource.ID, resource.Type, resource.Name, storedSnapshot.raw, hash, storedSnapshot.bytes, boolInt(storedSnapshot.truncated), 0, formatTimestamp(a.now))
	case err != nil:
		return err
	case oldHash != hash:
		// A snapshot stored in a different upstream shape (for example
		// legacy DNS endpoints versus dns/configuration) is compared only
		// on the fields both shapes express: a shape change alone is
		// absorbed silently, a real change is still reported.
		var oldComparable, newComparable []byte
		transition := false
		if !oldValue.truncated {
			oldComparable, newComparable, transition = model.ShapeTransition(collector, oldRaw, raw)
		}
		if baselined && !(transition && bytes.Equal(oldComparable, newComparable)) {
			diff := model.DiffResult{}
			if transition {
				diff = model.DiffDetailedFor(collector, oldComparable, newComparable)
			} else if !oldValue.truncated {
				diff = model.DiffDetailedFor(collector, oldRaw, raw)
			}
			change := model.Change{Kind: "changed", Collector: collector, ResourceID: resource.ID, Type: resource.Type, Name: resource.Name, Fields: diff.Fields, FieldsTruncated: diff.FieldsTruncated, TotalFields: diff.TotalFields}
			if collector == "device_details" {
				// Severity and the digest describe a changed share by
				// its recipient, which the changed fields rarely name.
				change.Invites = model.DeviceInvites(oldRaw, raw)
			}
			a.record(change, oldValue, existingStoredValue(raw, hash, int64(len(raw)), false))
		}
		err = a.rewriteSnapshot(collector, resource, storedSnapshot, hash)
	case storedHash == hash && oldType == resource.Type && oldName == resource.Name && missing == 0 &&
		(oldTruncated == 1) == storedSnapshot.truncated && oldBytes == storedSnapshot.bytes && bytes.Equal(storedRaw, storedSnapshot.raw):
		// Unchanged resource: the stored row is already byte-identical to
		// what would be written, so skip the UPDATE. Rewriting every
		// snapshot on every poll produced megabytes of WAL traffic per
		// poll with no drift.
	default:
		err = a.rewriteSnapshot(collector, resource, storedSnapshot, hash)
	}
	return err
}

// rewriteSnapshot replaces a stored snapshot and clears its missing count.
func (a *batchApply) rewriteSnapshot(collector string, resource model.Resource, stored storedValue, hash string) error {
	_, err := a.tx.ExecContext(a.ctx, "UPDATE snapshots SET resource_type=?,name=?,canonical_json=?,content_hash=?,content_bytes=?,content_truncated=?,missing_count=0,updated_at=? WHERE generation=? AND collector=? AND resource_id=?", resource.Type, resource.Name, stored.raw, hash, stored.bytes, boolInt(stored.truncated), formatTimestamp(a.now), a.generation, collector, resource.ID)
	return err
}

// massRemovalGuard counts the stored resources a complete response omitted
// and decides whether to hold back their removal. A partial response is
// always guarded: omitted resources may simply not have been returned.
func (a *batchApply) massRemovalGuard(result model.Collected, seen map[string]struct{}) (guarded bool, missingCount int, err error) {
	if result.Partial {
		return true, 0, nil
	}
	// First inspect only identifiers and missing counters. Keeping raw
	// snapshot values out of this pass is important because a guarded
	// response must not retain one potentially large blob per omitted
	// resource just to decide whether removals are safe.
	confirmedMissing := true
	rows, err := a.tx.QueryContext(a.ctx, "SELECT resource_id,missing_count FROM snapshots WHERE generation=? AND collector=?", a.generation, result.Collector)
	if err != nil {
		return false, 0, err
	}
	for rows.Next() {
		var id string
		var missing int
		if scanErr := rows.Scan(&id, &missing); scanErr != nil {
			rows.Close()
			return false, 0, scanErr
		}
		if _, ok := seen[id]; !ok {
			missingCount++
			if missing == 0 {
				confirmedMissing = false
			}
		}
	}
	if rowsErr := rows.Err(); rowsErr != nil {
		rows.Close()
		return false, 0, rowsErr
	}
	if closeErr := rows.Close(); closeErr != nil {
		return false, 0, closeErr
	}
	// Treat a sudden majority disappearance as degraded data, but do not
	// suppress removals forever if the upstream keeps returning the same
	// shape. Two consecutive guarded responses are enough to establish
	// that the new population is stable; the following poll resumes the
	// normal two-poll removal confirmation path.
	if missingCount == 0 {
		confirmedMissing = false
	}
	suspicious := missingCount >= 3 && missingCount > len(seen)
	if !suspicious || confirmedMissing {
		return false, missingCount, nil
	}
	var previousFailures int
	var previousError string
	stateErr := a.tx.QueryRowContext(a.ctx, "SELECT failure_count,last_error FROM collector_state WHERE generation=? AND collector=?", a.generation, result.Collector).Scan(&previousFailures, &previousError)
	if stateErr != nil && !errors.Is(stateErr, sql.ErrNoRows) {
		return false, 0, stateErr
	}
	guarded = !strings.HasPrefix(previousError, removalGuardPrefix) || previousFailures < 2
	return guarded, missingCount, nil
}

// absentResource is a stored resource that a complete response omitted.
type absentResource struct {
	id, typ, name string
	raw           []byte
	hash          string
	bytes         int64
	truncated     bool
	missing       int
}

// reconcileMissing advances the missing count of every stored resource the
// response omitted and removes those missing on two consecutive polls,
// recording a removed event when the collector has a baseline. The full
// rows are loaded only after the guard decision, so a guarded response
// never retains raw values. pending reports whether an omitted resource is
// still waiting for its confirming poll.
func (a *batchApply) reconcileMissing(collector string, seen map[string]struct{}, baselined, silentLifecycle bool) (pending bool, err error) {
	ctx, tx, generation := a.ctx, a.tx, a.generation
	rows, err := tx.QueryContext(ctx, "SELECT resource_id,resource_type,name,canonical_json,content_hash,content_bytes,content_truncated,missing_count FROM snapshots WHERE generation=? AND collector=?", generation, collector)
	if err != nil {
		return false, err
	}
	var missingRows []absentResource
	for rows.Next() {
		var absent absentResource
		var truncated int
		if scanErr := rows.Scan(&absent.id, &absent.typ, &absent.name, &absent.raw, &absent.hash, &absent.bytes, &truncated, &absent.missing); scanErr != nil {
			rows.Close()
			return false, scanErr
		}
		absent.truncated = truncated == 1
		if _, ok := seen[absent.id]; !ok {
			missingRows = append(missingRows, absent)
		}
	}
	if rowsErr := rows.Err(); rowsErr != nil {
		rows.Close()
		return false, rowsErr
	}
	if closeErr := rows.Close(); closeErr != nil {
		return false, closeErr
	}
	for _, absent := range missingRows {
		if absent.missing+1 >= 2 {
			if baselined && !silentLifecycle {
				a.record(model.Change{Kind: "removed", Collector: collector, ResourceID: absent.id, Type: absent.typ, Name: absent.name}, existingStoredValue(absent.raw, absent.hash, absent.bytes, absent.truncated), storedValue{})
			}
			_, err = tx.ExecContext(ctx, "DELETE FROM snapshots WHERE generation=? AND collector=? AND resource_id=?", generation, collector, absent.id)
		} else {
			pending = true
			_, err = tx.ExecContext(ctx, "UPDATE snapshots SET missing_count=missing_count+1 WHERE generation=? AND collector=? AND resource_id=?", generation, collector, absent.id)
		}
		if err != nil {
			return false, err
		}
	}
	return pending, nil
}

// recordCollectorPartial keeps a partial response as a usable baseline for
// the resources returned. Existing snapshots of omitted resources are
// preserved, but one incomplete optional collector must not hold the whole
// installation in an un-baselined state forever.
func (a *batchApply) recordCollectorPartial(result model.Collected, fetched string) error {
	partialMessage := strings.TrimSpace(result.PartialError)
	if partialMessage == "" {
		partialMessage = "collector response was partial"
	}
	partialErrorCount := result.PartialErrorCount
	if partialErrorCount < 1 {
		partialErrorCount = 1
	}
	_, err := a.tx.ExecContext(a.ctx, `INSERT INTO collector_state(generation,collector,supported,baseline,last_success,last_error,failure_count,unhealthy_notified,partial,partial_error_count) VALUES(?,?,1,1,?,?,1,0,1,?) ON CONFLICT(generation,collector) DO UPDATE SET supported=1,baseline=MAX(collector_state.baseline,1),last_success=excluded.last_success,last_error=excluded.last_error,partial=1,partial_error_count=excluded.partial_error_count`, a.generation, result.Collector, fetched, partialMessage, partialErrorCount)
	return err
}

// recordRemovalGuard surfaces a guarded mass removal in collector health. A
// successful-looking empty or near-empty response is more likely an
// upstream degradation than a real mass removal, so the snapshots stay
// intact instead of producing a removal storm. The first guarded response
// of an episode queues one health notice and records the previous
// successful poll, from which the removals confirmed after the guard
// releases are attributed.
//
// The failure count drives the guard's release, so it counts only consecutive
// guarded responses: an episode starts at 1 whatever ordinary failures came
// before it, or a poll that failed for another reason would stand in for one
// of the two responses the guard has to hold back.
func (a *batchApply) recordRemovalGuard(collector string, baseline, missingCount, present int, fetched string) error {
	var previousError, previousSuccess string
	stateErr := a.tx.QueryRowContext(a.ctx, "SELECT last_error,COALESCE(last_success,'') FROM collector_state WHERE generation=? AND collector=?", a.generation, collector).Scan(&previousError, &previousSuccess)
	if stateErr != nil && !errors.Is(stateErr, sql.ErrNoRows) {
		return stateErr
	}
	continued := strings.HasPrefix(previousError, removalGuardPrefix)
	if !continued {
		a.unhealthy = append(a.unhealthy, notify.CollectorHealth{Collector: collector, Reason: healthMassRemoval, Detail: fmt.Sprintf("%d of %d resources missing from a complete response; removals are reported only if they stay missing", missingCount, missingCount+present)})
		if previousSuccess != "" {
			if _, err := a.tx.ExecContext(a.ctx, "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", removalGuardMetaPrefix+collector, fmt.Sprintf("%d %s", a.generation, previousSuccess)); err != nil {
				return err
			}
		}
	}
	_, err := a.tx.ExecContext(a.ctx, `INSERT INTO collector_state(generation,collector,supported,baseline,last_success,last_error,failure_count,unhealthy_notified,partial,partial_error_count) VALUES(?,?,1,?,?,?,1,0,0,0) ON CONFLICT(generation,collector) DO UPDATE SET supported=1,last_success=excluded.last_success,last_error=excluded.last_error,failure_count=CASE WHEN ? THEN collector_state.failure_count+1 ELSE 1 END,unhealthy_notified=0,partial=0,partial_error_count=0`, a.generation, collector, baseline, fetched, fmt.Sprintf("%s (%d missing, %d present)", removalGuardPrefix, missingCount, present), boolInt(continued))
	return err
}

// recordCollectorSuccess marks a fully applied collector healthy and
// baselined, with its fetch time as the last success.
func (a *batchApply) recordCollectorSuccess(collector, fetched string) error {
	_, err := a.tx.ExecContext(a.ctx, `INSERT INTO collector_state(generation,collector,supported,baseline,last_success,last_error,failure_count,unhealthy_notified,partial,partial_error_count) VALUES(?,?,1,1,?,'',0,0,0,0) ON CONFLICT(generation,collector) DO UPDATE SET supported=1,baseline=1,last_success=excluded.last_success,last_error='',failure_count=0,unhealthy_notified=0,partial=0,partial_error_count=0`, a.generation, collector, fetched)
	return err
}

// recordChangeBatch stores the recorded changes as one event batch with its
// trigger links and events, queues the digest, and appends the evidence
// ledger entry. A poll without changes stores nothing and returns the batch
// metadata only.
func (s *Store) recordChangeBatch(a *batchApply, results []model.Collected, digest notify.DigestFunc, lookup AttributionResult, bounds attributionBounds, triggerIDs []int64) (ChangeBatchResult, error) {
	ctx, tx, generation := a.ctx, a.tx, a.generation
	// Schema-change detection compares a field transition with the number of
	// resources each collector returned in this poll.
	resourceCounts := make(map[string]int, len(results))
	for _, result := range results {
		if result.Error == nil && !result.Unsupported {
			resourceCounts[result.Collector] = len(result.Resources)
		}
	}
	var triggerID int64
	if len(triggerIDs) > 0 && triggerIDs[0] > 0 {
		triggerID = triggerIDs[0]
	}
	result := ChangeBatchResult{ChangeBatch: ChangeBatch{Generation: generation, ObservedAt: a.now, TriggerID: triggerID, TriggerIDs: append([]int64(nil), triggerIDs...)}, Changes: a.changes}
	if len(a.recorded) == 0 {
		return result, nil
	}
	var triggerValue any
	if triggerID > 0 {
		triggerValue = triggerID
	}
	result.AttributionStatus = lookup.Status
	inserted, err := tx.ExecContext(ctx, "INSERT INTO event_batches(generation,observed_at,change_count,created_at,trigger_id,attribution_status) VALUES(?,?,?,?,?,?)", generation, a.observedAt, len(a.recorded), a.observedAt, triggerValue, lookup.Status)
	if err != nil {
		return ChangeBatchResult{}, err
	}
	batchID, err := inserted.LastInsertId()
	if err != nil {
		return ChangeBatchResult{}, err
	}
	result.ID, result.ChangeCount = batchID, len(a.recorded)
	for _, triggerID := range triggerIDs {
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO event_batch_triggers(batch_id,trigger_id) VALUES(?,?)", batchID, triggerID); err != nil {
			return ChangeBatchResult{}, err
		}
	}
	muteRules, err := listMuteRules(ctx, tx)
	if err != nil {
		return ChangeBatchResult{}, err
	}
	mutes := newMuteSet(muteRules)
	tags := a.tagSource(mutes)
	// The digest receives only unmuted changes, with muted fields removed
	// and severities computed on what is actually shown; History and the
	// ledger keep every change and field, flagged when muted.
	notifiable := make([]model.Change, 0, len(a.recorded))
	severities := make([]model.Severity, 0, len(a.recorded))
	mutedCount := 0
	for index, entry := range a.recorded {
		observed, fetched := a.fetched[entry.Change.Collector]
		if !fetched {
			observed = a.now
		}
		related, err := a.deviceIdentity(entry.Change, lookup)
		if err != nil {
			return ChangeBatchResult{}, err
		}
		attribution := attributeChange(entry, lookup, bounds, observed, related...)
		if attribution != nil {
			result.Attributed++
			result.Changes[index].Attribution = attribution
		}
		before, after, err := tags(entry)
		if err != nil {
			return ChangeBatchResult{}, err
		}
		muted, shown := mutes.evaluate(entry.Change, before, after)
		if muted {
			mutedCount++
		} else {
			shown.Attribution = attribution
			notifiable = append(notifiable, shown)
			severities = append(severities, model.Classify(shown))
		}
		if err := a.insertEvent(batchID, entry, attribution, muted); err != nil {
			return ChangeBatchResult{}, err
		}
	}
	input := notify.DigestInput{BatchID: batchID, ObservedAt: a.now, Changes: notifiable, MutedCount: mutedCount, ResourceCounts: resourceCounts, Attributed: attributionShown(lookup.Status), AttributionUnavailable: lookup.Status == AttributionUnavailable}
	if err := enqueueDigestTx(ctx, tx, digest, input, severities, a.observedAt); err != nil {
		return ChangeBatchResult{}, err
	}
	if err := s.appendEvidenceLedgerTx(ctx, tx, batchID); err != nil {
		return ChangeBatchResult{}, err
	}
	return result, nil
}

// deviceIdentity returns the devices snapshot of a device_details change
// when it can be attributed. Detail snapshots carry no id or nodeId of
// their own, so the device's snapshot lets audit entries that name the
// device by node ID match.
func (a *batchApply) deviceIdentity(change model.Change, lookup AttributionResult) ([][]byte, error) {
	if change.Collector != "device_details" || lookup.Status != AttributionComplete || len(lookup.Entries) == 0 {
		return nil, nil
	}
	raw, err := a.deviceSnapshot(change.ResourceID)
	if err != nil || raw == nil {
		return nil, err
	}
	return [][]byte{raw}, nil
}

// deviceSnapshot returns the stored devices snapshot of a device, or nil when
// there is none.
func (a *batchApply) deviceSnapshot(resourceID string) ([]byte, error) {
	var raw []byte
	err := a.tx.QueryRowContext(a.ctx, "SELECT canonical_json FROM snapshots WHERE generation=? AND collector='devices' AND resource_id=?", a.generation, resourceID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return raw, err
}

// tagSource returns a function that looks up the snapshots carrying the tags
// of a recorded change, before and after it, for the tag rules. They are the
// change's own snapshots, except for a device_details change: its snapshots
// hold no tags, so the device's are used. They are read here rather than taken
// from deviceIdentity, because muting must not depend on the audit log lookup.
//
// When the batch also changed the device itself, that change's snapshots are
// used, so a device that is being re-tagged counts as re-tagged for its
// details too. A device without a devices snapshot has no known tags, and its
// changes stay notified.
func (a *batchApply) tagSource(mutes muteSet) func(recordedChange) (before, after []byte, err error) {
	devices := map[string]recordedChange{}
	if len(mutes.tags) > 0 {
		for _, entry := range a.recorded {
			if entry.Change.Collector == "devices" {
				devices[entry.Change.ResourceID] = entry
			}
		}
	}
	return func(entry recordedChange) ([]byte, []byte, error) {
		if len(mutes.tags) == 0 || entry.Change.Collector != "device_details" {
			return entry.Before.raw, entry.After.raw, nil
		}
		if device, changed := devices[entry.Change.ResourceID]; changed {
			return device.Before.raw, device.After.raw, nil
		}
		raw, err := a.deviceSnapshot(entry.Change.ResourceID)
		return raw, raw, err
	}
}

// insertEvent stores one recorded change of batchID with its bounded
// before and after values, built-in severity, mute flag, and attribution.
func (a *batchApply) insertEvent(batchID int64, entry recordedChange, attribution *model.Attribution, muted bool) error {
	severity := model.Classify(entry.Change)
	var storedAttribution string
	if attribution != nil {
		storedAttribution = model.MarshalAttribution(*attribution)
	}
	fields, err := json.Marshal(persistedFields{Fields: entry.Change.Fields, FieldsTruncated: entry.Change.FieldsTruncated, TotalFields: entry.Change.TotalFields})
	if err != nil {
		return err
	}
	before := boundedValue(entry.Before.raw, entry.Before.hash, a.limits.EventValueBytes, a.limits.RejectBytes)
	after := boundedValue(entry.After.raw, entry.After.hash, a.limits.EventValueBytes, a.limits.RejectBytes)
	limit := effectiveValueLimit(a.limits.EventValueBytes, a.limits.RejectBytes)
	a.noteTruncation(entry.Change.Collector, entry.Change.ResourceID, before, limit, false)
	a.noteTruncation(entry.Change.Collector, entry.Change.ResourceID, after, limit, false)
	_, err = a.tx.ExecContext(a.ctx, `INSERT INTO events(batch_id,generation,observed_at,collector,event_type,resource_id,name,changes_json,before_json,after_json,before_hash,after_hash,before_bytes,after_bytes,before_truncated,after_truncated,severity,muted,attribution) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, batchID, a.generation, a.observedAt, entry.Change.Collector, entry.Change.Kind, entry.Change.ResourceID, entry.Change.Name, fields, nullableJSON(before.raw), nullableJSON(after.raw), before.hash, after.hash, before.bytes, after.bytes, boolInt(before.truncated), boolInt(after.truncated), string(severity), boolInt(muted), storedAttribution)
	return err
}

// markBaselineReady records the baseline time once every supported
// collector of the generation has a baseline.
func (a *batchApply) markBaselineReady() error {
	var remaining int
	if err := a.tx.QueryRowContext(a.ctx, "SELECT COUNT(*) FROM collector_state WHERE generation=? AND supported=1 AND baseline=0", a.generation).Scan(&remaining); err != nil {
		return err
	}
	var supported int
	if err := a.tx.QueryRowContext(a.ctx, "SELECT COUNT(*) FROM collector_state WHERE generation=? AND supported=1", a.generation).Scan(&supported); err != nil {
		return err
	}
	if supported > 0 && remaining == 0 {
		if _, err := a.tx.ExecContext(a.ctx, "UPDATE settings SET baseline_at=COALESCE(baseline_at,?) WHERE id=1 AND generation=?", a.observedAt, a.generation); err != nil {
			return err
		}
	}
	return nil
}

// queueHealthNotices queues the collectors that recovered and those that became
// unhealthy in the batch, one grouped notice each. The batch commits them
// together with the flags that keep them from being reported again, so a process
// that dies at any moment leaves both or neither.
func (a *batchApply) queueHealthNotices(messages notify.Context) error {
	if len(a.recovered) > 0 {
		if err := enqueueMessageTx(a.ctx, a.tx, messages.CollectorsRecovered(a.recovered, a.now), a.now); err != nil {
			return err
		}
	}
	if len(a.unhealthy) > 0 {
		return enqueueMessageTx(a.ctx, a.tx, messages.CollectorsUnhealthy(a.unhealthy, a.now), a.now)
	}
	return nil
}

// publishTruncations adds a committed batch's truncations to the storage
// counters and logs each one.
func (s *Store) publishTruncations(a *batchApply) {
	if a.snapshotTruncations > 0 {
		s.counters.snapshotTruncations.Add(a.snapshotTruncations)
	}
	if a.eventTruncations > 0 {
		s.counters.eventTruncations.Add(a.eventTruncations)
	}
	if a.oversizedWrites > 0 {
		s.counters.oversizedWriteRejects.Add(a.oversizedWrites)
	}
	for _, item := range a.truncations {
		logStorageTruncation(item.collector, item.resource, item.valueHash, item.observed, item.limit, item.reason)
	}
}

func isSharedUser(resource model.Resource) bool {
	data, ok := resource.Data.(map[string]any)
	if !ok {
		return false
	}
	kind, _ := data["type"].(string)
	return strings.EqualFold(kind, "shared")
}

func nullableJSON(raw []byte) any {
	if len(raw) == 0 {
		return nil
	}
	return raw
}

// CollectorFailure is one collector whose poll failed. Reason is the bounded
// category shown in its health notice, and Message is the safe error text kept
// as its last error.
type CollectorFailure struct {
	Collector string
	Reason    string
	Message   string
}

// RecordCollectorHealth stores one poll's collector failures and, in the same
// transaction, queues the grouped "unhealthy" notice for every collector that
// crosses the failure threshold. A collector is marked notified only in that
// transaction, as CommitExpiryWarnings commits its warning state with its
// messages, so the flag and the outbox row commit together or not at all.
// While no destination is enabled the failures are stored but the collector is
// not marked, so its next failure reports it again. Nothing is written when the
// monitoring generation is no longer active.
func (s *Store) RecordCollectorHealth(ctx context.Context, generation int64, failures []CollectorFailure, messages notify.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	reported, active, err := recordCollectorFailuresTx(ctx, tx, generation, failures)
	if err != nil || !active {
		return err
	}
	if len(reported) > 0 {
		now := time.Now()
		if err := enqueueMessageTx(ctx, tx, messages.CollectorsUnhealthy(reported, now), now); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return storageWriteError(err)
	}
	return nil
}

// UnstoredResultsError is the last error of a collector that answered, but
// whose results could not be stored. It is also the reason in its notice.
const UnstoredResultsError = "poll results could not be stored"

// RecordUnstoredResults stores a failure for each collector whose results could
// not be applied, and reports the collectors that reach the failure threshold.
//
// Unlike RecordCollectorHealth it commits the failures before the notice. The
// database has just refused a batch: close to its size limit it can still take
// an update of rows that exist, but not the notice, which would then undo the
// failure count as well. A notice that cannot be queued leaves the collector
// unmarked, so the next failure reports it.
func (s *Store) RecordUnstoredResults(ctx context.Context, generation int64, collectors []string, messages notify.Context) (err error) {
	defer func() { err = storageWriteError(err) }()
	collectors = sortedUnique(collectors)
	failures := make([]CollectorFailure, 0, len(collectors))
	for _, collector := range collectors {
		failures = append(failures, CollectorFailure{Collector: collector, Reason: UnstoredResultsError, Message: UnstoredResultsError})
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	active, err := generationActiveTx(ctx, tx, generation)
	if err != nil || !active {
		return err
	}
	if _, err := storeCollectorFailuresTx(ctx, tx, generation, failures, false); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.reportUnhealthyCollectors(ctx, generation, failures, messages)
}

// reportUnhealthyCollectors queues one grouped notice for the collectors that
// have reached the failure threshold and are not reported yet, and marks them,
// in one transaction. It leaves them unmarked while no destination is enabled.
func (s *Store) reportUnhealthyCollectors(ctx context.Context, generation int64, failures []CollectorFailure, messages notify.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	active, err := generationActiveTx(ctx, tx, generation)
	if err != nil || !active {
		return err
	}
	notifiable, err := destinationEnabledTx(ctx, tx)
	if err != nil || !notifiable {
		return err
	}
	var reported []notify.CollectorHealth
	for _, failure := range failures {
		marked, err := tx.ExecContext(ctx, "UPDATE collector_state SET unhealthy_notified=1 WHERE generation=? AND collector=? AND unhealthy_notified=0 AND failure_count>=?", generation, failure.Collector, unhealthyThreshold)
		if err != nil {
			return err
		}
		changed, err := marked.RowsAffected()
		if err != nil {
			return err
		}
		if changed == 1 {
			reported = append(reported, notify.CollectorHealth{Collector: failure.Collector, Reason: failure.Reason})
		}
	}
	if len(reported) == 0 {
		return nil
	}
	now := time.Now()
	if err := enqueueMessageTx(ctx, tx, messages.CollectorsUnhealthy(reported, now), now); err != nil {
		return err
	}
	return tx.Commit()
}

// generationActiveTx reports whether generation is still the monitored one.
func generationActiveTx(ctx context.Context, tx *sql.Tx, generation int64) (bool, error) {
	var active int64
	if err := tx.QueryRowContext(ctx, "SELECT generation FROM settings WHERE id=1").Scan(&active); err != nil {
		return false, err
	}
	return active == generation, nil
}

// recordCollectorFailuresTx stores each failure in tx and returns the
// collectors to report: those at or past the failure threshold that have not
// been reported yet, provided a destination is enabled. It writes nothing and
// reports false when the monitoring generation is no longer the active one.
func recordCollectorFailuresTx(ctx context.Context, tx *sql.Tx, generation int64, failures []CollectorFailure) ([]notify.CollectorHealth, bool, error) {
	active, err := generationActiveTx(ctx, tx, generation)
	if err != nil || !active {
		return nil, false, err
	}
	notifiable, err := destinationEnabledTx(ctx, tx)
	if err != nil {
		return nil, false, err
	}
	reported, err := storeCollectorFailuresTx(ctx, tx, generation, failures, notifiable)
	return reported, err == nil, err
}

// storeCollectorFailuresTx counts each failure and, when report is set, marks
// and returns the collectors that reach the failure threshold.
func storeCollectorFailuresTx(ctx context.Context, tx *sql.Tx, generation int64, failures []CollectorFailure, report bool) ([]notify.CollectorHealth, error) {
	var reported []notify.CollectorHealth
	for _, failure := range failures {
		var count, notified int
		stateErr := tx.QueryRowContext(ctx, "SELECT failure_count,unhealthy_notified FROM collector_state WHERE generation=? AND collector=?", generation, failure.Collector).Scan(&count, &notified)
		if stateErr != nil && !errors.Is(stateErr, sql.ErrNoRows) {
			return nil, stateErr
		}
		count++
		if count >= unhealthyThreshold && notified == 0 && report {
			notified = 1
			reported = append(reported, notify.CollectorHealth{Collector: failure.Collector, Reason: failure.Reason})
		}
		// A non-unsupported error proves that the endpoint is reachable enough to
		// classify the collector as supported, even if it is currently unhealthy.
		// This also lets the UI distinguish a transient failure after an explicit
		// unsupported response from a still-unsupported collector. Preserve the
		// existing baseline: failures must not reset drift comparison state.
		if _, err := tx.ExecContext(ctx, `INSERT INTO collector_state(generation,collector,supported,baseline,last_error,failure_count,unhealthy_notified,partial,partial_error_count) VALUES(?,?,1,0,?,?,?,0,0) ON CONFLICT(generation,collector) DO UPDATE SET supported=1,last_error=excluded.last_error,failure_count=excluded.failure_count,unhealthy_notified=excluded.unhealthy_notified,partial=0,partial_error_count=0`, generation, failure.Collector, failure.Message, count, notified); err != nil {
			return nil, err
		}
	}
	return reported, nil
}

// RecordCollectorFailure stores one failure of a collector and reports whether
// it is the failure that crosses the threshold. It queues no notice, so the
// poll does not use it: it records its failures with RecordCollectorHealth,
// which commits each notice together with its notified flag.
func (s *Store) RecordCollectorFailure(ctx context.Context, generation int64, collector, message string) (notify bool, recovered bool, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, false, err
	}
	defer tx.Rollback()
	reported, active, err := recordCollectorFailuresTx(ctx, tx, generation, []CollectorFailure{{Collector: collector, Message: message}})
	if err != nil || !active {
		return false, false, err
	}
	if err := tx.Commit(); err != nil {
		return false, false, err
	}
	return len(reported) > 0, false, nil
}

// CollectorWasUnhealthyWithError reports the persisted unhealthy notification
// state without hiding database failures. The poll does not need it: the batch
// reads and clears the state in its own transaction.
func (s *Store) CollectorWasUnhealthyWithError(ctx context.Context, generation int64, collector string) (bool, error) {
	var notified int
	err := s.db.QueryRowContext(ctx, "SELECT unhealthy_notified FROM collector_state WHERE generation=? AND collector=?", generation, collector).Scan(&notified)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return notified == 1, nil
}
