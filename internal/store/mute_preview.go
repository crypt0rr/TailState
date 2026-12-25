package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/crypt0rr/tailstate/internal/model"
)

// The bounds of a mute rule preview: how many of the newest recorded changes
// it evaluates, and how long it may read them.
const (
	mutePreviewEvents = 1000
	mutePreviewBudget = 2 * time.Second
)

// MutePreview reports what one mute rule would have done to the changes
// recorded in History.
type MutePreview struct {
	// Examined is the number of recorded changes evaluated, newest first.
	Examined int
	// Muted changes would have been left out of notifications. PartlyMuted
	// changes would have been notified without some of their fields.
	Muted, PartlyMuted int
	// MutedSeverity and PartlyMutedSeverity are the highest severity among
	// the changes of each group, or empty for an empty group.
	MutedSeverity, PartlyMutedSeverity model.Severity
	// AlreadyMuted counts the matched changes that were recorded as muted by
	// another rule.
	AlreadyMuted int
	// Unknown counts the changes a tag rule could not be checked against,
	// because History holds only a truncation marker for them or the device
	// is no longer in the inventory.
	Unknown int
	// Approximate reports that device_details changes were judged by their
	// device's current tags. History does not record the tags it had then.
	Approximate bool
	// Incomplete reports that older changes were not examined, because the
	// row or time limit was reached.
	Incomplete bool
}

// PreviewMuteRule evaluates one mute rule, without any other rule, against the
// newest recorded changes. It uses the evaluation that mutes new changes, so
// the two cannot differ. It reads through the read-only pool and stops at a
// fixed number of changes or amount of time.
func (s *Store) PreviewMuteRule(ctx context.Context, kind, value string) (MutePreview, error) {
	return s.previewMuteRule(ctx, kind, value, mutePreviewEvents, mutePreviewBudget)
}

func (s *Store) previewMuteRule(ctx context.Context, kind, value string, limit int, budget time.Duration) (MutePreview, error) {
	kind, value, err := NormalizeMuteRule(kind, value)
	if err != nil {
		return MutePreview{}, err
	}
	rule := newMuteSet([]MuteRule{{Kind: kind, Value: value}})
	carriesTag, err := json.Marshal(map[string][]string{"tags": {value}})
	if err != nil {
		return MutePreview{}, err
	}
	readCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	var preview MutePreview
	// stopped turns the end of the time budget into an incomplete preview; the
	// changes evaluated until then still count.
	stopped := func(err error) (MutePreview, error) {
		if readCtx.Err() != nil && ctx.Err() == nil {
			preview.Incomplete = true
			return preview, nil
		}
		return MutePreview{}, err
	}
	rows, err := s.readDB().QueryContext(readCtx, mutePreviewQuery(kind == MuteTag), limit+1)
	if err != nil {
		return stopped(err)
	}
	defer rows.Close()
	for rows.Next() {
		if preview.Examined == limit {
			preview.Incomplete = true
			break
		}
		var change model.Change
		var fields []byte
		var recorded string
		var alreadyMuted, truncated bool
		var before, after sql.NullString
		if err := rows.Scan(&change.Collector, &change.Kind, &change.ResourceID, &change.Name, &fields, &recorded, &alreadyMuted, &truncated, &before, &after); err != nil {
			return stopped(err)
		}
		if change.Fields, change.FieldsTruncated, change.TotalFields, err = decodeStoredFields(fields); err != nil {
			return MutePreview{}, err
		}
		preview.Examined++
		if kind == MuteTag {
			// A change the rule would not match on a tagged resource either,
			// such as a re-tagged device, does not depend on the recorded tags.
			if muted, partly := previewOutcome(rule, change, carriesTag, carriesTag); !muted && !partly {
				continue
			}
			known := !truncated
			if change.Collector == "device_details" {
				preview.Approximate = true
				known = before.Valid
			}
			if !known {
				preview.Unknown++
				continue
			}
		}
		muted, partly := previewOutcome(rule, change, []byte(before.String), []byte(after.String))
		if !muted && !partly {
			continue
		}
		severity, ok := model.ParseSeverity(recorded)
		if !ok {
			severity = model.Classify(change)
		}
		if muted {
			preview.Muted++
			preview.MutedSeverity = higherSeverity(preview.MutedSeverity, severity)
		} else {
			preview.PartlyMuted++
			preview.PartlyMutedSeverity = higherSeverity(preview.PartlyMutedSeverity, severity)
		}
		if alreadyMuted {
			preview.AlreadyMuted++
		}
	}
	if err := rows.Err(); err != nil {
		return stopped(err)
	}
	return preview, nil
}

// previewOutcome reports whether a rule mutes a change as a whole or only
// some of its fields.
func previewOutcome(rule muteSet, change model.Change, before, after []byte) (muted, partly bool) {
	muted, shown := rule.evaluate(change, before, after)
	return muted, !muted && len(shown.Fields) < len(change.Fields)
}

func higherSeverity(current, candidate model.Severity) model.Severity {
	if current == "" || candidate.Rank() > current.Rank() {
		return candidate
	}
	return current
}

// mutePreviewQuery selects the newest recorded changes. Only a tag rule needs
// their before and after values. Those can be hundreds of kilobytes, so SQLite
// reduces each one to its tags. The values are BLOBs and are cast to text for
// the JSON functions (see expiryProjection). A device_details change gets the
// tags of its device's current snapshot in place of both.
func mutePreviewQuery(withTags bool) string {
	tagColumns := "0,NULL,NULL"
	if withTags {
		device := "(SELECT " + tagsProjection("s.canonical_json") + ` FROM snapshots s
			WHERE s.generation=e.generation AND s.collector='devices' AND s.resource_id=e.resource_id AND s.content_truncated=0)`
		tagColumns = `(e.before_truncated OR e.after_truncated),
			CASE WHEN e.collector='device_details' THEN ` + device + ` ELSE ` + tagsProjection("e.before_json") + ` END,
			CASE WHEN e.collector='device_details' THEN ` + device + ` ELSE ` + tagsProjection("e.after_json") + ` END`
	}
	return "SELECT e.collector,e.event_type,e.resource_id,e.name,e.changes_json,e.severity,e.muted," + tagColumns + " FROM events e ORDER BY e.id DESC LIMIT ?"
}

// tagsProjection reduces a stored value to an object with only its tags.
func tagsProjection(column string) string {
	text := "CAST(" + column + " AS TEXT)"
	return "CASE WHEN json_valid(" + text + ") THEN json_object('tags'," + text + "->'$.tags') END"
}
