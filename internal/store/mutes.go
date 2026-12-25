package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/crypt0rr/tailstate/internal/model"
)

// Mute rule kinds. A muted change is still recorded in History and the
// signed evidence ledger, flagged as muted, but is left out of digests.
const (
	MuteCollector = "collector" // every change of one collector
	MuteField     = "field"     // one field path of one collector, e.g. devices.clientVersion
	MuteTag       = "tag"       // changes of a resource carrying a tag, e.g. tag:ci (see evaluate)
	MuteResource  = "resource"  // one resource, by ID or exact name
)

// MaxMuteRules bounds the rule set evaluated inside every batch transaction.
const MaxMuteRules = 200

// ErrMuteRuleExists is returned when an identical rule already exists.
var ErrMuteRuleExists = errors.New("mute rule already exists")

// ErrInvalidMuteRule wraps every validation failure; its message is safe to
// show to the administrator.
var ErrInvalidMuteRule = errors.New("invalid mute rule")

func invalidMuteRule(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidMuteRule, fmt.Sprintf(format, args...))
}

// MuteRule is one administrator-managed noise control.
type MuteRule struct {
	ID        int64
	Kind      string
	Value     string
	CreatedAt time.Time
}

var muteCollectorPattern = regexp.MustCompile(`^[a-z][a-z_]{0,31}$`)

// NormalizeMuteRule validates a rule and returns its canonical value.
func NormalizeMuteRule(kind, value string) (string, string, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	value = strings.TrimSpace(value)
	if value == "" {
		return "", "", invalidMuteRule("a value is required")
	}
	if len(value) > 256 || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return "", "", invalidMuteRule("the value must be at most 256 printable bytes")
	}
	switch kind {
	case MuteCollector:
		value = strings.ToLower(value)
		if !muteCollectorPattern.MatchString(value) {
			return "", "", invalidMuteRule("collector %q is not valid", value)
		}
	case MuteField:
		collector, path, found := strings.Cut(value, ".")
		collector = strings.ToLower(collector)
		path = strings.Trim(path, ".")
		if !found || !muteCollectorPattern.MatchString(collector) || path == "" || strings.ContainsAny(path, " \t") {
			return "", "", invalidMuteRule("field rules use collector.field, for example devices.clientVersion")
		}
		value = collector + "." + path
	case MuteTag:
		if !strings.HasPrefix(strings.ToLower(value), "tag:") || len(value) <= len("tag:") || strings.ContainsAny(value, " \t,") {
			return "", "", invalidMuteRule("tag rules use a tag such as tag:ci")
		}
		value = strings.ToLower(value)
	case MuteResource:
	default:
		return "", "", invalidMuteRule("unknown kind %q", kind)
	}
	return kind, value, nil
}

// ListMuteRules returns every mute rule in creation order. It reads through
// the read-only pool; batch application reads the rules inside its own write
// transaction instead.
func (s *Store) ListMuteRules(ctx context.Context) ([]MuteRule, error) {
	return listMuteRules(ctx, s.readDB())
}

type muteQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func listMuteRules(ctx context.Context, db muteQueryer) ([]MuteRule, error) {
	rows, err := db.QueryContext(ctx, "SELECT id,kind,value,created_at FROM mute_rules ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MuteRule
	for rows.Next() {
		var rule MuteRule
		var created string
		if err := rows.Scan(&rule.ID, &rule.Kind, &rule.Value, &created); err != nil {
			return nil, err
		}
		rule.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
		if err != nil {
			return nil, fmt.Errorf("parse mute rule timestamp: %w", err)
		}
		out = append(out, rule)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, rows.Close()
}

// AddMuteRule validates and stores a mute rule. It applies to batches
// recorded after it is added; History is never rewritten.
func (s *Store) AddMuteRule(ctx context.Context, kind, value string) (int64, error) {
	kind, value, err := NormalizeMuteRule(kind, value)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var count, existing int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*), COALESCE(SUM(kind=? AND value=?),0) FROM mute_rules", kind, value).Scan(&count, &existing); err != nil {
		return 0, err
	}
	if existing > 0 {
		return 0, ErrMuteRuleExists
	}
	if count >= MaxMuteRules {
		return 0, invalidMuteRule("at most %d mute rules are supported", MaxMuteRules)
	}
	result, err := tx.ExecContext(ctx, "INSERT INTO mute_rules(kind,value,created_at) VALUES(?,?,?)", kind, value, formatTimestamp(time.Now()))
	if err != nil {
		return 0, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// DeleteMuteRule removes a mute rule.
func (s *Store) DeleteMuteRule(ctx context.Context, id int64) error {
	result, err := s.db.ExecContext(ctx, "DELETE FROM mute_rules WHERE id=?", id)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return errors.New("mute rule not found")
	}
	return nil
}

// muteSet evaluates mute rules against recorded changes.
type muteSet struct {
	collectors map[string]struct{}
	fields     map[string][]string // collector -> compact field paths
	tags       map[string]struct{}
	resources  map[string]struct{}
}

func newMuteSet(rules []MuteRule) muteSet {
	set := muteSet{collectors: map[string]struct{}{}, fields: map[string][]string{}, tags: map[string]struct{}{}, resources: map[string]struct{}{}}
	for _, rule := range rules {
		switch rule.Kind {
		case MuteCollector:
			set.collectors[rule.Value] = struct{}{}
		case MuteField:
			collector, path, _ := strings.Cut(rule.Value, ".")
			set.fields[collector] = append(set.fields[collector], compactPath(path))
		case MuteTag:
			set.tags[strings.ToLower(rule.Value)] = struct{}{}
		case MuteResource:
			set.resources[strings.ToLower(rule.Value)] = struct{}{}
		}
	}
	return set
}

func (m muteSet) empty() bool {
	return len(m.collectors) == 0 && len(m.fields) == 0 && len(m.tags) == 0 && len(m.resources) == 0
}

func compactPath(path string) string {
	return strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(path, "_", ""), "-", ""))
}

// fieldMuted reports whether a field path is covered by a field rule: the
// rule path equals the field or is one of its parent paths. The elements of
// a list are inside the list's path: a "device_details.deviceInvites" rule
// covers "deviceInvites[5861427050514914].tailnetId", and a rule for
// "deviceInvites[5861427050514914]" covers only that invite.
func (m muteSet) fieldMuted(collector, field string) bool {
	field = compactPath(field)
	for _, rule := range m.fields[collector] {
		if field == rule || strings.HasPrefix(field, rule+".") || strings.HasPrefix(field, rule+"[") {
			return true
		}
	}
	return false
}

// evaluate returns whether a change is muted as a whole and, for a change
// that is only partly muted, the change with its muted fields removed (used
// for the digest only; History keeps every field). before and after are the
// snapshots that carry the resource's tags: the change's own, or the device's
// for a device_details change (see batchApply.tagSource).
//
// A tag rule mutes only the posture fields of a device_details change. A
// device share grants access from outside the tailnet, so a rule meant for
// noise on tagged devices never hides one.
func (m muteSet) evaluate(change model.Change, before, after []byte) (bool, model.Change) {
	if m.empty() {
		return false, change
	}
	if _, muted := m.collectors[change.Collector]; muted {
		return true, change
	}
	if _, muted := m.resources[strings.ToLower(change.ResourceID)]; muted {
		return true, change
	}
	if _, muted := m.resources[strings.ToLower(change.Name)]; muted && change.Name != "" {
		return true, change
	}
	tagged := len(m.tags) > 0 && m.tagMuted(change, before, after)
	if tagged && change.Collector != "device_details" {
		return true, change
	}
	if change.Kind != "changed" || len(change.Fields) == 0 || (!tagged && len(m.fields[change.Collector]) == 0) {
		return false, change
	}
	kept := make([]model.FieldChange, 0, len(change.Fields))
	for _, field := range change.Fields {
		if m.fieldMuted(change.Collector, field.Field) || (tagged && strings.EqualFold(model.FieldRoot(field.Field), "postureAttributes")) {
			continue
		}
		kept = append(kept, field)
	}
	if len(kept) == 0 && !change.FieldsTruncated {
		return true, change
	}
	if len(kept) == len(change.Fields) {
		return false, change
	}
	stripped := change
	stripped.Fields = kept
	if !stripped.FieldsTruncated {
		stripped.TotalFields = len(kept)
	}
	return false, stripped
}

// tagMuted applies the tag rules. A resource created or removed while
// carrying a muted tag is muted. A changed resource is muted only when it
// carries a muted tag both before and after the change and its tags did not
// change: a tag mute silences noise on tagged devices, never the act of
// tagging or re-tagging one.
func (m muteSet) tagMuted(change model.Change, before, after []byte) bool {
	if change.Kind != "changed" {
		return m.hasMutedTag(before) || m.hasMutedTag(after)
	}
	if !m.hasMutedTag(before) || !m.hasMutedTag(after) {
		return false
	}
	for _, field := range change.Fields {
		if strings.EqualFold(model.FieldRoot(field.Field), "tags") {
			return false
		}
	}
	// The field list can be truncated; the snapshots' tag sets decide.
	return sameTags(snapshotTags(before), snapshotTags(after))
}

// snapshotTags returns the lower-cased string tags of a snapshot's
// top-level tags list.
func snapshotTags(raw []byte) map[string]struct{} {
	if len(raw) == 0 {
		return nil
	}
	var resource struct {
		Tags []any `json:"tags"`
	}
	if json.Unmarshal(raw, &resource) != nil {
		return nil
	}
	tags := make(map[string]struct{}, len(resource.Tags))
	for _, tag := range resource.Tags {
		if text, ok := tag.(string); ok {
			tags[strings.ToLower(text)] = struct{}{}
		}
	}
	return tags
}

func sameTags(left, right map[string]struct{}) bool {
	if len(left) != len(right) {
		return false
	}
	for tag := range left {
		if _, ok := right[tag]; !ok {
			return false
		}
	}
	return true
}

func (m muteSet) hasMutedTag(raw []byte) bool {
	for tag := range snapshotTags(raw) {
		if _, muted := m.tags[tag]; muted {
			return true
		}
	}
	return false
}
