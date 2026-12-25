package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"slices"
)

// unreadMetaPrefix prefixes the meta key that lists, per collector, the
// resources its partial polls left out and when each of them was last read. A
// change found on such a resource can be older than the collector's last
// success, so its attribution starts at that read. The key exists only while
// resources are left out; a complete poll removes it.
const unreadMetaPrefix = "partial_unread:"

// maxUnreadBytes bounds the stored resource IDs. It has room for a collection
// at its item limit; a resource that does not fit is attributed from the
// collector's last success.
const maxUnreadBytes = 256 << 10

// unreadRecord is the stored list for one collector.
type unreadRecord struct {
	Generation int64 `json:"generation"`
	// LastSuccess is the collector's last success after the poll that wrote
	// the record. A release that does not know the record moves that time
	// without updating it, so a record that no longer matches is ignored: a
	// resource it lists may have been read since.
	LastSuccess string `json:"last_success"`
	// Since holds the resource IDs by the time they were last read.
	Since map[string][]string `json:"since"`
}

// unreadSince returns when each resource left out by the collector's partial
// polls was last read. A resource that is not listed was read by the last
// successful poll, or its last read is not known; both are attributed from
// lastSuccess, which is never earlier than the real read.
func unreadSince(ctx context.Context, db rowQueryer, generation int64, collector, lastSuccess string) (map[string]string, error) {
	var raw string
	err := db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key=?", unreadMetaPrefix+collector).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var record unreadRecord
	if json.Unmarshal([]byte(raw), &record) != nil || record.Generation != generation || record.LastSuccess != lastSuccess {
		return nil, nil
	}
	since := map[string]string{}
	for read, ids := range record.Since {
		for _, id := range ids {
			since[id] = read
		}
	}
	return since, nil
}

// recordUnread updates the collector's unread resources for a partial poll
// that returned the seen resources and was fetched at fetched. It runs before
// that poll becomes the collector's last success, because the previous one is
// the last read of every resource that is left out for the first time.
func (a *batchApply) recordUnread(collector string, seen map[string]struct{}, fetched string) error {
	var previousSuccess string
	err := a.tx.QueryRowContext(a.ctx, "SELECT COALESCE(last_success,'') FROM collector_state WHERE generation=? AND collector=?", a.generation, collector).Scan(&previousSuccess)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	earlier, err := unreadSince(a.ctx, a.tx, a.generation, collector, previousSuccess)
	if err != nil {
		return err
	}
	rows, err := a.tx.QueryContext(a.ctx, "SELECT resource_id FROM snapshots WHERE generation=? AND collector=? ORDER BY resource_id", a.generation, collector)
	if err != nil {
		return err
	}
	defer rows.Close()
	since := map[string][]string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if _, ok := seen[id]; ok {
			continue
		}
		read, ok := earlier[id]
		if !ok {
			read = previousSuccess
		}
		if read != "" {
			since[read] = append(since[read], id)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(since) == 0 {
		return a.clearUnread(collector)
	}
	raw, err := json.Marshal(unreadRecord{Generation: a.generation, LastSuccess: fetched, Since: boundUnread(since, maxUnreadBytes)})
	if err != nil {
		return err
	}
	_, err = a.tx.ExecContext(a.ctx, "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", unreadMetaPrefix+collector, string(raw))
	return err
}

// clearUnread drops the collector's unread resources after a complete poll.
func (a *batchApply) clearUnread(collector string) error {
	_, err := a.tx.ExecContext(a.ctx, "DELETE FROM meta WHERE key=?", unreadMetaPrefix+collector)
	return err
}

// boundUnread keeps the resources that fit in limit encoded bytes, oldest read
// first: a device detail poll requests the stalest devices first, so those are
// the next to be read.
func boundUnread(since map[string][]string, limit int) map[string][]string {
	bounded := make(map[string][]string, len(since))
	size := 0
	for _, read := range slices.Sorted(maps.Keys(since)) {
		size += len(read) + len(`"":[],`)
		for _, id := range since[read] {
			encoded, err := json.Marshal(id)
			if err != nil {
				continue
			}
			if size += len(encoded) + 1; size > limit {
				return bounded
			}
			bounded[read] = append(bounded[read], id)
		}
	}
	return bounded
}
