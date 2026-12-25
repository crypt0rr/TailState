package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/crypt0rr/tailstate/internal/notify"
)

// storagePressureMeta stores the highest storage pressure threshold, in
// percent of the database budget, that has been notified and not reset since.
// It describes the database, not a tailnet, so a settings generation change
// keeps it.
const storagePressureMeta = "storage_pressure_notified"

// storagePressureReset is how many percentage points the pressure must fall
// below a threshold before crossing it again sends another notice. Retention
// and new history move the pressure up and down a little all the time; without
// the margin a database resting on a threshold would send a notice each time.
const storagePressureReset = 5

// nextStoragePressure returns the threshold to store after observing ratio
// (see StorageMetrics.PressureRatio) while notified was stored, and whether
// that threshold was newly crossed and has to be notified. When several are
// crossed at once only the highest is.
func nextStoragePressure(notified int, ratio float64) (next int, crossed bool) {
	held := 0
	for _, threshold := range []int{notify.StoragePressureHigh, notify.StoragePressureCritical} {
		if ratio > float64(threshold)/100 && threshold > notified {
			next, crossed = threshold, true
		}
		if ratio >= float64(threshold-storagePressureReset)/100 {
			held = threshold
		}
	}
	if crossed {
		return next, true
	}
	return min(notified, held), false
}

// RecordStoragePressure compares the used database size with the configured
// budget and queues one notice when a threshold was newly crossed. The notice
// and the stored threshold commit together, so a crossing is notified exactly
// once. It returns the threshold it notified, or 0. While no destination is
// enabled a newly crossed threshold stays unrecorded and
// ErrNoEnabledDestination is returned.
//
// Only the configured budget is considered: on a volume that is full for
// another reason the ratio stays low.
func (s *Store) RecordStoragePressure(ctx context.Context, messages notify.Context) (int, error) {
	metrics, err := s.StorageMetrics(ctx)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	notified, err := storagePressureNotified(ctx, tx)
	if err != nil {
		return 0, err
	}
	next, crossed := nextStoragePressure(notified, metrics.PressureRatio())
	if next == notified {
		return 0, nil
	}
	if crossed {
		enabled, err := destinationEnabledTx(ctx, tx)
		if err != nil {
			return 0, err
		}
		if !enabled {
			return 0, ErrNoEnabledDestination
		}
		now := time.Now()
		payloadFormat, payload, err := notify.EncodePayload(messages.StoragePressure(next, metrics.DatabaseUsedBytes, metrics.DatabaseLimitBytes, now))
		if err != nil {
			return 0, err
		}
		if err := enqueueOutboxTx(ctx, tx, payloadFormat, payload, formatTimestamp(now), 0); err != nil {
			return 0, storageWriteError(err)
		}
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", storagePressureMeta, strconv.Itoa(next)); err != nil {
		return 0, storageWriteError(err)
	}
	if err := tx.Commit(); err != nil {
		return 0, storageWriteError(err)
	}
	if !crossed {
		return 0, nil
	}
	return next, nil
}

// storagePressureNotified returns the stored threshold, or 0 when none was
// notified. An unreadable value counts as none, which at worst repeats a
// notice instead of suppressing one.
func storagePressureNotified(ctx context.Context, db rowQueryer) (int, error) {
	var raw string
	err := db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key=?", storagePressureMeta).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	notified, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, nil
	}
	return notified, nil
}
