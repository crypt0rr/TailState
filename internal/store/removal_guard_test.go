package store

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/crypt0rr/tailstate/internal/model"
	"github.com/crypt0rr/tailstate/internal/notify"
)

// TestMassRemovalGuardHoldsTwoResponsesAfterEarlierFailures is the operator
// guarantee of the mass-removal guard after a period of API trouble: however
// many polls failed for another reason first, and whether or not the last of
// them applied a partial result, exactly two suspicious responses are held
// back, the third starts the ordinary two-poll confirmation, and the fourth
// reports the removals.
func TestMassRemovalGuardHoldsTwoResponsesAfterEarlierFailures(t *testing.T) {
	const stored = 8
	for _, partial := range []bool{false, true} {
		for _, failures := range []int{0, 1, 3, 5} {
			t.Run(fmt.Sprintf("failures=%d partial=%t", failures, partial), func(t *testing.T) {
				ctx := context.Background()
				st := testStore(t)
				generation, err := st.SaveSettings(ctx, settings())
				if err != nil {
					t.Fatal(err)
				}
				apply := func(result model.Collected) ChangeBatchResult {
					t.Helper()
					batch, err := st.ApplyBatchWithBatch(ctx, generation, []model.Collected{result}, notify.TextDigest("digest"))
					if err != nil {
						t.Fatal(err)
					}
					return batch
				}
				state := func() (unconfirmed int, lastError string) {
					t.Helper()
					if err := st.db.QueryRow("SELECT last_error FROM collector_state WHERE collector='devices'").Scan(&lastError); err != nil {
						t.Fatal(err)
					}
					if err := st.db.QueryRow("SELECT COUNT(*) FROM snapshots WHERE missing_count=0").Scan(&unconfirmed); err != nil {
						t.Fatal(err)
					}
					return unconfirmed, lastError
				}
				baseline := snapshotPollResources("server-", stored)[0]
				apply(baseline)
				for range failures {
					if err := st.RecordCollectorHealth(ctx, generation, []CollectorFailure{{Collector: "devices", Reason: "timeout", Message: "request timed out"}}, notify.Context{}); err != nil {
						t.Fatal(err)
					}
				}
				if partial {
					apply(model.Collected{Collector: "devices", Resources: baseline.Resources[:stored-1], Partial: true, PartialError: "request timed out", PartialErrorCount: 1})
				}

				empty := model.Collected{Collector: "devices"}
				for held := 1; held <= 2; held++ {
					batch := apply(empty)
					unconfirmed, lastError := state()
					if len(batch.Changes) != 0 || unconfirmed != stored || !strings.HasPrefix(lastError, removalGuardPrefix) {
						t.Fatalf("suspicious response %d was not held back: changes=%d unconfirmed=%d last_error=%q", held, len(batch.Changes), unconfirmed, lastError)
					}
				}
				batch := apply(empty)
				if unconfirmed, lastError := state(); len(batch.Changes) != 0 || unconfirmed != 0 || lastError != "" {
					t.Fatalf("third response did not start the ordinary confirmation: changes=%d unconfirmed=%d last_error=%q", len(batch.Changes), unconfirmed, lastError)
				}
				if batch := apply(empty); len(batch.Changes) != stored {
					t.Fatalf("fourth response reported %d removals, want %d", len(batch.Changes), stored)
				}
			})
		}
	}
}
