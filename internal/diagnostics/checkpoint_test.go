package diagnostics

import (
	"testing"

	"github.com/crypt0rr/tailstate/internal/boot"
	"github.com/crypt0rr/tailstate/internal/store"
)

// TestCheckpointStatesThatNeedAttentionAreReported checks the finding for every
// checkpoint state: a broken ledger is a blocking error, checkpoints that
// stopped or did not arrive are warnings, and healthy states are silent.
func TestCheckpointStatesThatNeedAttentionAreReported(t *testing.T) {
	want := map[store.EvidenceCheckpointState]struct {
		code   string
		report string
	}{
		store.EvidenceCheckpointOff:                    {"", "ok"},
		store.EvidenceCheckpointNoneSent:               {"", "ok"},
		store.EvidenceCheckpointPending:                {"", "ok"},
		store.EvidenceCheckpointDelivered:              {"", "ok"},
		store.EvidenceCheckpointFailed:                 {"evidence_checkpoint_failed", "warning"},
		store.EvidenceCheckpointDestinationUnavailable: {"evidence_checkpoint_destination_unavailable", "warning"},
		store.EvidenceCheckpointIntegrityError:         {"evidence_checkpoint_integrity_error", "error"},
		store.EvidenceCheckpointUnknown:                {"evidence_checkpoint_unknown", "ok"},
	}
	for _, state := range store.EvidenceCheckpointStates {
		expected, ok := want[state]
		if !ok {
			t.Fatalf("state %q has no expectation", state)
		}
		report := Build(boot.Config{ListenAddr: "127.0.0.1:8080"}, Runtime{Configured: true, BaselineReady: true, Destinations: 1, EnabledDestinations: 1, EvidenceCheckpoints: state}, nil)
		if report.State != expected.report {
			t.Fatalf("report with checkpoints %s=%s, want %s (%+v)", state, report.State, expected.report, report.Findings)
		}
		if expected.code == "" {
			if len(report.Findings) != 0 {
				t.Fatalf("checkpoints %s reported %+v", state, report.Findings)
			}
			continue
		}
		if item, found := finding(report, expected.code); !found || item.Summary == "" || item.Remediation == "" {
			t.Fatalf("checkpoints %s reported %+v, want %s", state, report.Findings, expected.code)
		}
	}
}
