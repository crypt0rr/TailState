package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/crypt0rr/tailstate/internal/store"
)

// defaultMutePreviewBudget is how long saving a mute rule may take longer to
// show its effect on History.
const defaultMutePreviewBudget = 2 * time.Second

// mutePost adds or removes a mute rule. Collector and field rules must name
// a collector this release monitors. Like the destination forms, every
// outcome is reported with Post/Redirect/Get and a one-time flash message.
func (s *Server) mutePost(w http.ResponseWriter, r *http.Request) {
	auth, ok := s.requireSession(w, r, true, true)
	if !ok {
		return
	}
	ctx := r.Context()
	switch r.FormValue("action") {
	case "add":
		kind, value := strings.TrimSpace(r.FormValue("kind")), strings.TrimSpace(r.FormValue("value"))
		if kind == store.MuteCollector || kind == store.MuteField {
			collector, _, _ := strings.Cut(value, ".")
			if _, err := splitCollectorList(collector); err != nil || collector == "" {
				s.redirectWithFlash(w, r, "/settings", flashKindError, "Mute rule was not saved: unknown collector.")
				return
			}
		}
		// Adding a mute rule needs the current password before it is stored.
		if msg := s.checkStepUp(r, auth.ref, adminChange{event: store.AuditMuteAdded, fields: []string{"kind", "value"}}, "Mute rule was not saved"); msg != "" {
			s.redirectWithFlash(w, r, "/settings", flashKindError, msg)
			return
		}
		before := s.enabledDestinations(ctx)
		ruleID, err := s.store.AddMuteRule(ctx, kind, value)
		if err != nil {
			s.redirectWithFlash(w, r, "/settings", flashKindError, "Mute rule was not saved: "+muteRuleMessage(err)+".")
			return
		}
		// A mute rule can silence alerts, so it is a high-risk change.
		s.recordAdmin(r, auth.ref, adminChange{event: store.AuditMuteAdded, target: "mute:" + strconv.FormatInt(ruleID, 10), fields: []string{"kind", stepUpField, "value"}, highRisk: true}, before, 0)
		s.redirectWithFlash(w, r, "/settings", flashKindSuccess, "Mute rule added. "+s.mutePreview(ctx, kind, value))
	case "delete":
		id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
		if err := s.store.DeleteMuteRule(ctx, id); err != nil {
			s.redirectWithFlash(w, r, "/settings", flashKindError, "Mute rule not found.")
			return
		}
		s.recordAdmin(r, auth.ref, adminChange{event: store.AuditMuteRemoved, target: "mute:" + strconv.FormatInt(id, 10)}, nil, 0)
		s.redirectWithFlash(w, r, "/settings", flashKindSuccess, "Mute rule removed.")
	default:
		http.Error(w, "unknown mute rule action", http.StatusBadRequest)
	}
}

// mutePreview describes what a saved mute rule would have done to the changes
// in History. The rule is already stored, so a failure is only reported.
func (s *Server) mutePreview(ctx context.Context, kind, value string) string {
	preview, err := s.store.PreviewMuteRule(ctx, kind, value, s.mutePreviewBudget)
	if err != nil {
		slog.Warn("preview mute rule", "error", err)
		return "Its effect on the changes in History could not be determined."
	}
	return mutePreviewMessage(preview)
}

// mutePreviewMessage words a preview with counts and severities only, never
// with the rule's value or recorded text.
func mutePreviewMessage(preview store.MutePreview) string {
	if preview.Examined == 0 {
		if preview.Incomplete {
			return "History could not be read in time, so its effect on recorded changes is not known."
		}
		return "History has no recorded changes yet to compare it with."
	}
	examined := countOf(preview.Examined, "change") + " in History"
	if preview.Incomplete {
		examined = "newest " + examined
	}
	var parts []string
	switch {
	case preview.Muted > 0:
		parts = append(parts, fmt.Sprintf("It would have muted %d of the %s (highest severity: %s).", preview.Muted, examined, preview.MutedSeverity))
		if preview.PartlyMuted > 0 {
			parts = append(parts, fmt.Sprintf("In addition, %s would have been notified without some fields (highest severity: %s).", countOf(preview.PartlyMuted, "change"), preview.PartlyMutedSeverity))
		}
	case preview.PartlyMuted > 0:
		parts = append(parts, fmt.Sprintf("It would have fully muted none of the %s, but %s would have been notified without some fields (highest severity: %s).", examined, countOf(preview.PartlyMuted, "change"), preview.PartlyMutedSeverity))
	default:
		parts = append(parts, fmt.Sprintf("It matches none of the %s. If you expected a match, check its value.", examined))
	}
	if preview.AlreadyMuted > 0 {
		parts = append(parts, fmt.Sprintf("Other rules had already muted %d of these.", preview.AlreadyMuted))
	}
	if preview.Unknown > 0 {
		parts = append(parts, fmt.Sprintf("The tags of %s are not known.", countOf(preview.Unknown, "more change")))
	}
	if preview.Approximate {
		parts = append(parts, "Approximate: device_details changes are matched by each device's current tags.")
	}
	if preview.Incomplete {
		parts = append(parts, "Older changes were not checked.")
	}
	return strings.Join(parts, " ")
}

// countOf writes a count with its noun, for example "1 change" or "3 changes".
func countOf(count int, noun string) string {
	if count == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(count) + " " + noun + "s"
}

// muteRuleMessage keeps validation messages and hides storage details.
func muteRuleMessage(err error) string {
	if errors.Is(err, store.ErrMuteRuleExists) {
		return "an identical rule already exists"
	}
	if errors.Is(err, store.ErrInvalidMuteRule) {
		return err.Error()
	}
	slog.Error("save mute rule", "error", err)
	return "the rule could not be stored"
}
