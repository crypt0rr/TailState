package monitor

import (
	"context"
	"log/slog"
	"sort"
	"time"

	"github.com/crypt0rr/tailstate/internal/store"
	"github.com/crypt0rr/tailstate/internal/tailscale"
)

func (e *Engine) processDurableTriggers(ctx context.Context, client *tailscale.Client, settings store.Settings) bool {
	due, err := e.store.HasDueWebhookTriggers(ctx, time.Now().UTC())
	if err != nil {
		slog.Error("check durable webhook triggers", "error", err)
		return false
	}
	if !due {
		return false
	}
	triggers, err := e.store.ClaimWebhookTriggers(ctx, 0, 0)
	if err != nil {
		slog.Error("claim durable webhook triggers", "error", err)
		return false
	}
	if len(triggers) == 0 {
		return false
	}
	// Coalesce every trigger claimed in this pass into one poll of the union
	// of their collectors, so overlapping webhook scopes poll each collector at
	// most once. Outcomes stay per collector: each claim is completed or
	// retried only on the collectors it requested.
	scopes := make([][]string, 0, len(triggers))
	for _, trigger := range triggers {
		scopes = append(scopes, trigger.Collectors)
	}
	collectors := unionScopes(scopes...)
	if e.awaitsStoredPoll(ctx, settings.Generation, collectors) {
		// The results of these collectors were refused moments ago and their own
		// retry is coming. Polling them once more in between would only add
		// requests, so the triggers wait for a later turn.
		for _, claim := range triggers {
			e.finishClaimedTriggers(ctx, []store.WebhookTrigger{claim}, false, claim.Attempts, collectorRetryInterval)
		}
		return true
	}
	outcome := e.pollWithOutcomes(ctx, client, settings, collectors, true, webhookTriggerIDs(triggers)...)
	e.finishPolledTriggers(ctx, triggers, outcome)
	return true
}

// processFastTriggers serves every queued in-memory request in one pass. The
// bounded channel and the overflow queue are drained together, each request's
// durable rows are claimed, and the union of the collectors they need is polled
// once. Each claim is then finished against only the collectors it requested,
// so a failing collector retries the triggers that need it and no others.
// received holds a request the caller already took from the channel. It reports
// whether any request was served.
func (e *Engine) processFastTriggers(ctx context.Context, client *tailscale.Client, settings store.Settings, received ...ReconcileRequest) bool {
	requests := append(received, e.takeFastTriggerRequests()...)
	var claims []store.WebhookTrigger
	var scopes [][]string
	for _, request := range requests {
		ids := requestTriggerIDs(request)
		claimed := e.claimFastTriggerClaims(ctx, ids)
		if len(ids) > 0 && len(claimed) == 0 {
			// The durable worker, or a newer attempt, already owns these rows.
			continue
		}
		claims = append(claims, claimed...)
		if len(ids) == 0 {
			// A broad wakeup without durable rows polls its own scope.
			scopes = append(scopes, request.Collectors)
		}
	}
	for _, claim := range claims {
		scopes = append(scopes, claim.Collectors)
	}
	if len(scopes) == 0 {
		return false
	}
	outcome := e.pollWithOutcomes(ctx, client, settings, unionScopes(scopes...), true, webhookTriggerIDs(claims)...)
	e.finishPolledTriggers(ctx, claims, outcome)
	return true
}

// takeFastTriggerRequests removes every queued in-memory request without
// blocking: the bounded channel first, then the overflow queue.
func (e *Engine) takeFastTriggerRequests() []ReconcileRequest {
	var requests []ReconcileRequest
	for {
		select {
		case request := <-e.trigger:
			requests = append(requests, request)
		default:
			return append(requests, e.takeTriggerOverflow()...)
		}
	}
}

// unionScopes merges the collector scopes of several triggers into one poll. An
// empty or unrecognized scope means every collector, so it widens the union to
// all of them.
func unionScopes(scopes ...[]string) []string {
	var union []string
	for _, scope := range scopes {
		scope = normalizeCollectors(scope)
		if len(scope) == 0 {
			return allCollectors()
		}
		union = append(union, scope...)
	}
	return normalizeCollectors(union)
}

// finishPolledTriggers finishes each claim against only the collectors it
// requested. While the database does not accept results, a retry of a trigger
// waits at least as long as the collectors do, so it cannot poll them earlier.
func (e *Engine) finishPolledTriggers(ctx context.Context, claims []store.WebhookTrigger, outcome pollOutcome) {
	var minDelay time.Duration
	if outcome.unstored {
		minDelay = collectorRetryInterval
	}
	for _, claim := range claims {
		e.finishClaimedTriggers(ctx, []store.WebhookTrigger{claim}, outcome.succeeds(claim.Collectors), claim.Attempts, minDelay)
	}
}

// finishClaimedTriggers persists the result against the exact lease returned
// by the claim operation. This fences a slow worker after its lease expires
// and another worker starts a newer attempt for the same trigger. A failed
// trigger is retried with backoff, but not before minDelay when one is given.
func (e *Engine) finishClaimedTriggers(ctx context.Context, claims []store.WebhookTrigger, success bool, attempts int, minDelay ...time.Duration) {
	if len(claims) == 0 {
		return
	}
	ids := webhookTriggerIDs(claims)
	bookkeepingCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if success {
		if err := e.store.CompleteClaimedWebhookTriggers(bookkeepingCtx, claims); err != nil {
			slog.Error("complete durable webhook triggers", "trigger_ids", ids, "error", err)
		}
		return
	}
	if attempts <= 0 {
		attempts = 1
	}
	delay := retryDelay(attempts)
	if len(minDelay) > 0 {
		delay = max(delay, minDelay[0])
	}
	if err := e.store.RetryClaimedWebhookTriggers(bookkeepingCtx, claims, time.Now().Add(delay), "collector reconciliation failed"); err != nil {
		slog.Error("retry durable webhook triggers", "trigger_ids", ids, "error", err)
	}
}

func requestTriggerIDs(request ReconcileRequest) []int64 {
	ids := append([]int64{}, request.TriggerIDs...)
	if request.TriggerID > 0 {
		ids = append(ids, request.TriggerID)
	}
	return uniquePositive(ids)
}

func (e *Engine) claimFastTriggerClaims(ctx context.Context, ids []int64) []store.WebhookTrigger {
	ids = uniquePositive(ids)
	if len(ids) == 0 {
		return nil
	}
	claimed := make([]store.WebhookTrigger, 0, len(ids))
	for _, id := range ids {
		trigger, ok, err := e.store.ClaimWebhookTrigger(ctx, id, 0)
		if err != nil {
			slog.Error("claim fast webhook trigger", "trigger_id", id, "error", err)
		} else if ok {
			claimed = append(claimed, trigger)
		}
	}
	return claimed
}

func webhookTriggerIDs(claims []store.WebhookTrigger) []int64 {
	ids := make([]int64, 0, len(claims))
	for _, claim := range claims {
		if claim.ID > 0 {
			ids = append(ids, claim.ID)
		}
	}
	return uniquePositive(ids)
}

func uniquePositive(values []int64) []int64 {
	seen := make(map[int64]struct{}, len(values))
	for _, value := range values {
		if value > 0 {
			seen[value] = struct{}{}
		}
	}
	out := make([]int64, 0, len(seen))
	for value := range seen {
		out = append(out, value)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
