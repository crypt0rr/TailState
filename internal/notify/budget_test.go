package notify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/nicholas-fedor/shoutrrr/pkg/format"
	"github.com/nicholas-fedor/shoutrrr/pkg/router"

	"github.com/crypt0rr/tailstate/internal/model"
)

func largeDigest(changes int) string {
	list := make([]model.Change, 0, changes)
	for i := 0; i < changes; i++ {
		list = append(list, model.Change{
			Kind: "changed", Collector: "devices", Name: fmt.Sprintf("server-%03d", i),
			Fields: []model.FieldChange{
				// Values differ per device so fleet summarisation does not
				// collapse the fixture into one line.
				{Field: "tags", Old: []any{"tag:prod"}, New: []any{"tag:prod", fmt.Sprintf("tag:db-%03d", i)}},
				{Field: "clientVersion", Old: fmt.Sprintf("1.80.%d", i), New: "1.82.1"},
			},
		})
	}
	return digestText(list)
}

// TestDigestFitsEveryServiceBudget guards the regression where digests up to
// 12 KB were sent to services that reject anything over 4 KB, then retried for
// 24 hours and dead-lettered.
func TestDigestFitsEveryServiceBudget(t *testing.T) {
	message := largeDigest(500)
	for scheme, limit := range serviceMessageLimits {
		fitted := FitMessage(message, MessageLimit(scheme+"://example"))
		if len(fitted) > limit {
			t.Fatalf("%s digest is %d bytes, limit %d", scheme, len(fitted), limit)
		}
		if !strings.Contains(fitted, "omitted") {
			t.Fatalf("%s digest dropped content without an omission note", scheme)
		}
		if !utf8.ValidString(fitted) {
			t.Fatalf("%s digest is not valid UTF-8", scheme)
		}
		if strings.Count(fitted, "`")%2 != 0 {
			t.Fatalf("%s digest cut a code span in half", scheme)
		}
	}
	if fitted := FitMessage(message, digestBudget); len(fitted) > digestBudget {
		t.Fatalf("default digest is %d bytes", len(fitted))
	}
}

// serviceURLs has a destination URL for every service of the pinned Shoutrrr
// that sends over HTTP, so mockProviders can answer it.
var serviceURLs = map[string]string{
	"bark":          "bark://:devicekey@bark.example",
	"discord":       discordURL,
	"fluxer":        "fluxer://chat.example/api/webhooks/1447000000000000000/token",
	"healthchecks":  "healthchecks://hc.example/ping/5bf66975-d4c7-4bf5-bcc8-b8d8a82ea278",
	"generic":       "generic://hooks.example.com/hook",
	"googlechat":    googleChatURL,
	"gotify":        gotifyURL,
	"hangouts":      strings.Replace(googleChatURL, "googlechat://", "hangouts://", 1),
	"homeassistant": "homeassistant://token@ha.example",
	"ifttt":         "ifttt://key/?events=event",
	"join":          "join://shoutrrr:apikey@join/?devices=device",
	"lark":          "lark://open.larksuite.com/token",
	"matrix":        "matrix://:token@matrix.example/?rooms=!room:matrix.example",
	"mattermost":    "mattermost://mattermost.example/token",
	"notifiarr":     "notifiarr://apikey?channel=123456789",
	"ntfy":          ntfyURL,
	"opsgenie":      "opsgenie://api.opsgenie.com/eb243592-faa2-4ba2-a551q-1afdf565c889",
	"pagerduty":     "pagerduty://events.pagerduty.com/eb243592faa24ba2a5511afdf565c889",
	"pushbullet":    pushbulletURL,
	"pushover":      pushoverURL,
	"rocketchat":    "rocketchat://rocketchat.example/token/token2",
	"signal":        "signal://signal.example:8080/+18005550100/+18005550101",
	"signalgrid":    "signalgrid://clientkey@channel",
	"slack":         slackURL,
	"teams":         teamsURL,
	"telegram":      telegramURL,
	"twilio":        "twilio://AC" + strings.Repeat("0", 32) + ":token@+18005550100/+18005550101",
	"watchgoose":    "watchgoose://5bf66975-d4c7-4bf5-bcc8-b8d8a82ea278",
	"wecom":         wecomURL,
	"zulip":         "zulip://bot%40example.com:key@zulip.example/?stream=ops&topic=alerts",
}

// nonHTTPServices have no message limit of their own in the pinned Shoutrrr.
// MQTT reports the broker's (see TestMessageOverBrokerLimitIsPermanent).
var nonHTTPServices = []string{"logger", "mqtt", "mqtts", "smtp", "xmpp", "xmpps"}

// TestServiceURLsCoverEveryShoutrrrService fails when a dependency update
// adds a service, so its message limit is checked before it is relied on.
func TestServiceURLsCoverEveryShoutrrrService(t *testing.T) {
	registered := (&router.ServiceRouter{}).ListServices()
	for _, scheme := range registered {
		if _, ok := serviceURLs[scheme]; !ok && !slices.Contains(nonHTTPServices, scheme) {
			t.Errorf("Shoutrrr service %q has no URL here; check its message limit and add one", scheme)
		}
	}
	for scheme := range serviceMessageLimits {
		if _, ok := serviceURLs[scheme]; !ok || !slices.Contains(registered, scheme) {
			t.Errorf("budgeted service %q is not covered (registered: %t)", scheme, slices.Contains(registered, scheme))
		}
	}
}

// sendToMock sends message through the pinned Shoutrrr to a mock transport
// and returns the requests the provider received.
func sendToMock(serviceURL string, message Prepared) ([]captured, error) {
	mock := &mockProviders{}
	err := senderWithTransport(mock).SendPrepared(context.Background(), serviceURL, message)
	return mock.all(), err
}

// TestMaximumSizeMessagesAreAccepted sends the largest message TailState
// produces for every service through the pinned Shoutrrr. A budget above a
// limit Shoutrrr enforces loses that alert, so an update that lowers a limit
// must fail here instead of in production. A title set in the URL is added by
// Shoutrrr and counts against the same limit for some services.
func TestMaximumSizeMessagesAreAccepted(t *testing.T) {
	changes := make([]model.Change, 0, 500)
	for i := range 500 {
		changes = append(changes, model.Change{Kind: "changed", Collector: "devices", ResourceID: fmt.Sprint(i), Name: fmt.Sprintf("server-%03d", i), Fields: []model.FieldChange{
			set("clientVersion", fmt.Sprintf("1.80.%d", i), "1.82.1"),
		}})
	}
	digest := Context{Tailnet: "example.com", PublicURL: "https://tailstate.example"}.Digest(DigestInput{BatchID: 9, ObservedAt: testObservedAt, Changes: changes})
	for scheme, base := range serviceURLs {
		urls := map[string]string{"": base}
		resolver := format.NewPropKeyResolver(shoutrrrConfig(t, scheme))
		if slices.Contains(resolver.QueryFields(), paramTitle) {
			separator := "?"
			if strings.Contains(base, "?") {
				separator = "&"
			}
			urls[" with a title"] = base + separator + "title=" + url.QueryEscape(strings.Repeat("Ops alerts ", 18)+"end")
		}
		for name, serviceURL := range urls {
			t.Run(scheme+name, func(t *testing.T) {
				limit := MessageLimit(serviceURL)
				// The plain format makes Shoutrrr check Telegram's limit, which
				// it leaves to Telegram for an HTML message.
				for _, override := range []string{FormatAuto, FormatPlain} {
					prepared := PrepareMessage(digest, serviceURL, override)
					if size := len(prepared.Title) + len(prepared.Message()); size < min(limit, digestBudget)*8/10 || size > limit {
						t.Fatalf("the digest is %d bytes, so it does not test the limit of %d", size, limit)
					}
					requests, err := sendToMock(serviceURL, prepared)
					if err != nil {
						t.Fatalf("a %d-byte digest was rejected: %v", len(prepared.Message()), err)
					}
					if !slices.ContainsFunc(requests, func(r captured) bool { return strings.Contains(r.body+r.query, "omitted") }) {
						t.Fatalf("the digest did not reach the provider: %v", requests)
					}
				}
				// A digest drops whole lines, so it is a little smaller than the
				// limit. A single line of ASCII reaches it exactly, in bytes and
				// in characters.
				exact := strings.Repeat("x", limit)
				requests, err := sendToMock(serviceURL, Prepared{Text: exact})
				if err != nil {
					t.Fatalf("a message of exactly %d bytes was rejected: %v", limit, err)
				}
				if sent := strings.Count(requests[len(requests)-1].body, "x"); titleInBody[scheme] && sent < limit {
					t.Fatalf("the last request holds %d of %d bytes", sent, limit)
				}
			})
		}
	}
}

// TestLocalSizeErrorsArePermanent sends every service a message over all the
// limits the pinned Shoutrrr checks itself. A size error that is not
// recognised would be retried for 24 hours, and because deliveries to a
// destination go out in order, it would hold back every later alert.
func TestLocalSizeErrorsArePermanent(t *testing.T) {
	limited := []string{"lark", "pagerduty", "telegram", "twilio", "wecom", "zulip"}
	for scheme, serviceURL := range serviceURLs {
		t.Run(scheme, func(t *testing.T) {
			// fitted skips TailState's own budget.
			requests, err := sendToMock(serviceURL, Prepared{Text: strings.Repeat("x", 600*1024), fitted: true})
			if err == nil && !slices.Contains(limited, scheme) {
				return // The service leaves its limit to the provider.
			}
			if !IsPermanent(err) || SafeDeliveryError(err) != messageTooLargeReason {
				t.Fatalf("permanent=%t reason=%q after %d requests: %v", IsPermanent(err), SafeDeliveryError(err), len(requests), err)
			}
		})
	}
	topicURL := "zulip://bot%40example.com:key@zulip.example/?stream=ops&topic=" + strings.Repeat("t", 61)
	if _, err := sendToMock(topicURL, Prepared{Text: "short"}); !IsPermanent(err) || SafeDeliveryError(err) != messageTooLargeReason {
		t.Fatalf("long Zulip topic: permanent=%t reason=%q: %v", IsPermanent(err), SafeDeliveryError(err), err)
	}
}

// TestSizeErrorReasonIgnoresEarlierRequests covers Zulip, which asks the
// server for its limits first: a refused lookup is not why the message failed.
func TestSizeErrorReasonIgnoresEarlierRequests(t *testing.T) {
	sender := senderWithTransport(roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	}))
	err := sender.SendPrepared(context.Background(), serviceURLs["zulip"], Prepared{Text: strings.Repeat("x", 10001), fitted: true})
	if !IsPermanent(err) || SafeDeliveryError(err) != messageTooLargeReason {
		t.Fatalf("permanent=%t reason=%q: %v", IsPermanent(err), SafeDeliveryError(err), err)
	}
}

// TestMessageOverBrokerLimitIsPermanent runs a broker that announces a
// maximum packet size smaller than the message. Shoutrrr then rejects the
// message without publishing it.
func TestMessageOverBrokerLimitIsPermanent(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if _, err := conn.Read(make([]byte, 4096)); err != nil {
					return
				}
				// CONNACK: success, with a Maximum Packet Size (0x27) of 64 bytes.
				_, _ = conn.Write([]byte{0x20, 8, 0, 0, 5, 0x27, 0, 0, 0, 64})
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	err = New().Send(context.Background(), "mqtt://"+listener.Addr().String()+"/tailstate?disabletls=yes", strings.Repeat("x", 100))
	if !IsPermanent(err) || SafeDeliveryError(err) != messageTooLargeReason {
		t.Fatalf("permanent=%t reason=%q: %v", IsPermanent(err), SafeDeliveryError(err), err)
	}
}

func TestDigestMarksFieldsDroppedAtTheBudget(t *testing.T) {
	fields := make([]model.FieldChange, 100)
	for i := range fields {
		fields[i] = model.FieldChange{Field: "field", Old: strings.Repeat("o", 180), New: strings.Repeat("n", 180)}
	}
	message := digestText([]model.Change{{Kind: "changed", Collector: "devices", Name: "server", Fields: fields}})
	if !strings.Contains(message, "Additional field changes omitted; total: 100") {
		t.Fatalf("dropped field lines were not marked: %s", message[len(message)-300:])
	}
}

func TestMessageLimitParsesSchemes(t *testing.T) {
	for raw, want := range map[string]int{
		"telegram://token@telegram?chats=1": 4096,
		"TELEGRAM://token@telegram":         4096,
		"pushover://shoutrrr:token@user":    1024,
		"discord://token@id":                6000,
		"wecom://key":                       2048,
		"twilio://sid:token@+1555/+1556":    1500,
		// A title in the URL is added to the body, so it is reserved.
		"twilio://sid:token@+1555/+1556?Title=Server+Alert": 1500 - 14,
		"zulip://bot:key@zulip.example/?stream=ops&title=T": 10000 - 3,
		"telegram://token@telegram?chats=1&title=%C3%A9":    4096 - 4,
		// Pushover limits its title separately from the body.
		"pushover://shoutrrr:token@user/?title=Server+Alert": 1024,
		// A title longer than the budget must not turn fitting off.
		"twilio://sid:token@+1555/+1556?title=" + strings.Repeat("t", 2000): 1,
		"generic://example.com/hook":                                        digestBudget,
		"not a url":                                                         digestBudget,
	} {
		if got := MessageLimit(raw); got != want {
			t.Errorf("MessageLimit(%q)=%d, want %d", raw, got, want)
		}
	}
}

func TestFitMessageEdges(t *testing.T) {
	if got := FitMessage("short", 100); got != "short" {
		t.Fatalf("short message changed: %q", got)
	}
	if got := FitMessage("anything", 0); got != "anything" {
		t.Fatalf("zero limit should disable fitting: %q", got)
	}
	long := strings.Repeat("é", 100)
	if got := FitMessage(long, 51); len(got) > 51 || !utf8.ValidString(got) {
		t.Fatalf("single long line fitted to %d bytes valid=%t", len(got), utf8.ValidString(got))
	}
	fitted := FitMessage("line one\nline two\nline three\nline four\n", 120)
	if fitted != "line one\nline two\nline three\nline four\n" {
		t.Fatalf("message within limit was changed: %q", fitted)
	}
	fitted = FitMessage("### title\n"+strings.Repeat("a line of text\n", 50), 150)
	if len(fitted) > 150 || !strings.HasPrefix(fitted, "### title\n") || !strings.Contains(fitted, "more lines omitted") {
		t.Fatalf("fitted message = %q", fitted)
	}
}

func TestSendFitsMessageToDestinationBudget(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(body))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","event":"message"}`))
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")
	serviceURL := "ntfy://" + host + "/tailstate?scheme=http"
	if err := New().Send(context.Background(), serviceURL, largeDigest(200)); err != nil {
		t.Fatalf("send: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 1 {
		t.Fatalf("expected one request, got %d", len(bodies))
	}
	// ntfy sends JSON; the message field must have been fitted to 4096 bytes.
	if len(bodies[0]) > 4096+512 || !strings.Contains(bodies[0], "omitted") {
		t.Fatalf("ntfy body was not fitted (%d bytes)", len(bodies[0]))
	}
}

// longLineDigest is R-063's scenario: one fleet line for five devices that
// share four transitions, each to 250 characters that grow under escaping.
func longLineDigest(value string) Message {
	changes := make([]model.Change, 0, 5)
	for i := 0; i < 5; i++ {
		changes = append(changes, model.Change{Kind: "changed", Collector: "devices", ResourceID: fmt.Sprint(i), Name: fmt.Sprintf("host-%d", i), Fields: []model.FieldChange{
			set("tags", []any{}, []any{value}),
			set("name", "a", value),
			set("os", "b", value),
			set("hostname", "c", value),
		}})
	}
	return Context{Tailnet: "example.com", PublicURL: "https://tailstate.example"}.Digest(DigestInput{BatchID: 9, ObservedAt: testObservedAt, Changes: changes})
}

// TestTooLongFirstLineIsNeverCut is R-063's acceptance criterion: a line too
// long for the destination is replaced by the omission note, so Telegram
// receives valid HTML within its budget with the high-severity count, and
// Markdown keeps its code spans balanced.
func TestTooLongFirstLineIsNeverCut(t *testing.T) {
	message := longLineDigest(strings.Repeat("&", 250))
	prepared := PrepareMessage(message, telegramURL, "")
	if prepared.Title == "" || len(prepared.Body) > 4096-len(prepared.Title)-1 {
		t.Fatalf("telegram body is %d bytes", len(prepared.Body))
	}
	validTelegramHTML(t, prepared.Body)
	if !strings.Contains(prepared.Body, "<i>Shortened for this destination: ") || !strings.Contains(prepared.Body, "high-severity change") || !strings.HasSuffix(prepared.Body, `Batch 9 in History</a>`) {
		t.Fatalf("telegram body lost the note or its high-severity count:\n%s", prepared.Body)
	}
	markdown := Render(message, FormatMarkdown)
	_, body, _ := strings.Cut(markdown, "\n")
	fitted := FitMessageFor(body, 900, FormatMarkdown)
	if len(fitted) > 900 || strings.Count(fitted, "`")%2 != 0 || !strings.Contains(fitted, "high-severity change") {
		t.Fatalf("markdown fit (%d bytes):\n%s", len(fitted), fitted)
	}
}

// TestFitNeverCutsMarkup checks every format and a range of budgets: each
// fitted line is a complete rendered line or the omission note, so no
// destination receives a cut tag, entity, escape, or code span.
func TestFitNeverCutsMarkup(t *testing.T) {
	note := regexp.MustCompile(`^(_|<i>)?Shortened for this destination: [^<>&*` + "`" + `]* See TailState History for the full batch\.(_|</i>)?$`)
	for _, value := range []string{strings.Repeat("&", 250), strings.Repeat("<b>", 90), strings.Repeat("`*_\\", 70), strings.Repeat("é&", 120)} {
		message := longLineDigest(value)
		for _, format := range Formats {
			rendered := Render(message, format)
			whole := map[string]bool{}
			for _, current := range strings.Split(rendered, "\n") {
				whole[current] = true
			}
			for limit := 1; limit <= len(rendered)+1; limit += 13 {
				got := FitMessageFor(rendered, limit, format)
				if len(got) > limit || !utf8.ValidString(got) {
					t.Fatalf("%s limit %d: %d bytes", format, limit, len(got))
				}
				if format == FormatHTML {
					validTelegramHTML(t, got)
				}
				for _, current := range strings.Split(got, "\n") {
					// A budget too small for the note gets a cut of the plain
					// note, which has no markup.
					cutNote := strings.HasPrefix(current, "Shortened for this destination: ") || strings.HasPrefix("Shortened for this destination: ", current)
					shortenedNote := note.MatchString(current) || (cutNote && !strings.ContainsAny(current, "<>&*`_\\"))
					if !whole[current] && !shortenedNote {
						t.Fatalf("%s limit %d: cut line %q", format, limit, current)
					}
				}
			}
		}
	}
}

func TestOversizedMessageFailuresArePermanent(t *testing.T) {
	for _, message := range []string{"telegram: Message exceeds the max length", "message exceeds the max length of 4096 bytes", "zulip: message exceeds max size"} {
		err := &DeliveryError{Message: message, Permanent: permanentDeliveryFailure(message, 0)}
		if !IsPermanent(err) {
			t.Fatalf("%q was not permanent", message)
		}
		if got := SafeDeliveryError(err); !strings.Contains(got, "too large") {
			t.Fatalf("%q safe reason=%q", message, got)
		}
	}
	if !permanentDeliveryFailure("", 413) {
		t.Fatal("HTTP 413 was not permanent")
	}
	if IsPermanent(errors.New("dial tcp: connection refused")) || IsPermanent(&DeliveryError{Message: "HTTP 503"}) {
		t.Fatal("transient failure was classified as permanent")
	}
}
