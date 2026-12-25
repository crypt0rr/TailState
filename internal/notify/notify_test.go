package notify

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestConvertLegacyMattermostURLs(t *testing.T) {
	native, err := ConvertLegacyMattermostURL("https://mattermost.example/hooks/token")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(native, "mattermost://TailState@mattermost.example/token?") || !strings.Contains(native, "icon=%3Asatellite%3A") {
		t.Fatalf("unexpected native URL: %s", native)
	}

	generic, err := ConvertLegacyMattermostURL("http://mattermost.example/custom/hooks/token")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"generic://mattermost.example/custom/hooks/token", "template=json", "messagekey=text", "%24username=TailState", "%24icon_emoji=%3Asatellite%3A", "disabletls=true"} {
		if !strings.Contains(generic, want) {
			t.Fatalf("generic URL %q does not contain %q", generic, want)
		}
	}
}

func TestValidateAndRedact(t *testing.T) {
	if err := Validate("not-a-shoutrrr-url"); err == nil {
		t.Fatal("expected invalid URL")
	} else if strings.Contains(err.Error(), "not-a-shoutrrr-url") {
		t.Fatalf("validation error echoed URL: %s", err)
	}
	if got := RedactURL("mattermost://TailState:secret@host.example:8443/token?icon=satellite"); got != "mattermost://host.example:8443" {
		t.Fatalf("unexpected redaction: %s", got)
	}
	message := sanitize(`request failed for https://host.example/hooks/super-secret-token`, "mattermost://TailState@host.example/super-secret-token")
	if strings.Contains(message, "super-secret-token") {
		t.Fatalf("token leaked from transformed service URL: %s", message)
	}
	queryMessage := sanitize("upstream rejected token=SUPERSECRET123 for hooks.example.com", "generic://hooks.example.com/post?token=SUPERSECRET123&template=json")
	if strings.Contains(queryMessage, "SUPERSECRET123") {
		t.Fatalf("query credential leaked through sanitization: %s", queryMessage)
	}
}

// TestRedactURLHidesCredentialHosts is R-062's acceptance criterion: a
// service whose URL host is its credential is shown as scheme://<redacted>,
// in the Settings list and in validation errors, while a server host is kept.
func TestRedactURLHidesCredentialHosts(t *testing.T) {
	const secret = "k3yS3cr3tV4lue"
	for raw, want := range map[string]string{
		"pushbullet://o." + secret + "/device":       "pushbullet://<redacted>",
		"ifttt://" + secret + "/?events=tailstate":   "ifttt://<redacted>",
		"wecom://" + secret:                          "wecom://<redacted>",
		"notifiarr://" + secret + "?channel=1":       "notifiarr://<redacted>",
		"IFTTT://" + secret + "/?events=tailstate":   "ifttt://<redacted>",
		"mattermost://host.example:8443/" + secret:   "mattermost://host.example:8443",
		"pushover://shoutrrr:" + secret + "@userkey": "pushover://userkey",
	} {
		if got := RedactURL(raw); got != want {
			t.Errorf("RedactURL(%q)=%q, want %q", raw, got, want)
		}
	}
	err := Validate("ifttt://" + secret + "/")
	if err == nil {
		t.Fatal("IFTTT URL without events was accepted")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), secret[:6]) || !strings.Contains(err.Error(), "ifttt://<redacted>") {
		t.Fatalf("validation error leaks the webhook key: %v", err)
	}
}

func TestDestinationURLRedactsEncodedComponents(t *testing.T) {
	encodedQueryMessage := sanitize("provider rejected SUPER%2FSECRET%2B123", "generic://hooks.example.com/post?token=SUPER%2FSECRET%2B123&template=json")
	if strings.Contains(encodedQueryMessage, "SUPER%2FSECRET%2B123") || strings.Contains(encodedQueryMessage, "SUPER/SECRET+123") {
		t.Fatalf("percent-encoded query credential leaked through sanitization: %s", encodedQueryMessage)
	}
	encodedComponentMessage := sanitize(
		"provider rejected /hooks/super%2Fsecret fragment%2Fcredential SECRETKEY=1",
		"generic://hooks.example.com/hooks/super%2Fsecret?SECRETKEY=1#fragment%2Fcredential",
	)
	for _, secret := range []string{"super%2Fsecret", "super/secret", "fragment%2Fcredential", "fragment/credential", "SECRETKEY"} {
		if strings.Contains(encodedComponentMessage, secret) {
			t.Fatalf("encoded URL component %q leaked through sanitization: %s", secret, encodedComponentMessage)
		}
	}
	doubleEncodedMessage := sanitize(
		"provider rejected SECRET/VALUE and /hooks/DOUBLE/PATH",
		"generic://hooks.example.com/hooks/DOUBLE%252FPATH?token=SECRET%252FVALUE",
	)
	for _, secret := range []string{"SECRET/VALUE", "SECRET%2FVALUE", "DOUBLE/PATH", "DOUBLE%2FPATH"} {
		if strings.Contains(doubleEncodedMessage, secret) {
			t.Fatalf("repeatedly encoded URL component %q leaked through sanitization: %s", secret, doubleEncodedMessage)
		}
	}
}

func TestSendGenericWebhook(t *testing.T) {
	var body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		buf := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(buf)
		body = string(buf)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	serviceURL := strings.Replace(server.URL, "http://", "generic://", 1) + "?disabletls=true&template=json&messagekey=text&%24username=TailState&%24icon_emoji=%3Asatellite%3A"
	if err := New().Send(context.Background(), serviceURL, "hello"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"text":"hello"`, `"username":"TailState"`, `"icon_emoji":":satellite:"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("payload %q missing %q", body, want)
		}
	}
}

// TestUnknownURLKeysAreRejected guards the statement in docs/notifications.md
// that a misspelled query key is refused when a destination is saved, except
// for the services that accept any key.
func TestUnknownURLKeysAreRejected(t *testing.T) {
	const unknown = "tailstateunknown=1"
	for _, serviceURL := range []string{
		discordURL + "?", slackURL + "?", telegramURL + "&", gotifyURL + "?", pushoverURL + "?", ntfyURL + "?", pushbulletURL + "?",
		teamsURL + "&", wecomURL + "?", opsgenieURL + "?",
		"mattermost://mattermost.example/hooktoken?",
		"matrix://:token@matrix.example/?rooms=!room:matrix.example&",
		"notifiarr://apikey?channel=123456789&",
		"rocketchat://rocketchat.example/token/token2?",
		"zulip://bot%40example.com:key@zulip.example/?stream=ops&",
		"mqtt://broker.example/topic?",
		"smtp://mail.example:25/?from=a@example.com&to=b@example.com&",
	} {
		if err := Validate(strings.TrimRight(serviceURL, "?&")); err != nil {
			t.Fatalf("sample URL is invalid: %v", err)
		}
		if err := Validate(serviceURL + unknown); err == nil {
			t.Errorf("%s accepts an unknown query key", RedactURL(serviceURL))
		}
	}
	for _, serviceURL := range []string{"generic://hooks.example/x?", "logger://?", googleChatURL + "&"} {
		if err := Validate(serviceURL + unknown); err != nil {
			t.Errorf("%s no longer accepts any query key: %v", RedactURL(serviceURL), err)
		}
	}
}

// TestSkipTLSVerifyDoesNotDisableVerification proves that a skiptlsverify=yes
// in the URL of an HTTP service is accepted but changes nothing: TailState's
// own HTTP client is used, and it never sends a message to a server whose
// certificate it cannot verify.
func TestSkipTLSVerifyDoesNotDisableVerification(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "https://")
	for _, serviceURL := range []string{
		"generic://" + host + "/x?skiptlsverify=yes",
		"gotify://" + host + "/Aabcdefghijklmn?skiptlsverify=yes",
		"mattermost://" + host + "/token?skiptlsverify=yes",
		"ntfy://" + host + "/topic?skiptlsverify=yes",
	} {
		if err := Validate(serviceURL); err != nil {
			t.Fatalf("%s: %v", RedactURL(serviceURL), err)
		}
		if err := New().Send(context.Background(), serviceURL, "hello"); err == nil {
			t.Errorf("%s was sent to a server with an untrusted certificate", RedactURL(serviceURL))
		}
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("a server with an untrusted certificate received %d requests", got)
	}
}

func TestSendNativeMattermostWebhook(t *testing.T) {
	var path, body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		defer r.Body.Close()
		buf := make([]byte, r.ContentLength)
		_, _ = r.Body.Read(buf)
		body = string(buf)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	parsed := strings.TrimPrefix(server.URL, "http://")
	serviceURL := "mattermost://TailState@" + parsed + "/token?disabletls=true&icon=%3Asatellite%3A"
	if err := New().Send(context.Background(), serviceURL, "hello"); err != nil {
		t.Fatal(err)
	}
	if path != "/hooks/token" || !strings.Contains(body, `"text":"hello"`) || !strings.Contains(body, `"username":"TailState"`) || !strings.Contains(body, `"icon_emoji":":satellite:"`) {
		t.Fatalf("unexpected Mattermost request path=%q body=%q", path, body)
	}
}

func TestSendDoesNotFollowRedirect(t *testing.T) {
	redirected := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected = true }))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer server.Close()
	serviceURL := strings.Replace(server.URL, "http://", "generic://", 1) + "?disabletls=true"
	if err := New().Send(context.Background(), serviceURL, "hello"); err == nil {
		t.Fatal("expected redirect response to fail")
	}
	if redirected {
		t.Fatal("sender followed redirect")
	}
}
