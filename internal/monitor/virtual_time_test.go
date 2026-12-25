package monitor

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/crypt0rr/tailstate/internal/store"
	"github.com/crypt0rr/tailstate/internal/tailscale"
)

// virtualTailnet is a tailnet API for scheduler tests that run in a synctest
// bubble. There the clock is virtual: it jumps to the next timer as soon as
// every goroutine waits, so hours pass in milliseconds and no test depends on
// the speed of the machine. A network connection would stop the clock, so the
// requests are answered in process.
type virtualTailnet struct {
	mu       sync.Mutex
	start    time.Time
	requests map[string][]time.Duration
	// broken paths answer with a server error.
	broken map[string]bool
	// username is the only user, so changing it changes the inventory.
	username string
	// onServe is called for every request before it is answered.
	onServe func(path string)
}

func newVirtualTailnet(t *testing.T) *virtualTailnet {
	t.Helper()
	api := &virtualTailnet{start: time.Now(), requests: map[string][]time.Duration{}, broken: map[string]bool{}, username: "alice"}
	previous := http.DefaultTransport
	http.DefaultTransport = api
	t.Cleanup(func() { http.DefaultTransport = previous })
	return api
}

func (a *virtualTailnet) RoundTrip(request *http.Request) (*http.Response, error) {
	if err := request.Context().Err(); err != nil {
		return nil, err
	}
	recorder := httptest.NewRecorder()
	a.ServeHTTP(recorder, request)
	response := recorder.Result()
	response.Request = request
	return response, nil
}

func (a *virtualTailnet) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/oauth/token" {
		_, _ = w.Write([]byte(`{"access_token":"access","expires_in":360000}`))
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v2/")
	a.mu.Lock()
	a.requests[path] = append(a.requests[path], time.Since(a.start))
	broken, username, onServe := a.broken[path], a.username, a.onServe
	a.mu.Unlock()
	if onServe != nil {
		onServe(path)
	}
	if broken {
		http.Error(w, "broken", http.StatusInternalServerError)
		return
	}
	switch path {
	case "tailnet/-/devices":
		_, _ = w.Write([]byte(`{"devices":[{"id":"d1","hostname":"one"},{"id":"d2","hostname":"two"}]}`))
	case "tailnet/-/users":
		_, _ = w.Write([]byte(`{"users":[{"id":"u1","loginName":"` + username + `"}]}`))
	case "tailnet/-/webhooks":
		_, _ = w.Write([]byte(`{"webhooks":[]}`))
	case "device/d1/attributes", "device/d1/device-invites", "device/d2/attributes", "device/d2/device-invites":
		_, _ = w.Write([]byte(`{}`))
	default:
		http.NotFound(w, r)
	}
}

// set changes how the API answers.
func (a *virtualTailnet) set(change func(*virtualTailnet)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	change(a)
}

// seen returns when path was requested, as time since the test started.
func (a *virtualTailnet) seen(path string) []time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]time.Duration(nil), a.requests[path]...)
}

func (a *virtualTailnet) client() *tailscale.Client {
	return tailscale.New("http://tailnet.example/api/v2", "http://tailnet.example/oauth/token", "test", tailscale.Credentials{Tailnet: "-", ClientID: "client", ClientSecret: "secret"})
}

func (a *virtualTailnet) engine(st *store.Store) *Engine {
	return New(st, "http://tailnet.example/api/v2", "http://tailnet.example/oauth/token", "test", &scriptedSender{})
}

// wait lets virtual time pass and returns once the scheduler is idle again.
func wait(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

// hourlyStore returns a store that polls every collector once an hour, so any
// earlier request comes from a retry.
func hourlyStore(t *testing.T) (*store.Store, store.Settings, *sql.DB) {
	t.Helper()
	st, settings, db := monitorTestStoreWithDB(t)
	settings.DeviceInterval, settings.InventoryInterval = time.Hour, time.Hour
	if _, err := st.SaveSettings(t.Context(), settings); err != nil {
		t.Fatal(err)
	}
	settings, err := st.Settings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return st, settings, db
}

// runScheduler starts the scheduler and returns after its initial poll. The
// test stops it when it ends.
func runScheduler(t *testing.T, engine *Engine) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		engine.scheduler(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	synctest.Wait()
}
