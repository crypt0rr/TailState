// Package diagnostics contains safe, operator-facing deployment checks.
//
// Reports intentionally contain only effective listener/origin metadata and
// bounded remediation text. They must never include credentials, raw proxy
// headers, or provider URLs.
package diagnostics

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/crypt0rr/tailstate/internal/boot"
	"github.com/crypt0rr/tailstate/internal/store"
)

// Severity is the impact level of a diagnostic finding.
type Severity string

const (
	SeverityInfo    Severity = "info"
	SeverityWarning Severity = "warning"
	SeverityError   Severity = "error"
)

// Finding is a safe, actionable deployment observation.
type Finding struct {
	Code        string   `json:"code"`
	Severity    Severity `json:"severity"`
	Summary     string   `json:"summary"`
	Remediation string   `json:"remediation"`
}

// RequestInfo contains sanitized information about the request's effective
// public origin. It deliberately omits raw Origin, Referer, and forwarded
// header values.
type RequestInfo struct {
	Origin           string `json:"origin,omitempty"`
	Scheme           string `json:"scheme,omitempty"`
	ForwardedProto   string `json:"forwarded_proto,omitempty"`
	PeerTrustedProxy bool   `json:"peer_trusted_proxy"`
	ForwardedHeaders bool   `json:"forwarded_headers"`
}

// Runtime describes the non-secret state needed for operator diagnostics.
type Runtime struct {
	Configured             bool
	BaselineReady          bool
	BaselineDegraded       bool
	BaselineReason         string
	Destinations           int
	EnabledDestinations    int
	DestinationProblems    []DestinationProblem
	DatabaseMissing        bool
	SchemaVersion          int
	SchemaMigrationPending bool
	EvidenceCheckpoints    store.EvidenceCheckpointState
	Storage                StorageRuntime
}

// DestinationProblem names an enabled notification destination whose stored
// URL cannot deliver. Reason is a fixed text and never holds the URL.
type DestinationProblem struct {
	ID     int64
	Name   string
	Reason string
}

// StorageProfile is a safe, comparable view of the configured persistence
// ceilings. It contains limits only; no provider payloads or credentials.
type StorageProfile struct {
	SnapshotLimitBytes    int64 `json:"snapshot_limit_bytes"`
	EventValueLimitBytes  int64 `json:"event_value_limit_bytes"`
	HistoryPageLimitBytes int64 `json:"history_page_limit_bytes"`
	RejectLimitBytes      int64 `json:"reject_limit_bytes"`
	DatabaseLimitBytes    int64 `json:"database_limit_bytes"`
}

// StorageRuntime is a safe, low-cardinality view of the persistence
// guardrails. It contains sizes and counters only; provider payloads and
// destination credentials are intentionally absent.
type StorageRuntime struct {
	SnapshotLimitBytes    int64
	EventValueLimitBytes  int64
	HistoryPageLimitBytes int64
	RejectLimitBytes      int64
	DatabaseLimitBytes    int64
	DatabaseBytes         int64
	// DatabaseUsedBytes excludes free pages; StoragePressure is based on it.
	DatabaseUsedBytes       int64
	DatabaseFreelistPages   int64
	DatabaseFreeBytes       int64
	DatabaseFileBytes       int64
	DatabaseWALBytes        int64
	DatabaseSHMBytes        int64
	DatabasePhysicalBytes   int64
	StoragePressure         float64
	SnapshotTruncations     uint64
	EventValueTruncations   uint64
	HistoryPageTruncations  uint64
	OversizedWritesRejected uint64
	// LimitNotEnforced is set by the serving process when SQLite's active
	// page ceiling is larger than the configured database budget.
	LimitNotEnforced  bool            `json:"limit_not_enforced,omitempty"`
	ConfiguredProfile *StorageProfile `json:"configured_profile,omitempty"`
	PersistedProfile  *StorageProfile `json:"persisted_profile,omitempty"`
}

// reclaimableFindingBytes is the smallest amount of free space worth an
// informational compaction hint.
const reclaimableFindingBytes = 8 << 20

// Report is the complete safe deployment report.
type Report struct {
	State             string         `json:"state"`
	Listener          string         `json:"listener"`
	CookieSecure      bool           `json:"cookie_secure"`
	TrustedProxyCount int            `json:"trusted_proxy_count"`
	DatabaseMissing   bool           `json:"database_missing,omitempty"`
	SchemaVersion     int            `json:"schema_version,omitempty"`
	Request           RequestInfo    `json:"request"`
	Findings          []Finding      `json:"findings"`
	Storage           StorageRuntime `json:"storage"`
}

// Build evaluates static configuration, optional runtime state, and (when
// supplied) the current HTTP request. The request is used only to derive
// sanitized origin metadata and proxy findings.
func Build(config boot.Config, runtime Runtime, request *http.Request) Report {
	report := Report{
		State:             "ok",
		Listener:          config.ListenAddr,
		CookieSecure:      config.CookieSecure,
		TrustedProxyCount: len(config.TrustedProxies),
		DatabaseMissing:   runtime.DatabaseMissing,
		SchemaVersion:     runtime.SchemaVersion,
		Findings:          make([]Finding, 0, 8),
		Storage:           runtime.Storage,
	}

	add := func(f Finding) {
		report.Findings = append(report.Findings, f)
		if f.Severity == SeverityError {
			report.State = "error"
		} else if f.Severity == SeverityWarning && report.State == "ok" {
			report.State = "warning"
		}
	}

	if config.ContainerWildcardListener() {
		add(Finding{
			Code:     "container_listener",
			Severity: SeverityInfo,
			Summary:  "The container image listens on all container interfaces; Docker port publishing decides who can reach it.",
			Remediation: "Keep the published port on 127.0.0.1 (the Compose default), or put TailState behind an HTTPS proxy and enable " +
				"TAILSTATE_COOKIE_SECURE=true before publishing it more widely.",
		})
	} else if config.InsecureHTTPListener() {
		add(Finding{
			Code:     "plaintext_public_listener",
			Severity: SeverityWarning,
			Summary:  "The authenticated UI is exposed on a non-loopback plaintext listener.",
			Remediation: "Bind TAILSTATE_LISTEN_ADDR to loopback, or put TailState behind an HTTPS proxy and enable " +
				"TAILSTATE_COOKIE_SECURE=true.",
		})
	}
	if config.CookieSecure && len(config.TrustedProxies) == 0 {
		add(Finding{
			Code:        "secure_cookie_without_proxy",
			Severity:    SeverityError,
			Summary:     "Secure cookies are enabled but no trusted HTTPS proxy is configured.",
			Remediation: "Set TAILSTATE_TRUSTED_PROXIES to the proxy's actual source address, or disable secure cookies only for a local HTTP deployment.",
		})
	}
	if _, ok := os.LookupEnv("TAILSTATE_BIND_ADDRESS"); ok {
		add(Finding{
			Code:        "compose_publish_address",
			Severity:    SeverityInfo,
			Summary:     "TAILSTATE_BIND_ADDRESS controls the Compose host port, not the process listener.",
			Remediation: "Use TAILSTATE_LISTEN_ADDR to change the address served by the TailState process.",
		})
	}
	if runtime.DatabaseMissing {
		add(Finding{
			Code:        "database_missing",
			Severity:    SeverityInfo,
			Summary:     "The TailState database has not been initialized.",
			Remediation: "Start TailState once to initialize its database, then complete the setup flow at /setup.",
		})
	}
	if runtime.SchemaMigrationPending {
		add(Finding{
			Code:        "database_migration_pending",
			Severity:    SeverityWarning,
			Summary:     "The database uses an older supported schema and needs a service migration.",
			Remediation: "Stop TailState, create a verified database backup, then start the current release to run its migration.",
		})
	}

	if !runtime.Configured {
		add(Finding{
			Code:        "installation_incomplete",
			Severity:    SeverityInfo,
			Summary:     "The installation has not been claimed and monitoring is not configured.",
			Remediation: "Open /setup locally or through the configured HTTPS proxy and complete the initial setup.",
		})
	} else {
		if !runtime.BaselineReady {
			add(Finding{
				Code:        "baseline_pending",
				Severity:    SeverityInfo,
				Summary:     "Monitoring is configured but no usable baseline is ready yet.",
				Remediation: "Keep the service running and check /readyz for bounded collector progress details.",
			})
		}
		if runtime.BaselineDegraded {
			add(Finding{
				Code:        "baseline_degraded",
				Severity:    SeverityWarning,
				Summary:     "Monitoring has a baseline but one or more collectors are degraded.",
				Remediation: "Review the authenticated Status page and collector health; upstream error details remain out of unauthenticated responses.",
			})
		}
		switch NotificationStateFor(runtime.Configured, runtime.Destinations, runtime.EnabledDestinations) {
		case NotificationsNoDestinations:
			add(Finding{
				Code:        "notifications_no_destinations",
				Severity:    SeverityWarning,
				Summary:     "Monitoring is configured but no notification destination exists, so notifications are paused.",
				Remediation: "Add and enable a destination in Settings; monitoring and history continue while delivery is paused.",
			})
		case NotificationsPaused:
			add(Finding{
				Code:        "notifications_paused",
				Severity:    SeverityWarning,
				Summary:     "All notification destinations are disabled, so notifications are paused.",
				Remediation: "Enable at least one destination in Settings; monitoring and history continue while delivery is paused.",
			})
		}
	}
	if checkpoint, found := checkpointFinding(runtime.EvidenceCheckpoints); found {
		add(checkpoint)
	}
	for _, problem := range runtime.DestinationProblems {
		add(Finding{
			Code:        "notification_destination_unusable",
			Severity:    SeverityWarning,
			Summary:     fmt.Sprintf("Notification destination %q cannot deliver: %s.", problem.Name, problem.Reason),
			Remediation: "Edit the destination in Settings, enter its URL in the provider's current format, and send a test. Otherwise disable or remove it.",
		})
	}
	if runtime.Storage.DatabaseLimitBytes > 0 && runtime.Storage.StoragePressure >= 0.9 {
		severity := SeverityWarning
		summary := "TailState storage is approaching its configured database budget."
		remediation := "Review retention and history exports, then increase the database budget or move the data directory before writes are rejected."
		if runtime.Storage.StoragePressure >= 1 {
			severity = SeverityError
			summary = "TailState storage is at or above its configured database budget."
			remediation = "Increase the database budget or reclaim retained history before collecting more data."
		}
		add(Finding{Code: "storage_pressure", Severity: severity, Summary: summary, Remediation: remediation})
	}
	compactionNeeded := runtime.Storage.DatabaseFreeBytes > 0 && runtime.Storage.DatabaseLimitBytes > 0 && runtime.Storage.DatabaseBytes > runtime.Storage.DatabaseLimitBytes
	if runtime.Storage.LimitNotEnforced && compactionNeeded {
		// SQLite cannot lower its page ceiling below the current file size,
		// so a budget lowered below a file that still holds free pages is
		// enforced at the file size until the free pages are released.
		add(Finding{
			Code:        "storage_compaction_needed",
			Severity:    SeverityWarning,
			Summary:     "The database file is larger than the configured budget because it holds free pages; the budget is enforced at the current file size until the database is compacted.",
			Remediation: "Stop TailState, run `tailstate admin compact`, and start it again. On a systemd install, run the command as root with `sudo`; docs/operations.md gives the exact invocation.",
		})
	} else if runtime.Storage.LimitNotEnforced {
		add(Finding{
			Code:        "storage_limit_not_enforced",
			Severity:    SeverityError,
			Summary:     "SQLite is not enforcing the configured database budget on the active connection.",
			Remediation: "Restart TailState so the configured page ceiling is reapplied, and report the issue with the TailState version.",
		})
	} else if runtime.Storage.DatabaseFreeBytes >= reclaimableFindingBytes && runtime.Storage.DatabaseFreeBytes*4 >= runtime.Storage.DatabaseBytes {
		add(Finding{
			Code:        "storage_reclaimable",
			Severity:    SeverityInfo,
			Summary:     "At least a quarter of the database file is free pages left by retention.",
			Remediation: "SQLite reuses free pages before growing the file. To return them to the filesystem, stop TailState, run `tailstate admin compact` (on a systemd install, as root with `sudo`; see docs/operations.md), and start it again.",
		})
	}

	if request != nil {
		report.Request = requestInfo(config, request)
		if report.Request.ForwardedHeaders && !report.Request.PeerTrustedProxy {
			add(Finding{
				Code:        "untrusted_forwarded_headers",
				Severity:    SeverityWarning,
				Summary:     "The request supplied forwarded headers from a peer that is not trusted.",
				Remediation: "Trust only the reverse proxy's actual source address in TAILSTATE_TRUSTED_PROXIES; TailState will ignore forwarded headers from other peers.",
			})
		}
		if config.CookieSecure && report.Request.Scheme != "https" {
			add(Finding{
				Code:        "https_forward_missing",
				Severity:    SeverityError,
				Summary:     "The current request does not look HTTPS even though secure cookies are enabled.",
				Remediation: "Preserve the public Host and send X-Forwarded-Proto: https from a trusted proxy, or access the local HTTP listener directly during setup.",
			})
		}
	}

	return report
}

// checkpointFinding returns the finding for ledger checkpoints that stopped or
// did not arrive. The other states need no action.
func checkpointFinding(state store.EvidenceCheckpointState) (Finding, bool) {
	switch state {
	case store.EvidenceCheckpointIntegrityError:
		return Finding{
			Code:        "evidence_checkpoint_integrity_error",
			Severity:    SeverityError,
			Summary:     "The evidence ledger no longer holds the entry of the last checkpoint, or the record of that checkpoint is unreadable, so no checkpoint is sent.",
			Remediation: "Keep a copy of the data directory, then run `tailstate evidence audit` with -min-sequence and -expect-head from a checkpoint notification you received.",
		}, true
	case store.EvidenceCheckpointDestinationUnavailable:
		return Finding{
			Code:        "evidence_checkpoint_destination_unavailable",
			Severity:    SeverityWarning,
			Summary:     "The notification destination chosen for evidence ledger checkpoints is disabled or removed, so no checkpoint is sent.",
			Remediation: "Enable the destination in Settings, or choose another with `tailstate evidence checkpoint -destination-id N`. Run `tailstate evidence checkpoint` to list the IDs.",
		}, true
	case store.EvidenceCheckpointFailed:
		return Finding{
			Code:        "evidence_checkpoint_failed",
			Severity:    SeverityWarning,
			Summary:     "The last evidence ledger checkpoint was not delivered: its notification was dead-lettered.",
			Remediation: "Find the cause in Delivery by destination on the Status page and fix the destination. TailState sends the checkpoint again, at most every six hours.",
		}, true
	case store.EvidenceCheckpointUnknown:
		return Finding{
			Code:        "evidence_checkpoint_unknown",
			Severity:    SeverityInfo,
			Summary:     "It is not known whether the last evidence ledger checkpoint was delivered.",
			Remediation: "Look for it at the destination. The next checkpoint, sent when the ledger advances, has a known outcome; `tailstate evidence checkpoint -repeat-days N` also sends one while the ledger is idle.",
		}, true
	default:
		return Finding{}, false
	}
}

// NotificationState is the delivery state shared by the Settings page,
// deployment diagnostics, and metrics so the three surfaces always agree.
type NotificationState string

const (
	// NotificationsUnconfigured: monitoring has not been configured yet.
	NotificationsUnconfigured NotificationState = "unconfigured"
	// NotificationsNoDestinations: configured, but no destination exists.
	NotificationsNoDestinations NotificationState = "no_destinations"
	// NotificationsPaused: destinations exist but every one is disabled.
	NotificationsPaused NotificationState = "paused"
	// NotificationsActive: at least one destination is enabled.
	NotificationsActive NotificationState = "active"
)

// NotificationStates lists every state in a stable order.
var NotificationStates = []NotificationState{NotificationsUnconfigured, NotificationsNoDestinations, NotificationsPaused, NotificationsActive}

// NotificationStateFor classifies notification delivery. Enabled
// destinations make delivery active even before monitoring is configured.
func NotificationStateFor(configured bool, destinations, enabled int) NotificationState {
	switch {
	case enabled > 0:
		return NotificationsActive
	case !configured:
		return NotificationsUnconfigured
	case destinations == 0:
		return NotificationsNoDestinations
	default:
		return NotificationsPaused
	}
}

// Paused reports whether a configured installation is not delivering
// notifications, either because no destination exists or all are disabled.
func (s NotificationState) Paused() bool {
	return s == NotificationsNoDestinations || s == NotificationsPaused
}

// HasErrors reports whether the report contains a blocking finding.
func (r Report) HasErrors() bool {
	return r.State == "error"
}

func requestInfo(config boot.Config, request *http.Request) RequestInfo {
	info := RequestInfo{}
	info.PeerTrustedProxy = trustedProxy(config, remoteIP(request))
	forwardedProto := firstForwardedValue(request.Header.Get("X-Forwarded-Proto"))
	info.ForwardedProto = forwardedProto
	info.ForwardedHeaders = strings.TrimSpace(request.Header.Get("X-Forwarded-Proto")) != "" || strings.TrimSpace(request.Header.Get("X-Forwarded-For")) != ""

	info.Scheme = "http"
	if request.TLS != nil || (info.PeerTrustedProxy && strings.EqualFold(forwardedProto, "https")) {
		info.Scheme = "https"
	}
	if host := sanitizedHost(request.Host); host != "" {
		info.Origin = (&url.URL{Scheme: info.Scheme, Host: host}).String()
	}
	return info
}

func remoteIP(request *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(request.RemoteAddr))
	if err == nil {
		return host
	}
	return strings.TrimSpace(request.RemoteAddr)
}

func trustedProxy(config boot.Config, raw string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	for _, prefix := range config.TrustedProxies {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func firstForwardedValue(raw string) string {
	value := strings.TrimSpace(strings.Split(raw, ",")[0])
	if value == "http" || value == "https" {
		return value
	}
	return ""
}

func sanitizedHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse("//" + raw)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return ""
	}
	hostname := parsed.Hostname()
	if hostname == "" {
		return ""
	}
	port := parsed.Port()
	if port == "" {
		return hostname
	}
	value, err := strconv.Atoi(port)
	if err != nil || value < 1 || value > 65535 {
		return ""
	}
	return net.JoinHostPort(hostname, port)
}
