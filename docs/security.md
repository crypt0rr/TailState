# Security

This page describes how TailState protects its credentials, administrator
access, and machine access. To report a vulnerability, follow
[SECURITY.md](../SECURITY.md). Deployment hardening (container, Compose, and
HTTPS proxy) is described in [Operations](operations.md#https-and-reverse-proxies).

## Encryption and secrets

OAuth secrets, the Tailscale webhook secret, every Shoutrrr destination URL, and the evidence-ledger private key are encrypted with AES-256-GCM using `secrets/tailstate_master_key`, each bound to its storage location. Destination credentials and upstream provider response bodies are never echoed into HTML, logs, persisted delivery errors, or the history ledger; delivery history keeps only bounded, provider-independent status reasons. Normalized history snapshots are retained for 30 days, exclude volatile fields, and replace known secret values with one-way fingerprints so presence and rotation remain auditable without exposing the value. OAuth access tokens exist only in memory. Back up the master key separately: TailState intentionally refuses to start if the key is missing or incorrect, and encrypted settings and signed history cannot be recovered without it.

## Master-key rotation

The master key protects OAuth credentials, notification URLs, webhook secrets,
and the evidence signing key. Rotate it while the service is stopped so no
writer can race the transaction:

```console
openssl rand -base64 32 > secrets/tailstate_master_key.new
docker compose stop tailstate
docker compose run --rm \
  -v "$PWD/secrets:/keys:ro" \
  tailstate admin rekey -new-key-file /keys/tailstate_master_key.new
mv secrets/tailstate_master_key secrets/tailstate_master_key.old
mv secrets/tailstate_master_key.new secrets/tailstate_master_key
sudo chown 10001:10001 secrets/tailstate_master_key
sudo chmod 400 secrets/tailstate_master_key
docker compose up -d tailstate
```

The command re-encrypts all protected values in one transaction and preserves
the evidence signing identity. If it fails, the old key remains valid; do not
replace the configured key file until the command reports success. Keep the old
key and a verified database backup until the new deployment has been checked.
Like `admin compact`, `admin rekey` takes the service lock on
`tailstate.db.lock` and refuses to run (exit code `1`) while `serve` holds it,
because a running service keeps the old key in memory and would seal values it
saves afterwards under that key.

`admin rekey` never creates or migrates a database. It reads and checks the
replacement key before it opens anything, then refuses a missing database and
a database whose schema is older than the running release (exit code `1`), so
a mistyped data directory cannot produce an empty database with a fresh key.
For an older schema, start the current release once to migrate the database
(after a verified backup), stop it, and rotate again.

If a notification destination's URL still cannot be decrypted with the current
key (for example a destination saved by a service that kept running through a
rotation on a host without `flock(2)`), its notifications are dead-lettered
with a reason naming the destination, and delivery to every other destination
continues. Settings and the Status page's **Delivery by destination** table
flag the destination; enter its URL again under **Edit destination** (then
retry its dead letters), or disable or remove it.

Each encrypted value is bound to the row and column that stores it (AES-GCM
additional data), so a ciphertext copied to another row or column fails to
decrypt instead of, for example, redirecting one destination to another's URL.
Values written by releases before this binding use the older unbound format;
they stay readable, and are rewritten in the bound format when changed or when
`admin rekey` runs. Rekey also accepts the current key file
(`-new-key-file` pointing at the configured key) to upgrade every value without
rotating the key.

## Administrator accounts and sessions

New administrator passwords (setup, reset, and the Settings change form) must
be at least 15 characters, counted as characters rather than bytes, at most
256 characters, free of control characters, not a single repeated character
or short pattern, and not on a small embedded list of common passwords
(compared case-insensitively, ignoring spaces, hyphens, underscores, and
dots). The policy is checked first and a failure names the rule that was
broken, so a short password is never reported as a setup or reset token
problem; on the setup and reset forms it is checked before the form's
challenge, so a rejected password does not spend it. Existing passwords are not re-evaluated: an administrator whose
password predates the 15-character minimum can still sign in, and the policy
applies the next time the password is changed.

The **Account security** section of Settings changes the password (the
current password is required, wrong current passwords are throttled like
logins and audited, and in the same transaction every session is signed out
and every active API token is revoked; the browser that made the change is
signed in again with a new session, so the previous session cookie stops
working, and automation must be given new tokens),
lists active sessions with their sign-in, last-activity, and expiry times,
and offers **Sign out all other sessions**. A session lasts at most 12 hours
and ends after 60 minutes without activity. The status page's 30-second
automatic refresh requests `/status?refresh=1`; those requests are
authenticated but do not count as activity, so an unattended status tab
cannot keep a session alive. Sessions are identified in the list (and in the
administrative audit log) by a short prefix of their stored token hash, which
cannot be used to authenticate.

The session cookie is `SameSite=Strict`, so a browser withholds it when a
link on another website, such as a web chat, opens TailState. A signed-in
administrator who follows such a link to Status, History, or Settings still
gets there: when `/login` is opened with a page to return to and without a
session cookie, TailState answers with a small page that reloads the same
address once. That reload starts on TailState's own site, so the browser sends
the cookie. Without a session, the login form appears after that one reload.
The reload needs no JavaScript, never repeats, and is skipped when the
browser's `Sec-Fetch-Site` header says that the navigation started on
TailState's own site. Forms posted from another website still arrive without
the cookie. A browser that blocks automatic page refreshes shows a link to
follow instead.

`Strict-Transport-Security: max-age=31536000` is sent only on requests that
reached TailState over HTTPS: directly over TLS, or through a peer listed in
`TAILSTATE_TRUSTED_PROXIES` whose `X-Forwarded-Proto` says `https`. A
forwarded-proto header from any other peer is ignored. With
`TAILSTATE_COOKIE_SECURE=true` the session and CSRF cookies are named
`__Host-tailstate_session` and `__Host-tailstate_csrf` (Secure, `Path=/`, no
`Domain`), so another host in the same site cannot set or shadow them.
Sessions issued under the unprefixed names before the upgrade (or before
secure cookies were enabled) keep working until they expire; the next
sign-in replaces them, and the two namings are never combined. The
short-lived credential-form challenge cookies keep their page-scoped paths
and therefore their existing names.

## Step-up for persistence-granting actions

Four Settings actions change what TailState keeps or sends, so each needs the
current administrator password, entered again every time, even within an
active session:

- creating an API token (tokens are created only through this form);
- adding a notification destination, or changing an existing destination's
  URL (leave the URL blank to keep it, and no password is needed);
- removing the stored webhook secret (the password is asked for only when a
  secret is stored and the removal is requested);
- adding a mute rule.

Renaming a destination, changing its routing or message format, enabling,
disabling, testing, or removing a destination, and saving monitoring settings
without removing the webhook secret do not need it.

A wrong or missing password refuses the change: nothing is stored or
announced, and the attempt counts against the password change throttle (five
failures per client in 15 minutes, shared with **Change password**). The
refusal is audited as the refused action with outcome `failure` and the
`step_up` field. A correct password proceeds, and the audit record of the
change lists `step_up` among its changed fields. The password is never stored,
logged, or displayed.

## Password reset

Generate a one-time reset token:

```console
docker compose exec tailstate /tailstate admin reset
```

Then open `/reset`. Resetting the password invalidates existing sessions and any
outstanding reset token, and revokes every active API token in the same
transaction, so a token created with a stolen session does not outlive the
recovery; the audit record of the reset lists `api_tokens_revoked` when it
revoked any. Create new tokens for automation afterwards. A signed-in administrator who knows the current
password can instead use **Change password** under **Account security** in
Settings, which needs no shell access. Reset tokens expire after 30 minutes; generate another
token if one expires.

`admin reset` is safe to run while the service is serving: it opens the
existing database without bootstrap DDL, migrations, backfills, or storage
limit writes, writes only the reset token, and waits for the service's write
lock instead of failing with `database is locked`. It never creates a database
(a mistyped `TAILSTATE_DATA_DIR` fails with "database not found") and refuses a
database whose schema is not the current version; start the current release
once, after a verified backup, to migrate it first.

## Credential forms and throttling

Setup, login, and password-reset forms do not reject requests based on
`Origin`, `Referer`, or Fetch Metadata headers because reverse proxies can
rewrite those values. Each credential form also carries an action-bound,
single-use challenge: a signed hidden field bound to a signed per-browser
`SameSite=Strict` cookie. Issuing a form keeps no server-side state, so
unauthenticated page loads cannot evict a pending form, and several tabs in the
same browser can each submit their own form. Only submitted challenges are
remembered (until they expire) so they cannot be replayed. Challenges expire
after five minutes and are invalidated when TailState restarts; reload the page
if a challenge expires or a bookmarked form was opened before a restart. Setup
and reset still require one-time tokens, and authenticated state-changing forms
require CSRF tokens.

Setup, login, and reset submissions are throttled. Each client may fail five
times per action in 15 minutes; IPv6 clients are grouped by their /64 network
because one host can usually use any address in it, while IPv4 clients are
tracked per address. Independently, each action has a global budget of 30
failures per 15 minutes from any mix of sources; beyond it every further
failure doubles the wait (1 s, 2 s, 4 s, ... up to five minutes). A throttled
submission receives `429 Too Many Requests` with a `Retry-After` header (in
seconds) and the form explains the delay. Behind a reverse proxy, list the
proxy in `TAILSTATE_TRUSTED_PROXIES` so clients are throttled individually;
otherwise every user shares the proxy's bucket, and the Settings diagnostics
report `untrusted_forwarded_headers`.
Challenge and credential failures are exposed only through low-cardinality
route/outcome metrics. Secrets, cookies, and request headers are never logged.
The one token the service writes to its log is the one-time setup token: while
the installation is unclaimed, each startup logs a new one, which replaces the
previous one (see the [Quick start](../README.md#quick-start)). `admin reset`
prints its reset token to the command's output, never to the service log.

## Trusted proxies

If the proxy forwards the original client address or terminates TLS, configure
only its actual source address as trusted, for example
`TAILSTATE_TRUSTED_PROXIES=127.0.0.1/32`. TailState ignores
`X-Forwarded-For` and `X-Forwarded-Proto` from every other peer. When a
trusted proxy appends its own header line instead of extending the incoming
one, every line is read as one list in order, so the client address is the
rightmost untrusted address across all lines and the scheme is the last
`X-Forwarded-Proto` value.
Enabling `TAILSTATE_COOKIE_SECURE=true` without a trusted proxy is rejected at
startup because this binary serves plain HTTP and must receive the proxy's
authenticated HTTPS indication.

## Administrative audit trail

TailState records its own security-relevant configuration changes in a
durable `admin_audit` table, so a change made with a stolen session or by an
insider is not silent. One record is written for each sign-in, failed
sign-in, sign-out, setup claim, token password reset (listing
`api_tokens_revoked` when it revoked API tokens), password change (likewise),
password change refused for a wrong current password (outcome `failure`),
every step-up refused for a wrong current password (the refused change with
outcome `failure` and the `step_up` field), and "sign out all other sessions";
for each monitoring settings save that changes something (tailnet, OAuth
client ID, OAuth secret rotation, OAuth scopes,
either polling interval, expiry warning windows or tag filter, webhook secret
set or cleared); for each notification destination added, edited (name, URL,
enabled state, routing, message format), enabled, disabled, or removed (after
the confirmation step); for each mute rule added or removed; for each
read-only API token created or revoked; and for the status page's operator
actions, **Reconcile now** (when the request is accepted, not when the
cooldown refuses it) and **Retry dead letters** (when it requeued at least
one notification). A record holds
the event, time, outcome, the client address (taken from
`X-Forwarded-For` only when the peer is a trusted proxy), a short reference
to the acting session, the affected object as `kind:id`, and the **names** of
the changed fields, including `step_up` when the current password was
re-entered for the change (see [Step-up](#step-up-for-persistence-granting-actions)).
Values are never recorded: the store accepts only the
fixed event vocabulary and identifier-shaped field names, so a URL, secret,
password, or display name cannot be written by mistake. Every record is also
logged as a structured `administrative action` line (`event`, `outcome`,
`client_ip`, `session`, `target`, `fields`) for SIEM collection, and the 25
newest records are listed under **Recent administrative activity** in
Settings. Records are kept for 365 days and removed afterwards by the same
bounded, resumable retention cleanup as other tables
(`tailstate_cleanup_rows_total{table="admin_audit"}`).

One command-line change is recorded as well. `tailstate evidence checkpoint`
writes a record when it chooses another destination for
[ledger checkpoints](evidence.md#ledger-checkpoints) (including the first one)
and when `-clear` turns them off, because either change can end the copy of the
ledger head kept outside the database. The record is written in the same
transaction as the change, names the affected destination, has no client
address, and shows `command-line` in place of a session reference. Its log line
goes to the command's standard error.

Other command-line administration (`tailstate admin reset`, `admin rekey`,
`admin backup`, `admin compact`) is not recorded in the audit table: those
commands run with direct access to the database and master key, outside any
web session, and `admin rekey`/`admin compact` require the service to be
stopped. A password reset token issued by `admin reset` is audited when it is
used on the reset page; the commands report their own result on standard
output or standard error for the operator who ran them.

High-risk changes also send a "TailState configuration changed" system
notification (action, changed field names, object, client address, time) to
every destination that was enabled **before** the change: monitoring
settings changes (including an OAuth identity change, which notifies every
enabled destination and is not dead-lettered by the identity switch),
password resets and changes, mute rules added, API tokens created,
destinations added, destinations turned back on (by the enable action or by
an edit that enables a disabled destination), and destination URL, routing,
disable, and removal changes. A new or re-enabled destination is not among
the recipients, so adding the first destination sends nothing. The notice is
queued in the same transaction as the audit record. A destination change
reads the current destinations first, because that read decides the audit
record and the recipients; if it fails, the change is refused with an error
and nothing is saved. A destination that the change itself disables, removes, or
points at a new URL is notified directly at its current URL before the
change is applied (bounded to 10 seconds and best effort, so an unreachable
destination can still be removed; the outcome is logged), which means
disabling or deleting the last enabled destination still tells that
destination first.

## Read-only API

Machine clients (SIEM, SOAR, compliance pipelines) read TailState through a
small read-only API instead of scraping HTML or sharing the administrator
password. Create a token under **API tokens** in Settings: give it a name,
one or more scopes, an expiry of 30, 90, 180, or 365 days, and the current
administrator password (see [Step-up](#step-up-for-persistence-granting-actions)).
The token (`tsapi_...`) is shown once, on the Settings page the form returns to, and
cannot be displayed again: the form uses Post/Redirect/Get, the secret is held
only in server memory until that page is shown to the session that created
it (at most 60 seconds), and it is never placed in a URL, a cookie, or the
database. Reloading the page does not show it again. Only its SHA-256 hash is
stored. At most 25 tokens can be active at once.
Revoking a token takes effect on the very next request. Expired and revoked
tokens stay listed for 30 days after their expiry and are then removed by
retention cleanup. Creating a token is recorded in the administrative audit
trail and notified to every enabled destination; revoking one is recorded.
A password reset or change revokes every active token (see above).

| Endpoint | Scope | Response |
| --- | --- | --- |
| `GET /api/v1/status` | `status:read` | JSON status: setup and baseline state, notification state, destination counts, outbox and webhook queue counts, resource counts, and collectors with the bounded readiness reasons |
| `GET /api/v1/history` | `history:read` | NDJSON History page (`application/x-ndjson`) |
| `GET /api/v1/evidence` | `evidence:read` | Signed evidence pack, identical to the History download (format version 5), up to 100 batches by default |

```console
curl -fsS -H "Authorization: Bearer $TAILSTATE_API_TOKEN" https://tailstate.example/api/v1/status
curl -fsS -H "Authorization: Bearer $TAILSTATE_API_TOKEN" \
  "https://tailstate.example/api/v1/history?severity=high&limit=50"
```

`/api/v1/history` and `/api/v1/evidence` accept the History page's filters
with the same meaning (`collector`, `event_type`, `resource`, `severity`,
`batch`, and the whole-UTC-day date range `from` and `to` as `YYYY-MM-DD`,
`to` inclusive) and its paging (`cursor` for older batches; history also
accepts `after` for newer batches). A `to` of `9999-12-31` means no end date.
History also accepts `limit` (1 to 100 batches, default 20). Evidence accepts
`limit` as the History download does: the default is the largest pack (100
batches), and a smaller value requests smaller parts.

A `from`, `to`, `severity`, `batch`, `cursor`, `after`, or `limit` value that
is present but not valid is refused with `400` (`invalid_request`) and a
description that names the parameter, instead of being ignored. A query
string that cannot be decoded, for example with a bare `%` or `;` in a value,
is refused in the same way. Severity is not case-sensitive, `cursor=0` and
`after=0` start at the newest batch, a `limit` above 100 is reduced to 100, and
an empty value counts as absent. An unknown `collector` or `event_type` is a
valid filter that matches nothing.
Evidence refuses every `after` value except `0`, because an export only
continues towards older batches.

An evidence pack that is cut short reports `truncated` and the `next_cursor` to
pass as `cursor` for the next part. A single batch that does not fit in a pack
is refused with `413` (`too_large`); the answer names it in `skipped_batches`
and carries the `next_cursor` that continues below it, so a client can export
everything except that batch (see
[Evidence packs](evidence.md#evidence-packs)).

Each history line is either one `{"type":"batch",...}` object (batch metadata,
the ledger sequence and hash, events with field diffs and redacted normalized
snapshots, and per-destination delivery status by destination ID and name)
or the final `{"type":"page",...}` trailer with `has_next`, `next_cursor`, and
a ready-made `next` path towards older batches; `has_prev`, `prev_cursor`, and
a `prev` path towards newer batches (both paths keep the filters and limit);
and the `bytes_read` and `byte_limit` of the History page budget
(`TAILSTATE_HISTORY_PAGE_LIMIT_BYTES`).
A page stops at that budget, so follow `next` until `has_next` is false to
read everything without duplicates. A batch that is larger than the whole
budget on its own fits on no page. The trailer then lists its ID in
`skipped_batches` and sets `truncated`, and `next` and `prev` continue past it,
so every matching batch is either returned or named exactly once. Read a named
batch in parts with `batch=<id>` and a narrower filter such as `collector` or
`resource`.

Each response is built completely before it is sent. Token checks, status,
history, and evidence are pure reads served from the read-only database pool,
so the API keeps answering while a collector or cleanup holds the writer; the
once-a-minute "last used" update is best effort and bounded.

Only `Authorization: Bearer <token>` authenticates the API; browser session
cookies do not. A missing, unknown, revoked, or expired token receives `401`
with a `WWW-Authenticate: Bearer` challenge, a token without the endpoint's
scope receives `403` (`insufficient_scope`), and errors are JSON
(`{"error":...,"error_description":...}`). Each token may make 60 requests per
minute; beyond that, and after five failed authentications per client in 15
minutes, requests receive `429` with `Retry-After`. Failed guesses never
block a valid token. Responses never include destination URLs, OAuth or
webhook secrets, collector error text, or token values: destinations appear
only as counts or by ID and display name.

Multiple user accounts with roles (for example administrator and viewer) and
OIDC sign-in are out of scope for this release and remain future work; the
API tokens are the supported way to give read-only access without sharing
the administrator password.
