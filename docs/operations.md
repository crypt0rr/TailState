# Operating TailState

This page covers running TailState in production: persistence, remote
access, the web interface, health checks, the command line, diagnostics,
backup and restore, and storage. The [README](../README.md#quick-start)
has the quick start and the configuration summary;
[UPGRADING.md](../UPGRADING.md) has the upgrade and rollback procedure.

## Container and persistence

Compose creates the Docker-managed `tailstate-data` volume and stores `/data/tailstate.db` there. Snapshots, events, baseline state, sessions, and the delivery outbox survive container replacement. The image creates `/data` as `0700`, the process runs with a `077` umask, and the database and its `-wal`/`-shm` sidecars are kept at `0600` (including sidecars left by an unclean shutdown). An existing host directory is not re-permissioned; restrict a bind-mounted data directory to the service user yourself.

The image is scratch-based, runs as UID/GID `10001`, uses a read-only root filesystem, drops every Linux capability, and publishes the UI only on `127.0.0.1` by default. Compose also caps the process count, rotates container logs (3 × 10 MiB), and allows a 30-second stop grace period so an in-flight notification can finish its durable bookkeeping instead of being resent after a restart.

## HTTPS and reverse proxies

The optional Caddy proxy in `compose.remote.yaml` runs with only `NET_BIND_SERVICE`, `no-new-privileges`, a memory limit, a healthcheck against its loopback admin API, and HTTP/3 (`443/udp`). Keep TailState's loopback publish address when using a reverse proxy; let the proxy terminate TLS and expose the public listener:

```dotenv
TAILSTATE_COOKIE_SECURE=true
```

For example, a minimal Caddy site is:

```text
tailstate.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

If the reverse proxy should run in Compose instead of on the host, copy the
worked example and replace its hostname:

```console
cp Caddyfile.example Caddyfile
```

The override uses Compose's `!reset` merge tag (Docker Compose v2.24 or newer)
to remove the base file's loopback port publish; do not replace it with an
empty `ports: []` list.

Then use the tracked [`compose.remote.yaml`](../compose.remote.yaml) override. It
removes TailState's host port and exposes only Caddy while keeping the proxy
and application wiring reproducible.

With the copied `Caddyfile`, start the private listener and HTTPS proxy
together. The proxy has a public network for ACME certificate renewal and a
separate fixed-address internal network for reaching TailState. TailState also
joins an outbound-only `tailstate-egress` network so it can reach the Tailscale
API and notification providers; no service publishes ports on that network. The fixed proxy address and
`TAILSTATE_TRUSTED_PROXIES` setting are paired intentionally; if you choose a
different subnet or proxy address, change both values together:

```console
docker compose -f compose.yaml -f compose.remote.yaml up -d
```

For a host-installed Caddy or nginx, point the proxy at `http://127.0.0.1:8080`
and expose only the proxy's HTTPS listener. `TAILSTATE_BIND_ADDRESS` controls only the host-side Compose
port publish; it does not change the in-container `TAILSTATE_LISTEN_ADDR`.
If the proxy terminates TLS, set `TAILSTATE_COOKIE_SECURE=true` and configure
the proxy's actual source address in `TAILSTATE_TRUSTED_PROXIES`. Preserving the
public `Host` and setting `X-Forwarded-Proto: https` keeps deployment
diagnostics accurate. Do not set `TAILSTATE_BIND_ADDRESS=0.0.0.0` unless a
firewall and TLS-terminating proxy already restrict access to the host port.

Do not expose the setup interface directly to the internet.

## Listener exposure

Standalone binaries bind the authenticated UI to loopback by default. If you
explicitly bind a plaintext listener beyond loopback, TailState logs a warning
(inside the official image, the default wildcard listener is logged at info
level because the published port controls exposure);
use `TAILSTATE_COOKIE_SECURE=true` and a configured trusted HTTPS proxy for
remote access. Compose keeps the application listener on the private container
network and publishes it on loopback by default.

## Web interface

Add destinations on the authenticated Settings page (adding one, or changing its URL, asks for the current administrator password; see [Step-up](security.md#step-up-for-persistence-granting-actions)), then save monitoring settings. Each destination is validated and can be tested independently. The form is validated locally first (interval range, required OAuth credentials, webhook secret of at most 1024 bytes, and a tailnet name without spaces, slashes, or URL syntax), so a mistake is reported immediately with a specific message and nothing is sent to Tailscale. TailState then performs a Tailscale API check, bounded to 20 seconds so a slow or rate-limited API still produces a "Tailscale test failed" page, and builds a silent baseline. The status page shows baseline counts, collector capabilities, source health, and delivery state. Each collector row lists its state, last success, next scheduled poll, last poll duration, consecutive failures, and details; every time is shown in UTC with a relative hint ("3 min ago"). **Reconcile now** requests an immediate poll of every collector (a CSRF-protected form, limited to one request every 30 seconds). The **Delivery by destination** table shows pending, processing, and dead notifications per destination, and **Retry dead letters** requeues an enabled destination's dead letters with a fresh 24-hour delivery window. Dead letters from a previous tailnet/OAuth identity are never requeued, a disabled destination must be enabled first, and delivery remains at-least-once, so a message the provider had already accepted can arrive again. Rotating the OAuth secret or changing poll intervals refreshes the monitor without discarding the existing baseline; changing the tailnet or OAuth client identity starts a new generation and dead-letters pending and in-flight event notifications from the previous identity (an in-flight sender can no longer complete or requeue them) while preserving their history for audit. System and release notifications remain eligible for delivery.

The interface follows the browser's light or dark preference and works down to 320-pixel-wide screens: the header wraps instead of overlapping, and on narrow screens table rows stack with every value labelled by its column name. Field differences carry "Old" and "New" text markers, so they do not depend on red/green colour. Errors are announced to screen readers, the current page is marked in the navigation, and repeated destination buttons are labelled with the destination name. The pages load no scripts and no inline styles, so the strict Content-Security-Policy stays unchanged.

Destination actions (add, edit including routing and message format, enable, disable, send test, remove), mute rule changes, password changes, **Sign out all other sessions**, and the status page actions use Post/Redirect/Get: the result is shown once as a message on the page you return to, so reloading never sends another test notification or repeats an action. **Remove** opens a confirmation step that states how many pending notifications will be dead-lettered, and warns when the destination receives [ledger checkpoints](evidence.md#checkpoint-state); the server refuses a removal that was not confirmed. If your session expired (including the idle timeout described in [Administrator accounts and sessions](security.md#administrator-accounts-and-sessions)) or was reset while a page was open, submitting a form clears the stale cookies and opens the login page, which then returns you to the page you were on; opening a bookmarked page while signed out returns you to it the same way. The return target must be one of TailState's own Status, History, or Settings pages: absolute, scheme-relative (`//host`), backslash, and percent-encoded variants are ignored and you land on the default page. A form submitted with a valid session but a missing or wrong CSRF token is refused with `403` and keeps the session.

## Health and readiness

```console
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8080/readyz
```

`/readyz` reports each collector's baseline state. It returns `503` while setup
is incomplete or before the first baseline; after the 15-minute first-baseline
grace period, a persistently failing collector is reported as `degraded` and
readiness remains available for orchestration while the collector continues to
retry. The response includes sanitized collector names, baseline flags, and
failure counts plus bounded per-collector reasons (`baseline pending`,
`partial`, `unsupported`, `retrying`, or `healthy`) without upstream error
text. Once a historical baseline exists, readiness remains available while
supported collectors that fail, return partial data, or are still awaiting a
new baseline keep the overall state visibly `degraded`; confirmed
plan-unsupported collectors remain informational.

Readiness is also `degraded`, still with `200`, while poll results
[cannot be stored](#when-poll-results-cannot-be-stored). `baseline_reason` then
contains `poll results cannot be stored`, and the affected collectors show
`retrying`.

Only the documented routes exist (including the bearer-token [read-only API](security.md#read-only-api) under `/api/v1/`): `/` redirects to the right page, unknown paths return `404`, `/static/` serves the embedded stylesheet without directory listings, and the browser's automatic `/favicon.ico` probe gets an empty, cacheable `204` without touching the database.

## Command line

```console
tailstate help                 # all commands and exit codes
tailstate help admin backup    # one command; every command also accepts -h/--help
```

| Command | Purpose |
| --- | --- |
| `serve` (default) | Bind `TAILSTATE_LISTEN_ADDR`, then start collectors and delivery |
| `healthcheck [-url URL]` | Probe `/healthz`; the URL defaults to `TAILSTATE_LISTEN_ADDR` (a wildcard host such as `0.0.0.0` or `[::]` is probed on loopback) |
| `doctor [-json]` | Read-only deployment report |
| `admin reset` | One-time password reset token (safe while serving) |
| `admin rekey -new-key-file PATH` | Master-key rotation (service stopped; refused while the service lock is held) |
| `admin backup -out FILE` | Consistent online database snapshot plus `FILE.sha256` (safe while serving) |
| `admin compact [-incremental-vacuum]` | Release free pages (service stopped; see [Compaction](#compaction)) |
| `evidence verify`, `evidence audit`, `evidence public-key` | Evidence verification and ledger audit; `evidence audit` also takes `-min-sequence` and `-expect-head` to check a checkpoint kept outside the database |
| `evidence checkpoint [-destination-id N] [-repeat-days N] [-clear]` | Show the state of signed ledger checkpoints, choose or clear their notification destination, and set the optional repeat on an idle ledger (safe while serving; see [Ledger checkpoints](evidence.md#ledger-checkpoints)) |
| `version` | Print the version |

Help output goes to standard output and exits `0`. Exit codes are stable for
scripts:

| Code | Meaning |
| --- | --- |
| `0` | Success (including `help`, `-h`, and `--help`) |
| `1` | Runtime error: configuration, master key, I/O, database, or network failure |
| `2` | Usage error: unknown command or subcommand, invalid or missing option, unexpected argument |
| `3` | The check ran and failed: `doctor` reported a blocking (error) finding, `evidence verify` rejected a pack, or `evidence audit` found a ledger or checkpoint integrity failure |

Logging is configured before configuration is validated or the database is
opened, so startup errors, schema migration progress, and evidence-ledger
backfill logs are JSON at the `TAILSTATE_LOG_LEVEL` level. `serve` logs to
standard output; other commands log to standard error so their standard output
stays machine-readable. `serve` binds its listener before it writes the setup
token, queues the version notification, or starts collectors and delivery, so
an address already in use exits (code `1`) before any poll or notification.

The image `HEALTHCHECK` and the Compose healthcheck run `tailstate healthcheck`
without arguments, so they follow a custom `TAILSTATE_LISTEN_ADDR` port.

## Deployment diagnostics

When a deployment reports a proxy or readiness issue, run the doctor command in
the same container or environment as TailState:

```console
docker compose exec tailstate /tailstate doctor
docker compose exec tailstate /tailstate doctor -json
```

The report checks the effective listener, secure-cookie and trusted-proxy
pairing, setup/baseline state, the stored URL of every enabled notification
destination, and whether notifications are paused
(`notifications_paused` when every destination is disabled,
`notifications_no_destinations` when monitoring is configured but no
destination exists). The Settings banner, these paused findings, and
`/metrics` use one shared rule, so they always agree. A
`notification_destination_unusable` warning names an enabled destination whose
URL this release does not accept or cannot decrypt; the service also logs
`notification destination cannot deliver` for it at startup (see
[URL validation](notifications.md#url-validation)). When evidence ledger
checkpoints are on, the report also has a finding for each state that needs
attention (see [Checkpoint state](evidence.md#checkpoint-state)). In the official image
(`TAILSTATE_CONTAINER=1`, set by the Dockerfile and `compose.yaml`) the
wildcard container listener is reported as the informational
`container_listener` finding instead of a warning, because Docker port
publishing (loopback by default) decides who can reach it; a default Compose
deployment therefore reports `ok`. The
authenticated Settings page shows the same checks plus the sanitized origin
seen for the current request. Raw headers, credentials, and destination URLs
are never included in reports. `doctor` is strictly read-only: it does not
create a missing database, run schema migrations, backfill the evidence ledger,
create signing metadata, or persist storage limits. If a supported older schema
is found, the report marks migration as pending and asks you to stop the service
and make a verified backup before restarting the current release. The report
shows configured and persisted storage profiles separately so a changed
environment cannot be mistaken for the currently persisted profile.

## Backup and restore

Use the repository helper to stop TailState, archive the exact data volume, and
write a SHA-256 checksum. The helper discovers the Compose-managed volume from
the service container, so it does not depend on a project name or a hardcoded
volume name:

```console
./scripts/backup.sh ./backups
```

To take a snapshot without stopping the service, use `admin backup`. It opens
the live database read-only (it never creates, migrates, or writes it), copies
a transactionally consistent snapshot with SQLite `VACUUM INTO`, checks the
copy's integrity and master key, and writes `FILE.sha256` in `sha256sum`
format. Existing files are never overwritten. In the default Compose
deployment, write the snapshot into the data volume and copy it out:

```console
docker compose exec tailstate /tailstate admin backup -out /data/tailstate-backup.db
docker compose cp tailstate:/data/tailstate-backup.db ./backups/
docker compose cp tailstate:/data/tailstate-backup.db.sha256 ./backups/
docker compose exec tailstate /tailstate admin backup -h   # options
```

The scratch image has no shell or `rm`, so remove the copied snapshot from the
data volume with the pinned BusyBox sidecar. Like the backup helper, it mounts
only that volume, with no network:

```console
container="$(docker compose ps -aq tailstate)"
volume="$(./scripts/data-volume.sh "$container")"
docker run --rm --network none --user 10001:10001 --volume "$volume:/data" \
  "$(./scripts/backup-image.sh)" rm -f /data/tailstate-backup.db /data/tailstate-backup.db.sha256
```

Until the snapshot is removed, `admin backup` refuses to overwrite it, and it
counts against the volume, not against the database budget.

The snapshot is a plain SQLite database protected by the same master key. To
restore it, stop TailState, verify it with `sha256sum -c`, replace
`tailstate.db` in the data directory with the snapshot (remove any
`tailstate.db-wal` and `tailstate.db-shm` left beside the old file), keep the
file owned by the service user with mode `0600`, and start the service. Then go
through [What a restore brings back](#what-a-restore-brings-back).

Back up `secrets/tailstate_master_key` separately and securely. A backup is
only useful with the matching master key: TailState intentionally refuses to
open encrypted state with a different key.

The backup and restore helpers mount only the TailState data volume (read-only
for backups) into a network-less container, so the helper never sees the
master-key secret. A failed backup removes its partial archive. They use the
single Renovate-managed pinned BusyBox sidecar in `scripts/backup-image.sh`; CI and release jobs scan that sidecar
separately. Set `TAILSTATE_BACKUP_IMAGE` only for an explicitly reviewed
override.

Restore into the same Compose project only after confirming the archive and
key are from the same point in time. The command requires an explicit
`--yes`, requires and verifies the `.sha256` checksum written by the backup
helper (pass `--no-checksum` to restore an archive that has none), refuses an
archive that does not contain an SQLite `tailstate.db`, checks that the archive directory
is writable and has room for a conservative pre-restore copy, rejects unsafe
paths and symlink/device/FIFO entries before touching the data volume, and
creates a pre-restore archive beside the source archive before replacing the
data volume:

```console
./scripts/restore.sh ./backups/tailstate-data-20260813T120000Z.tar.gz --yes
docker compose ps
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8080/readyz
```

The service is restarted only after a successful restore. The script then waits
up to two minutes for the container's Docker health check to report `healthy`.
The Compose health check first runs 30 seconds after start, so a healthy restore
takes about that long to report.

After it has stopped the service, the script can fail in two different ways, and
its message says which one applies. Whenever it has made the pre-restore archive,
it also prints the path of that archive.

- `The data was restored, but ...`: the data volume holds the restored data, and
  only the service did not come up. Do not restore again. Either the service
  could not be started, for example because another process took its port, or it
  exited, restarted, reported `unhealthy`, or was not healthy at the deadline,
  in which case the script stopped it. The message names the reason, and
  `docker compose logs tailstate` shows more. One possible cause is an archive
  taken with a different master key: check that the key file the service mounts
  is the one the archive was taken with. An archive with an older schema may
  need longer than the deadline to migrate. A service without a Docker health
  check cannot pass this wait. After you fix the cause, start the service with
  `docker compose up -d --force-recreate tailstate`, or restore the pre-restore
  archive instead. Recreating the container keeps the data volume. Without it,
  some Docker versions start the container without its published port after a
  start that failed because that port was taken.
- `restore failed`: the restore itself did not complete, for example because it
  was interrupted, and the service was not started again.

The replacement is staged inside the data volume and applied with
same-filesystem renames; if a rename fails, the script rolls the previous
entries back without copying the live database. If extraction or replacement
still fails, the service remains stopped; inspect the pre-restore archive before
starting it.

After a restore, sign in and verify that the expected History, evidence,
notification destinations, and monitoring settings are present, and go through
[What a restore brings back](#what-a-restore-brings-back). Keep the
pre-restore archive until that verification is complete. Run a restore drill
in a disposable project before relying on the procedure for an outage.

### What a restore brings back

A restore returns the whole database to the moment of the backup, including
access that you have taken away since. This applies to both methods: the
archive that `scripts/restore.sh` restores and an `admin backup` snapshot that
you put in place of `tailstate.db`. These work again as soon as the service
starts:

- API tokens that you revoked after the backup, until they expire;
- sessions that were signed in at the time of the backup, until they expire;
- the administrator password of that time (a later password no longer works);
- notification destinations that you removed after the backup, enabled as they
  were and with their service URL.

Settings, mute rules, and notifications that were still waiting for delivery
are those of the backup too, so a message that was already delivered can arrive
a second time. Do this before you give other people access to the service again:

1. Sign in with the password of the time of the backup. If you do not have it,
   use [`admin reset`](#command-line).
2. Change the administrator password in Settings. This signs out every other
   session and revokes every API token, as a password reset does. Then create
   new API tokens for the clients that need one.
3. Compare the notification destinations with what you expect, and remove those
   you had removed before. If you removed one because its URL leaked, revoke the
   URL at the provider as well.
4. Check the mute rules and the monitoring settings. Enter the OAuth client
   secret and the webhook secret again if you rotated them after the backup.
5. If you use [ledger checkpoints](evidence.md#ledger-checkpoints), write down
   when the backup was taken and when you restored it, and tell the people who
   keep checkpoints. `evidence audit` can fail for a checkpoint that was sent
   between those two times, because the restored ledger ends earlier and its new
   entries get different hashes.

Everything recorded or created after the backup is gone, such as History, API
tokens, and destinations. Changes in the tailnet since the backup are detected
again on the first poll and reported with the time of that poll.

## Storage, retention, and compaction

### Storage limits

Storage limits are read by both the standalone binary and Compose. The database
limit is a real SQLite page ceiling: writes that reach it fail atomically, and
TailState reports the condition through diagnostics and metrics. The budget is
compared with *used* bytes, `(page_count - freelist_count) * page_size`:
retention frees pages that SQLite reuses before it grows the file, so
`tailstate_storage_used_bytes` and `tailstate_storage_pressure_ratio` fall as
soon as old history is removed, while `tailstate_storage_bytes` (allocated,
including free pages), `tailstate_storage_freelist_pages`, and
`tailstate_storage_free_bytes` show what compaction would return. A restart
refuses a limit below the used bytes. A limit below the file size but above
the used bytes is accepted; because SQLite cannot lower its page ceiling below
the current file size, it is enforced at that size (and `doctor` reports
`storage_compaction_needed`) until you compact the database. The limit covers
the logical SQLite database, while the signed evidence ledger remains retained
for audit and is never silently deleted to make room.

#### Storage pressure notices

At the limit TailState can record neither changes nor notifications, so it
warns while there is still room: one notice when the used bytes exceed 80% of
`TAILSTATE_DATABASE_LIMIT_BYTES`, and one when they exceed 95%. Every enabled
[notification destination](notifications.md) receives them. These are the
thresholds of the `TailStateStoragePressureHigh` and
`TailStateStoragePressureCritical` rules in
[Prometheus alerts](metrics.md#alerting); `doctor` and the
Settings diagnostics warn at 90%.

- The pressure is checked at startup and after every retention pass (at least
  hourly), also after a pass that failed.
- Each threshold is notified once. It is notified again only after the
  pressure fell more than 5 percentage points below it, so below 75% or 90%,
  and then exceeds it again. When both thresholds are exceeded between two
  checks, only the 95% notice is sent.
- While every destination is disabled the notice waits. It is sent by the first
  check after a destination is enabled, if the pressure is still that high.

To act on a notice, check the free space on the volume, raise
`TAILSTATE_DATABASE_LIMIT_BYTES`, and restart TailState. To slow the growth of
history instead, lower `TAILSTATE_EVENT_VALUE_LIMIT_BYTES`, which limits the
values stored with new events; existing events are removed after 30 days.
[Compaction](#compaction) returns free pages to the volume but hardly lowers
the pressure, because free pages do not count as used.

These notices do **not** cover a full volume. They compare the database with
its configured limit only, so on a volume that runs out of space first the
pressure stays low and no notice is sent. Monitor the free space of the volume
that holds `/data` separately. A full volume does show in the ways described
next.

#### When poll results cannot be stored

At the database limit, on a full volume, or after another write error, TailState
still polls Tailscale but cannot store what it finds. The poll is rolled back as
a whole, so nothing is recorded in part, and no change in it is recorded or
notified. The snapshots stay as they were, so the next poll that is stored still
reports those changes, unless they were undone in the meantime.

While this lasts:

- The Status page shows since when, when the last attempt was, and whether the
  cause is a lack of space (the database limit or a full volume) or another
  write error. It never shows the database error itself; that is in the log as
  `apply collected inventory`.
- `/readyz` reports `degraded` and stays at `200`, the read-only API reports
  `"degraded": true`, and the Settings diagnostics warn about it.
- `tailstate_poll_apply_failures_total` rises with every poll that is not
  stored. `tailstate_baseline_degraded` is `1`, and
  `tailstate_collector_failures` counts the failures per collector. The
  `TailStatePollResultsNotStored` rule in
  [Prometheus alerts](metrics.md#alerting) uses the counter.
- TailState tries again every 30 seconds. If the time of the next poll cannot be
  stored either, it is kept in memory, so a full volume does not cause a poll
  every second. A new webhook event and **Reconcile now** still poll at once,
  but when every write fails a webhook event cannot be queued either, so its
  delivery is answered with an error.
- If Tailscale does not answer either, the failed poll cannot be stored and
  counts in the same way.
- If the database still accepts small writes, the failure is also stored for
  each collector that answered. From the third one in a row a
  [health notice](notifications.md#collector-health-alerts) is sent, provided
  that it can be stored too.

The state and the counter are kept in memory, because the database may not
accept them. After a restart the counter starts at zero, and the state shows
again with the first poll that cannot be stored. A shutdown during a poll does
not count as a failure. The state clears by itself with the next poll that is
stored for the same collectors.

Signing in also writes to the database. When every write fails, only a browser
that is already signed in can open the Status page, so rely on `/readyz` or
`/metrics` for monitoring.

To recover, free space on the volume or raise `TAILSTATE_DATABASE_LIMIT_BYTES`
and restart TailState. Freeing space needs no restart.

### Retention cleanup

Retention cleanup is resumable and writer-friendly. Each table is processed in keyset batches of at most 128 rows, and each transaction has a 250 ms budget. A transaction that runs past its budget does not fail the pass: it is logged as a `retention cleanup transaction exceeded its budget` warning naming the table, that table is left for a later pass, and the other tables still run. The later pass selects half as many rows from that table, down to one, and a transaction that needs at most a quarter of its budget doubles the selection again, so a slow host still removes a backlog, in smaller steps. An expired change batch is never split: when a transaction overruns on a single batch, whatever its number of events, that batch is retried in the same pass with the whole two-second pass budget. A pass does this at most once, and that single transaction may hold the writer for up to two seconds. A pass starts a transaction only while a full 250 ms budget remains, so it stops after about two seconds with work left instead of shortening a transaction, and when work remains the monitor schedules a continuation within one second instead of waiting for the hourly sweep. A pass that logged an overrun is not counted as a failure. While such passes still remove rows, the next one follows within one second as well. When such a pass removed nothing, or a batch did not fit the two-second budget either, the next one follows on the failure backoff schedule, so a batch that cannot be removed within the pass budget keeps `tailstate_cleanup_remaining` at `1` and logs a warning on each attempt, spaced further apart each time. Newer expired batches wait behind it; the other tables are still cleaned. The example rule `TailStateRetentionCleanupBacklog` (see [Alerting](metrics.md#alerting)) fires when that gauge stays at `1` for six hours. The warnings then name the table that does not fit its budget, so give the host faster storage or less other work; without warnings, a large backlog is still being removed. A failed pass is retried after one second, and consecutive failures double that delay up to the hourly sweep interval, so a persistent error (for example a full disk) does not retry every second; the next successful pass resets the backoff. Cleanup logs include per-table row counts, transaction count, duration, failures, and the remaining-work flag. The same information is available through `tailstate_cleanup_*` metrics. Active notification and webhook leases are never dead-lettered until their lease has expired, and evidence-ledger rows are never removed by retention. An expired change batch is removed together with all of its events in one transaction (each transaction takes the oldest batches whose events fit in the current selection, or a single larger batch), and `evidence audit` reads each batch with its events in one read transaction, so the audit and evidence exports never see a partly deleted batch: a batch is either complete and verifies, or gone and its ledger entry counts as unverifiable. Administrative audit records use their own 365-day retention period.

### Compaction

`admin compact` rewrites the database without free pages. It is an offline
command: `serve` holds an advisory lock on `tailstate.db.lock` for its whole
lifetime, and `compact` refuses to run (exit code `1`) while that lock is held.
It opens the database like `admin reset` (never creates or migrates it),
writes a compacted copy beside it with `VACUUM INTO`, verifies the copy, and
only then replaces the original, so an interrupted run leaves the original in
place. Ctrl-C or `docker stop` ends the command with exit code `1` and removes
the unfinished copy, for `admin backup` as well. A run that was killed (`SIGKILL`
or a power failure) cannot do that: the next compaction removes the
`.tailstate-compact-*` files it left. The `.tailstate-backup-*` files that a
killed backup leaves in the directory of `-out` are never removed automatically,
because another backup may still be writing one; delete them yourself when no
backup is running. `compact` also refuses if another process still has the
database open.
Compaction and `admin reset` exclude each other through
`tailstate.db.maintenance.lock`: while a compaction runs, `reset` refuses (exit
code `1`) rather than writing a token that the replacement would discard, and a
compaction refuses while a reset is writing its token. Take a backup first:

```console
docker compose exec tailstate /tailstate admin backup -out /data/pre-compact.db
docker compose stop tailstate
docker compose run --rm tailstate admin compact
docker compose up -d tailstate
```

`-incremental-vacuum` additionally switches the database to SQLite
`auto_vacuum=INCREMENTAL`; afterwards every retention pass that removes rows
also returns up to 2,048 free pages to the filesystem, so the file shrinks
without further manual compaction. The setting is per database and changing
it requires this rewrite, so it is never applied by a migration. The lock is
advisory and only covers processes on the same host and kernel; on a
platform without `flock(2)`, stop the service manually first.

### WAL and read concurrency

The writer connection sets `journal_size_limit` to 64 MiB, so after a burst
the `-wal` file is truncated back to that cap the next time SQLite restarts
the log, and every retention pass that changed rows ends with a
`wal_checkpoint(TRUNCATE)`. That checkpoint does not wait: while a reader is
active (for example a long History read or `admin backup`), it gives up at once
instead of blocking writers, and a later pass truncates the log. `/healthz`, `/readyz`, `/metrics`, session checks,
History reads, the Status page (collector state, the **Expiring soon** card,
and per-destination delivery counts), and the Settings page's webhook state
and mute rules use a separate pool of four read-only (`mode=ro`,
`query_only`) connections. In WAL mode these readers never wait for the
single writer, so health checks and scrapes keep answering during a long write
transaction, and every read observes the latest committed data.

The Settings diagnostics show the used database bytes (excluding free pages)
in MiB with their percentage of the configured limit, and the allocated size
when free pages are waiting for reuse or compaction. Settings diagnostics, `doctor`, and `/metrics` also expose the
observed physical sizes of the main
`tailstate.db` file, its `-wal` and `-shm` sidecars, and their total. These
physical gauges are volume-safety observations, not additional enforcement
limits; a missing transient sidecar is reported as zero.

The evidence ledger is intentionally never pruned and so grows with the
number of change batches. Ledger archival (exporting a signed checkpoint plus
the archived segment, then pruning locally while keeping the chain verifiable
from that checkpoint) is planned future work; until then, size the database
budget for the ledger's growth and monitor `tailstate_storage_used_bytes`.

## Standalone binary (systemd)

Each GitHub Release also ships reproducible `tailstate_<version>_<os>_<arch>.tar.gz`
archives for Linux (amd64, arm64), macOS (amd64, arm64), and FreeBSD (amd64),
plus an SPDX SBOM (`tailstate_<version>.spdx.json`) catalogued from the
release binaries, `SHA256SUMS`, and a signed build-provenance attestation.
`SHA256SUMS` and the attestation cover the archives and the SBOM:

```console
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify tailstate_<version>_linux_amd64.tar.gz --owner crypt0rr \
  --signer-workflow crypt0rr/TailState/.github/workflows/release.yml
gh attestation verify tailstate_<version>.spdx.json --owner crypt0rr \
  --signer-workflow crypt0rr/TailState/.github/workflows/release.yml
```

The archive contains a hardened systemd unit in
`contrib/systemd/tailstate.service` (dynamic user, private state directory,
master key passed as a systemd credential, `systemd-analyze security` score
1.1). Its header lists the install steps; the standalone binary listens on
`127.0.0.1:8080` and prints the one-time setup token to the journal
(`journalctl -u tailstate`).

Run admin commands on a systemd install as root with `sudo`, not as your login
user. The service runs as a dynamic user named `tailstate`, which exists only
while the unit runs; its data lives in `/var/lib/tailstate`, owned by that user;
and its master key is `/etc/tailstate/master_key`, readable only by root. Set
the paths the unit uses. The defaults (`/data` and
`/run/secrets/tailstate_master_key`) are container paths, so a command that
misses them fails: the database is reported as not found, or the master key
cannot be read.

```console
sudo systemctl stop tailstate
sudo env TAILSTATE_DATA_DIR=/var/lib/tailstate TAILSTATE_MASTER_KEY_FILE=/etc/tailstate/master_key tailstate admin compact
sudo systemctl start tailstate
```

`admin reset` runs the same way while the service is up. Running `admin compact`
as root keeps the owner and group of the database it replaces. Every command
that takes a lock file also gives that file (`tailstate.db.lock` or
`tailstate.db.maintenance.lock`) the owner of the database when it runs as root,
even if the command then fails. Earlier releases left the rewritten database or
a new lock file owned by root, and the service then could not open it
(`permission denied` on `/var/lib/tailstate/tailstate.db` or
`tailstate.db.lock`). If that happens, restore the owner from the state
directory and start the service again:

```console
sudo chown --reference=/var/lib/tailstate /var/lib/tailstate/tailstate.db /var/lib/tailstate/tailstate.db.lock
```
