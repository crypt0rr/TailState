# Changelog

All notable changes to TailState are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[semantic versioning](https://semver.org/): before 1.0, a **minor** release may
change the database schema, and a **patch** release never does.

Every release lists its database **Schema** version and whether a **Rollback**
to the previous release is possible by changing the image alone. When a
release migrates the schema, older releases refuse the migrated database, so a
rollback requires restoring the backup taken before the upgrade. See
[UPGRADING.md](UPGRADING.md) for the procedure and the full schema history.

## [Unreleased]

## [0.21.2] - 2026-12-31

- **Schema:** 17 (unchanged)
- **Rollback:** image-only rollback to 0.21.1 is safe. Before rolling back, reconfigure any MQTT destinations that require WebSocket or MQTT 3.1.1.

### Added
- MQTT notifications now support WebSocket connections and brokers that only accept MQTT 3.1.1 through Shoutrrr 0.29.0 (#443).

### Fixed
- Healthchecks pings now require a confirmation from the server. A proxy sign-in page no longer counts as a successful ping (#443).
- Several notification providers now avoid duplicate retries after accepting a message and returning a large response. Shoutrrr also redacts credentials echoed in provider errors (#443).

### Changed
- CI now lints the Dockerfile with Hadolint 2.20.0 (#442).
- Backup image scans exclude CVE-2026-157324 only for the pinned BusyBox 1.37.0 image. TailState never starts the affected HTTP server (#443).

## [0.21.1] - 2026-12-30

- **Schema:** 17 (unchanged)
- **Rollback:** image-only rollback to 0.21.0 is safe. Disable any Fluxer, Healthchecks, or Watchgoose destinations first because 0.21.0 cannot deliver to them.

### Added
- Notification destinations now support Fluxer webhooks and Healthchecks and Watchgoose heartbeat pings through Shoutrrr 0.28.0 (#436).

### Changed
- Backup and restore scripts now use an updated BusyBox 1.37 image digest (#383).
- CI now checks the Dockerfile with Hadolint 2.19.0 (#437) and audits GitHub Actions workflows with zizmor 1.34.0 (#438).

## [0.21.0] - 2026-12-25

- **Schema:** 17 (unchanged)
- **Rollback:** image-only rollback to 0.20.5 is safe; it ignores the new values in the `meta` table.

### Added
- Ledger checkpoints now report one state (`off`, `none_sent`, `pending`, `delivered`, `failed`, `destination_unavailable`, `integrity_error`, or `unknown`) as `tailstate_evidence_checkpoint_state`, with the time and sequence of the last delivered checkpoint. `tailstate doctor`, the Settings diagnostics, and `tailstate evidence checkpoint` report the same state; `doctor` exits with code 3 on an integrity error (#417).
- Example alert rules for a checkpoint destination that is disabled or removed, a ledger that no longer holds the last checkpointed entry, and no delivered checkpoint for 14 days (#417).
- `tailstate evidence checkpoint -repeat-days N` sends the last checkpoint again, with a new recorded time and signature, when the ledger has not moved for N days, so silence from an idle ledger means something. It is off by default (#417).
- Settings marks the notification destination that receives ledger checkpoints, and warns before and after you disable or remove it (#417).
- After you add a mute rule, Settings shows how many recent changes in History it would have muted, how many would have lost only some fields, and the highest severity among them. A rule that matches nothing says so (#415).
- TailState checks the stored URL of every enabled notification destination at startup, in `doctor`, and on the Settings page, and names each destination whose URL this release does not accept or cannot decrypt. The URL is never shown. Notifications for a rejected URL keep waiting and are delivered after you correct it, within the 24-hour retry window (#418).
- Send a notice to every enabled destination when the database uses more than 80% of `TAILSTATE_DATABASE_LIMIT_BYTES`, and another above 95%, with the used size, the limit, and what to do. If both are crossed at once, only the 95% notice is sent. Each threshold is notified again only after the pressure fell more than 5 percentage points below it. A full volume is not covered (#416).
- New example alert rule `TailStateRetentionCleanupBacklog` fires when `tailstate_cleanup_remaining` stays at `1` for six hours, so a retention cleanup that does not catch up is noticed without waiting for the storage pressure alerts. The example rules now come with a promtool unit test, `docs/prometheus/alerts_test.yml` (#397).
- Show when poll results cannot be stored, for example on a full volume or at the database limit: `/readyz` reports `degraded` (still with status 200), the Status page shows the cause and since when, the Settings diagnostics warn about it, `tailstate_poll_apply_failures_total` counts the polls, and the example alert `TailStatePollResultsNotStored` uses it. This also holds while Tailscale does not answer. Before, this was only logged (#393).

### Changed
- After saving monitoring settings, the Status page names the settings that changed and says when the webhook secret was removed. Secret values are never shown (#399).
- Signed-in administrators who open a TailState link from another website, such as a web chat, now reach Status, History, or Settings without signing in again. Without a session, the login form appears after at most one automatic reload. The session cookie stays `SameSite=Strict` (#419).
- `/api/v1/history`, `/api/v1/evidence`, and the History evidence download refuse an invalid `from`, `to`, `severity`, `batch`, `cursor`, `after`, or `limit` value with `400` and name the parameter, instead of ignoring it. A query string that cannot be decoded, such as one with a bare `%` or `;` in a value, is refused too. Evidence also refuses `after`, which it never applied. The History page ignores such a value and says so. A `limit` above 100 is still reduced to 100 (#410).
- Choosing another ledger checkpoint destination and turning checkpoints off with `-clear` are now recorded in the administrative audit trail, with `command-line` as the actor. Other commands are still not recorded (#417).
- Tag mute rules now also mute posture changes of devices that carry the tag, so existing tag rules can mute more than before. Device share changes and changes to a device's own tags still notify (#408).
- A collector whose results could not be stored now counts as failed when the database still accepts that small update, so it can lead to a "collectors unhealthy" notice with the reason `poll results could not be stored` (#393).
- A collector health notice that cannot be queued now keeps the whole poll from being stored; the poll is retried after 30 seconds and then reports it (#404).

### Fixed
- Keep "Remove the configured webhook secret" ticked after a refused or failed settings save, so a retry with the right password removes the secret (#399).
- A change batch larger than the whole History page budget no longer traps paging. `next` and `prev` continue past it, `/api/v1/history` names it in the new `skipped_batches` field, and the History page links to it and explains how to narrow it, also when opened from a notification link (#394).
- An evidence export refused with `413` now names the batch that does not fit: the API returns `skipped_batches` and `next_cursor`, and the History download names it in its message, so the older batches can be exported without it (#400).
- Evidence packs verify again when a changed or removed resource had a previous snapshot that was already truncated. History and packs report the original size and hash, also for rows already stored; export a pack that failed for this reason again (#401).
- `tailstate evidence audit` no longer reports a false digest mismatch when retention removes a batch while the audit reads it (#402).
- An end date of `9999-12-31` means no end date in History, the API, and evidence packs, instead of matching nothing (#410).
- A ledger checkpoint whose notification was dead-lettered, or that went to a destination you have since replaced, is sent again at the next six-hour interval even when the ledger has not moved. A delivered checkpoint is still not sent twice unless you turn on the repeat. A checkpoint sent by 0.20.x does not record its destination or delivery, so it is not sent again (#403).
- `tailstate evidence checkpoint` shows whether the last checkpoint is pending, delivered, failed, or unknown, instead of only that it was queued (#403).
- Choose the correct automatic message format for `mqtts` and `xmpps` (plain text) and `hangouts` (Slack mrkdwn) destinations, which received raw Markdown before (#411).
- `scripts/restore.sh` tells a service that did not start apart from a failed restore, names what it observed, offers the master key as only one possible cause, and prints the path of the pre-restore archive on every failure after that archive was made (#412).
- `scripts/restore.sh` no longer reports an interrupted restore (Ctrl-C, SIGTERM, or a lost SSH session) as complete, and no longer starts the service in that case; it reports a failed restore and leaves the service stopped (#412).
- Interrupting `admin compact` or `admin backup` with Ctrl-C or SIGTERM no longer leaves a full copy of the database behind; the command removes it and exits with code 1. An interrupted `admin rekey` stops before it commits, or completes (#413).
- `admin compact` removes the temporary copies that an earlier, killed compaction left in the data directory (#413).
- Admin commands run as root give the lock files the owner of the database, so they no longer keep the service from starting, and they repair lock files that an earlier release left owned by root (#413).
- Send expiry warnings that came due while every destination was disabled once a destination is enabled again; before, they were marked as sent and lost. Collectors that are still failing or unsupported after such a pause are now reported too, and no "recovered" notice follows an "unhealthy" one that was never queued (#405).
- Attribute changes on devices that partial `device_details` polls skipped: the audit log is now searched from the last time each device was read, instead of from the last partial poll, which left the change as "actor unknown". A change is also no longer credited to an edit from before its resource was last read when a removal or another collector in the same poll needs a longer search; only the two-minute clock-skew tolerance remains (#406).
- Hold back two suspicious responses in the mass-removal guard also when earlier polls failed. After a failed poll the guard held back only one response, so a false removal of a whole collector could be reported one poll early (#407).
- Retention cleanup no longer stalls on a slow host when a group of expired change batches does not fit its transaction budget. The next pass selects half as many rows, down to one, and a single batch that is still too slow gets the two-second budget once per pass, whatever its number of events. Passes that overrun but still remove rows now follow each other after a second instead of backing off up to an hour; the backoff remains for a pass that removes nothing and for a batch that does not fit the two-second budget either (#397).
- Expired rows whose deletion commits after the 250 ms transaction budget are now counted as removed instead of being logged as an overrun, so `tailstate_cleanup_rows_total` is correct on hosts with slow storage (#397).
- `tailstate_outbox_oldest_pending_age_seconds` and `tailstate_webhook_trigger_oldest_pending_age_seconds` now also count the item that is in flight. During a hanging attempt they no longer drop to `0`, or to the age of a younger waiting item, which could delay or resolve the queue lag alerts. A healthy delivery can now show an age of a few seconds (#409).
- A database that rejects every write, as on a full volume, no longer makes TailState poll Tailscale every second; it retries every 30 seconds (#393).
- A collector that fails or returns partial data in a poll started by a webhook or **Reconcile now** is retried with the same short backoff as after a scheduled poll, starting at 30 seconds. Before, the retry waited for the next scheduled poll (#398).
- The one-time notices that a collector recovered, was confirmed unsupported, or answered with a possible mass removal are now stored together with the poll that decides them, so a process that is killed right after that poll no longer loses them (#404).

### Documentation
- Correct the documented field path for muting a posture attribute to `postureAttributes.attributes.custom:tier`. A rule with the old path was accepted but never matched (#408).
- Describe what a restore brings back (revoked API tokens, old sessions, the old password, and removed notification destinations), how to take that access away again, and why ledger checkpoints sent after the backup can fail the audit (#414).
- Correct the README example image tag, state that every notification service except `generic`, `logger`, and Google Chat rejects unknown URL options, and explain that `skiptlsverify` has no effect for services with an HTTP API (#414).

### Maintenance
- Update Shoutrrr to v0.27.0. Slack messages no longer contain blank lines (#389).
- Update SQLite to v1.64.0 without changing the database schema, and the Alpine image for the runtime files to 3.25 (#381, #382).
- Check in CI that the README example image tag equals `.env.example`, and read the documented linter versions from the CI workflow (#414).

## [0.20.5] - 2026-12-25

- **Schema:** 17 (unchanged)
- **Rollback:** image-only rollback to 0.20.4 is safe for the database and reintroduces the defects and vulnerabilities fixed in this release.

### Changed
- Update Shoutrrr to v0.25.1. Matrix sends join each configured room before posting, and Teams workflow URLs must include a signature. Re-test affected destinations after upgrading (#369).

### Fixed
- WeCom digests over 2,048 bytes and Twilio digests over 1,500 bytes are shortened to fit. Larger ones were rejected and dead-lettered; for WeCom this happened since 0.20.2 (#395).
- A `title` set in a Discord, Mattermost, Telegram, Twilio, or Zulip destination URL now counts toward the message limit, so a full-size digest with such a title is no longer rejected or split (#395).
- A Zulip topic that is longer than the server allows is dead-lettered at once as "message too large for this destination" instead of being retried for 24 hours and holding back later alerts. The size checks that Shoutrrr v0.25.1 adds for Twilio, MQTT, and PagerDuty are handled the same way (#395).
- A restart or shutdown during a poll is no longer recorded as a failure of the collectors that had not answered yet. Since 0.19.2 it could degrade the status, turn unsupported collectors into failing ones, and send a false "collectors unhealthy" notice after three restarts (#392).
- A retention transaction whose time budget runs out just before its commit is now logged as an overrun instead of failing the cleanup pass and raising `tailstate_cleanup_failures_total`; real commit errors still fail the pass (#396).

### Security
- Build with Go 1.27.5 to include the standard-library fixes for HTTP, multipart, and JSON handling ([GO-2026-7037](https://pkg.go.dev/vuln/GO-2026-7037), [GO-2026-7038](https://pkg.go.dev/vuln/GO-2026-7038), [GO-2026-7039](https://pkg.go.dev/vuln/GO-2026-7039), [GO-2026-7049](https://pkg.go.dev/vuln/GO-2026-7049), [GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051), [GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052), #361).
- Update `golang.org/x/net` to v0.65.0, which includes its fixes for GO-2026-7051 and GO-2026-7052, and `golang.org/x/crypto` to v0.62.0 (#361).

### Maintenance
- Update SQLite to v1.63.0 without changing the database schema (#378).
- Refresh the pinned builder, base, and proxy image digests (#362).
- Update the SBOM and image scan actions (#376, #377).
- Update the pinned BuildKit builder, the Hadolint and Prometheus images, and the vulnerability scanner used in CI (#384, #388, #390, #391).

## [0.20.4] - 2026-11-28

- **Schema:** 17 (unchanged)
- **Rollback:** image-only rollback to 0.20.3 is safe for the database and reintroduces the WebSocket vulnerability fixed in this release.

### Security
- Update the Gorilla WebSocket dependency to fix weak client masking keys ([GO-2026-6278](https://pkg.go.dev/vuln/GO-2026-6278)).

## [0.20.3] - 2026-11-23

- **Schema:** 17 (unchanged)
- **Rollback:** image-only rollback to 0.20.2 is safe for the database.

### Security
- Build with Go 1.27.4 to include the standard-library HTTP security fix ([GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859), #365).
- Update `golang.org/x/crypto` to v0.59.0 ([GO-2026-5932](https://pkg.go.dev/vuln/GO-2026-5932), #366).

### Maintenance
- Update `golang.org/x/net` to v0.63.0 (#371).
- Update the pinned BuildKit builder and Dockerfile frontend used to build the container (#367, #368).
- Update the Go setup action and Zizmor workflow auditor (#370, #373).

## [0.20.2] - 2026-11-10

- **Schema:** 17 (unchanged)
- **Rollback:** image-only rollback to 0.20.1 is safe for the database; remove any Shoutrrr v0.23-only URL options before rolling back.

### Changed
- Update Shoutrrr to v0.23.0, which validates notification URLs and send configuration more strictly. Review existing destinations and send a Settings test after upgrading; see [notification URL validation](docs/notifications.md#url-validation) (#360).

### Security
- Update the digest-pinned BuildKit builder to v0.34.2 in CI and releases, including its resolver-cache and control-API security fixes (#356).

### Maintenance
- Update SQLite to v1.62.0 and its required libc dependency to v1.80.1 without changing the database schema (#357).
- Update the release registry login action to v4.8.0 and the Prometheus alert-rule validator to v3.16.0 (#358, #359).

## [0.20.1] - 2026-11-03

- **Schema:** 17 (unchanged)
- **Rollback:** image-only rollback to 0.20.0 is safe.

### Security
- Update the networking dependency `golang.org/x/net` to v0.62.0 (#352).

### Maintenance
- Update SQLite to v1.61.0 and Shoutrrr to v0.22.1 (#350, #351).
- Refresh the Alpine runtime-files image digest and update the workflow security linter to v1.32.0 (#353, #354).


## [0.20.0] - 2026-10-23

- **Schema:** 17 (unchanged)
- **Rollback:** image-only rollback to 0.19.2 is safe.

### Added
- `scripts/restore.sh` no longer reports success when the restored service fails to come up: after `docker compose start` it waits up to two minutes for the container's Docker health check to report `healthy`, and on failure it stops the service, prints a master key or database mismatch hint, and exits non-zero. The container smoke test asserts the same healthy status, and the backup and restore smoke test covers a restore with the wrong master key (#309).
- Queue-age gauges show how long the oldest pending webhook trigger and the oldest pending notification for each destination (labelled by its numeric ID) have waited, and when a retention pass last finished without error: `tailstate_webhook_trigger_oldest_pending_age_seconds`, `tailstate_outbox_oldest_pending_age_seconds{destination}`, and `tailstate_cleanup_last_success_timestamp_seconds`. Three example alert rules in `docs/prometheus/alerts.yml` use them (#325).
- Anchor the evidence-ledger head outside the database: `tailstate evidence checkpoint` chooses a notification destination that receives a signed checkpoint of the ledger head (sequence, head, time, key ID, and Ed25519 signature) at most every six hours while the ledger advances, and `tailstate evidence audit -min-sequence N -expect-head HEX` fails when the ledger is shorter than, or no longer holds, that checkpoint (#327).

### Changed
- Creating an API token, adding a notification destination or changing its URL, removing the webhook secret, and adding a mute rule now require the current administrator password in the form's `current_password` field, including for scripts that post these Settings forms. A wrong or missing password refuses the change, counts against the password change throttle, and is audited as a failed attempt; a correct password is recorded with the `step_up` field (#326).

## [0.19.2] - 2026-10-23

- **Schema:** 17 (unchanged)
- **Rollback:** image-only rollback to 0.19.1 is safe.

### Fixed
- Collector-health notifications are committed with their suppression state. The "unhealthy" notice for a collector that crosses the failure threshold is queued in the same transaction that marks it notified, before the poll's results are applied, so a restart or shutdown during that poll no longer drops it. "Recovered" is queued only after the poll's results are stored, so a failed apply no longer sends an early or duplicate "recovered" (#315).
- The README build path tags a local build as `tailstate:local` instead of the pinned release image name, and its example image tag now names a released version (#322).
- History filters that combine, such as event type with resource or resource with severity, list only batches with an event that matches every filter. Previously a page could come back empty with a next cursor of `0`, so "Load older changes" and API `next` links looped on the same page, and the evidence pack for that query failed verification (#310).
- `admin rekey` now reads and checks the replacement key before it touches the database, and it refuses a missing or older-schema database with an error instead of creating or migrating one and reporting the rotation as successful (#313).
- `admin reset` and `admin compact` no longer overlap: `admin reset` refuses (exit code `1`) while a compaction is replacing the database, and a compaction refuses while a reset is writing its token, so a printed reset token is never discarded by the replacement (#319).
- A compaction run as root keeps the owner and group of the database it replaces, so a systemd install's service can still open the database afterwards. `doctor` and the operations guide now say to run admin commands on a systemd install as root with `sudo` (#321).
- Per-destination delivery counts on the status page and in the notification settings no longer build a temporary index over the whole outbox on every render. A new index on the outbox destination column serves them, and the counts are unchanged (#317).
- A webhook trigger no longer retries for up to 24 hours when a collector answers with a partial result, such as one device whose details return `404`: the applied partial completes the trigger, while collector health and retry backoff keep tracking it. Scheduled inventory polls also keep running while triggers are due (#312).
- Webhook events that arrive while a poll is running are reconciled together: the bounded queue and its overflow share one poll of their combined collectors, instead of one forced device fan-out per event (#308).
- Device-detail refresh stops fanning out when Tailscale rate limits a request (`429`) or refuses it for an auth failure (such as `401`), instead of sending one request per remaining device into the same refusal. The devices that were refused or not reached keep their place at the front of the next poll rather than being recorded as refreshed (#316).
- An event value limit above the reject limit no longer stores a value between the two limits in full. The reject limit is the hard raw-value write ceiling, so such a value is replaced by its truncation marker; a database that already persisted that profile still opens (#318).
- An HTML e-mail digest (`smtp` with `usehtml=yes`) shortened near its budget keeps its context line and its HTML omission note. It was fitted a second time after the `<br>` line breaks were added, which dropped the context line for a Markdown note (#320).
- Retention cleanup no longer stalls when one expired change batch takes longer than its 250 ms transaction budget. An overrun is logged as a warning and no longer fails the pass; an oversized batch gets one retry per pass with the pass budget, and the later retention tables still run in the same pass (#311).

### Maintenance
- Document a sidecar command that removes an online-backup snapshot from the data volume, since the scratch image has no `rm` (#323).
- Correct the docs and comments on setup-token logging, `--signer-workflow` attestation checks, metrics header permissions, and Matrix login timing, and list setup and reset tokens as never-paste in the bug report template (#324).
- Pin the BuildKit and binfmt images used by the release and CI image builds by digest, leave GitHub Actions and builder-image digest refreshes for manual merge, and hold Docker digest refreshes for seven days before Renovate proposes them (#307).

## [0.19.1] - 2026-10-20

- **Schema:** 17 (unchanged)
- **Rollback:** image-only rollback to 0.19.0 is safe.

### Changed
- Update Shoutrrr to v0.22.0 and refresh the Go networking and cryptography dependencies; preserve notification titles for services without a separate title field and use the context-aware Discord and Matrix send APIs (#297, #298, #302).

### Maintenance
- Update the Go compiler and container builder to 1.27.3, plus staticcheck, govulncheck, and the workflow security linter (#299, #300, #301, #303).

## [0.19.0] - 2026-10-10

- **Schema:** 17 (unchanged)
- **Rollback:** image-only rollback to 0.18.2 is safe. Events recorded on 0.19.0 keep the severity they were classified with, and the removal-guard start time kept in `meta` is ignored by 0.18.2.

### Changed
- A collector with an established baseline that answers `403` or `404` on two consecutive polls now queues one collector health notification with reason `unsupported` (naming the HTTP status), and one "recovered" notification when it answers again, because changes to it go undetected in between. Previously it was only shown as Unsupported on the status page. Further `403`/`404` answers during the six-hourly rechecks send nothing, and a collector that never had a baseline is still marked unsupported silently (#265).
- Created resources are classified by their initial state: a user or user invite created with a role other than `member`, and a device that joins with tags or with key expiry disabled, are now high severity like the equivalent later edit, so "high only" destinations receive them. Member users, member invites, and untagged devices with key expiry enabled stay medium (#271).
- A tag mute rule no longer hides changes to a device's tags. A changed device is muted only when it carries the muted tag both before and after the change and its tags did not change, so re-tagging a device out of a muted tag or into it is notified. Devices created or removed while carrying the muted tag stay muted, including tagged devices that are now high severity on creation. Existing rules need no change (#266).
- When the mass-removal guard holds back a sudden disappearance of most of a collector's resources, the first guarded poll queues one collector health notification ("possible mass removal", with the number missing), once per guard episode. The removals recorded after the guard releases are attributed from the last successful poll before it engaged, so they name the actor of the delete instead of "actor unknown" (#281).

### Fixed
- A Tailscale API `429` whose `Retry-After` does not fit in the 30-second request budget is now reported at once as `rate limited`, like the gateway statuses, instead of holding the request for the rest of its budget and reporting a timeout (#278).
- Change attribution credits the latest matching audit entry at or before the time the change's collector was fetched, using the two-minute clock-skew tolerance after it only when nothing earlier matches, so an edit made while the rest of the poll was running is no longer credited with an earlier change. A collector's last success is now its fetch time, and tailnet settings and DNS fields with a known audit property (for example `httpsEnabled` and `HTTPS`) are only credited to an entry for that property. Attributions already stored and signed are unchanged (#279).
- A device's share list that appears where `deviceInvites` was `null` or absent (or disappears into it) is now compared with an empty list, so each invite is reported as a share line with its share severity instead of as truncated list JSON at medium severity. Device share changes are now attributed: they are matched to the audit log's Invite and Share entries that name the changed invite or the device (by name, ID, or node ID), never to a NODE entry, so a high-severity share no longer shows "actor unknown". Because Tailscale does not document those entries' target type strings, any type containing `INVITE` or `SHARE` is accepted (#280).

## [0.18.2] - 2026-10-10

- **Schema:** 17 (unchanged)
- **Rollback:** image-only rollback to 0.18.1 is safe. API tokens revoked by a password reset or change stay revoked after a rollback; create new ones if needed.

### Security
- Setup and reset forms check the new password against the password policy before validating the form's challenge, so a weak password no longer spends a challenge. An unauthenticated client could previously fill the shared replay cache with unthrottled weak-password submissions and lock every login, setup, and reset out for about five minutes. A mismatched confirmation still spends its challenge and counts against the throttle (#260).
- A password reset now revokes every active API token in the same transaction, and a password change does too, so a token created with a stolen session no longer outlives credential recovery; the audit record lists `api_tokens_revoked` when tokens were revoked. A password change also replaces the session that made it with a new one, so the old session cookie stops working (#261).
- Adding a notification destination, and turning a disabled destination back on (with the enable action or by saving it as enabled), are now high-risk changes that send the "TailState configuration changed" notice to the destinations that were already enabled (#262).
- Every `X-Forwarded-For` and `X-Forwarded-Proto` header line from a trusted proxy is now read as one list, so a proxy that appends its own line can no longer be bypassed by a client-supplied first line, and tokenless metrics are refused when any forwarded header line is present, even an empty one (#263).
- A password change refused for a wrong current password is now recorded in the administrative audit trail and log as "Password change refused: wrong current password" with outcome `failure`. Destination saves, enables, disables, and removals are refused with an error when the destinations cannot be read first, instead of being applied without an audit record or notice (#276).
- An SMTP URL with `usehtml=yes` now receives an HTML-escaped body with `<br>` line breaks, and an ntfy URL with `markdown=yes` the Markdown rendering with escaped values, so a key description, display name, or share recipient can no longer add a link, image, or other markup to an alert (#268).
- The Settings destination list and validation errors no longer show the credential that Pushbullet, IFTTT, WeCom, and Notifiarr URLs keep in the host; those destinations are shown as `scheme://<redacted>` (#273).
- Values in notifications can no longer form a bare link or a broadcast mention: a word joiner (U+2060) is inserted inside `://` and `www.` and after the `@` of `@channel`, `@all`, `@here`, `@room`, and `@everyone` in every format, while TailState's own links keep working (#275).

### Changed
- Renovate proposes each Go release as one "Go toolchain" PR that updates the Dockerfile builder image, the `go` directive in `go.mod`, and the Dockerfile `GO_VERSION` argument together, so the toolchain alignment check passes and security releases of Go can land without manual work (#270).
- CI runs `govulncheck` in its own `vulncheck` job instead of at the end of the `go` job, so a new Go advisory is reported by name about a minute into the run rather than as a generic `go` failure after the test suite. The scheduled vulnerability scan now runs daily instead of weekly, and a manual run can open or update the tracking issue through its `report` input (#286).
- The release SBOM is generated from the built binaries only, so it no longer lists development tools from `go.mod` or the CI workflow actions. `SHA256SUMS` now covers every release asset including the SBOM, so the build-provenance attestation covers the SBOM as well (#287).

### Fixed
- `tailstate admin reset` and the other one-shot administration commands wait up to 30 seconds for the database write lock instead of 5, so a busy service no longer makes them fail with "database is locked (SQLITE_BUSY)" (#269).
- `/api/v1/evidence` now builds its pack exactly as the History download does: up to 100 batches by default instead of 20, and a positive `limit` requests a smaller pack, with `truncated` and `next_cursor` set when more batches match (#277).
- Telegram destinations whose URL sets `parsemode=Markdown`, `MarkdownV2`, or `None` no longer lose alerts: Telegram rejected the unescaped plain text (for example collector names such as `device_details`) with HTTP 400, which dead-lettered them. Every Telegram message is now sent as TailState's escaped HTML rendering with `parsemode=HTML`, and a one-time notice per destination logs that the URL's parse mode is overridden (#267).
- Slack Web API errors reported in an HTTP 200 response (`invalid_auth`, `token_revoked`, `channel_not_found`, `not_in_channel`, `msg_too_long`, `invalid_blocks`, and other non-temporary codes) dead-letter on the first attempt with a specific reason, shown in History and the Settings test, instead of holding the destination's queue for 24 hours as "notification delivery failed". `ratelimited`, `internal_error`, and other temporary codes are still retried, and HTTP 410 (a webhook for an archived channel) is now permanent like 404 (#272).
- A digest line too long for a destination (for example a fleet line with very long escaped values) is replaced by the "Shortened for this destination" note with its high-severity count instead of being cut by bytes, which could leave a Telegram `<code>` tag or an entity open and get the digest rejected (#274).
- Tagging (or untagging) every device of a small tailnet is no longer summarised as an "Upstream schema change": a field whose change is high severity is excluded from schema-change detection, so each device is listed with its tag, or one fleet line shows the tag (#282).
- A notification destination whose service URL cannot be decrypted with the current master key (for example one saved by a service that kept running through `admin rekey`) no longer stops delivery to every destination. Its notifications are dead-lettered with a reason naming the destination, Settings still loads and flags it so it can be saved again, disabled, or removed, and the Status page's delivery table shows it. `admin rekey` now takes the service lock and refuses to run while the service is up, like `admin compact` (#264).
- The WAL checkpoint after a retention pass no longer blocks writers for up to 5 seconds while a reader (such as a long History read or `admin backup`) is active. It now gives up at once and a later pass truncates the log (#283).
- The Status page's **Expiring soon** card and the daily expiry check read only the fields they need from each device and key snapshot instead of decoding every full snapshot on each refresh, which keeps memory use per render small on large tailnets. The listed items are unchanged (#284).
- Retention now removes an expired change batch together with all of its events in one transaction, so `evidence audit` and evidence exports running during cleanup can no longer see a partly deleted batch and report it as tampered (#285).

## [0.18.1] - 2026-10-09

- **Schema:** 17 (unchanged)
- **Rollback:** image-only rollback to 0.18.0 is safe.

### Changed
- Digests no longer carry an "Attributed: X of Y changes" header line. Most changes (client versions, addresses, OS updates) are reported by the device itself and never have an administrator to attribute, so the line mostly read "Attributed: 0 of N". Known actors are still named on each change line, and "Attribution unavailable" still appears when the audit log lookup failed. The counts line ("3 changed · ⚪ 3 low") is left out when the batch has a single change kind and a single severity, since the title already says it (#256).

### Security
- Builds with Go 1.27.2 and `golang.org/x/net` v0.60.0, which fix vulnerabilities in `net/http` (HTTP/2), `crypto/tls`, `html/template`, and `mime/multipart` reported by govulncheck in TailState's call paths (#254, #255).

## [0.18.0] - 2026-10-08

- **Schema:** 17 (unchanged)
- **Rollback:** image-only rollback to 0.17.1 is safe; events recorded on 0.18.0 keep their element-level field paths in History.

### Added
- Device sharing changes are described by recipient and get their own severity: digests show "🔴 🔗 **build-01** share accepted by bob@example.com", "shared via a new invite link (multi-use, exit node allowed)", "share with alice@example.com removed", "exit node allowed", or "invite e-mail resent" instead of invite JSON. A share accepted (or accepted by another user), newly allowed to use the exit node, or created multi-use, with the exit node allowed, or already accepted is high; a new single-use share, a removed share, and other invite changes are medium; an e-mail resend and identifier changes (`tailnetId`, `sharerId`, `deviceId`, `created`, `acceptedBy.id`, the invite URL fingerprint of an accepted share) are low. The same bookkeeping on two or more shares with the same recipient is one line ("2 device shares with alice@example.com (ludus, spraakwater): `tailnetId` changed"). Routing by minimum severity follows the new levels; History, the API, and evidence packs keep the recorded fields and values (#251).

### Changed
- Changes inside lists of objects are reported per element instead of as two truncated JSON blobs: a list whose objects carry a unique `id` (or `nodeId`/`address`), such as a device's `deviceInvites`, is compared element by element, so one changed invite field is one change at `deviceInvites[5861427050514914].tailnetId`, and an added or removed invite is one change at `deviceInvites[<id>]`. Reordering such a list is no longer a change. Lists of plain values, lists without such an identity, and the ordered DNS lists are compared as before. History, the API, and evidence packs show the new paths verbatim (events recorded earlier keep theirs, and old and new evidence packs verify), a field mute rule for a list (`device_details.deviceInvites`) covers its elements, and fleet and schema summaries group the same field of different elements. No re-baseline or schema change is needed (#250).

## [0.17.1] - 2026-10-07

- **Schema:** 17 (unchanged)
- **Rollback:** image-only rollback to 0.17.0 is safe.

### Fixed
- Discord destinations that explicitly set Shoutrrr's `splitlines=yes` now preserve every line in messages longer than ten lines. The pinned Shoutrrr pseudo-version includes the upstream batching fix; TailState still uses its existing whole-line delivery by default (#242).

## [0.17.0] - 2026-10-06

- **Schema:** 17 (unchanged)
- **Rollback:** image-only rollback to 0.16.0 is safe; destinations that select the new Teams or Telegram HTML format fall back to the automatic format on 0.16.0.

### Added
- Notifications carry their severity to services that support it: the highest severity of a digest (or a fixed level for health alerts, expiry warnings, configuration changes, and the Settings test) sets the ntfy priority and tags (4/3/2, `rotating_light`/`warning`/`information_source`), the Pushover priority (1/0/-1, never the acknowledgement-only 2), the Gotify priority (8/5/2), the Opsgenie priority (P2/P3/P5), and a red, orange, or grey colour for Discord embeds, Slack attachments, and Teams card titles. A value set in the destination URL wins, services without these keys receive none, and messages queued before the upgrade keep the provider's default (#234).
- Telegram notifications use Telegram's HTML formatting: names in bold, values in `<code>`, remarks in italics, and the History and Status links as labelled anchors to the public URL, sent with `parsemode=HTML` and the title. Every value is HTML-escaped, the 4,096-byte budget is counted on the rendered HTML, and a `parsemode` set in the URL is respected (Markdown modes receive plain text). Plain text stays available as a format override, and "Telegram HTML" is a new override (#235).

### Changed
- Digests use a compact layout: the title states the number of changes, leads with the highest severity's icon, and counts that severity ("🔴 19 Tailscale changes (5 high) · prod (example.com)"), so push and e-mail previews show volume and urgency; change lines read "🔴 ✏️ **web-02** (device) changed" instead of repeating kind and severity; fleet transitions on the same resources share one line ("12 devices: clientVersion 1.80.2 → 1.82.0, updateAvailable true → false"); counts use collector nouns and proper plurals; device names lose the tailnet's MagicDNS suffix (History, the API, and evidence packs keep it); times are shown as "6 Oct 2026 09:14 UTC"; and one closing context line names the muted count, time, and History link and is kept when a digest is shortened. The assessment's sample digest is about 36% smaller than in v0.15.0 with every change, actor, and field still present (#236).
- Digests name an actor only when the configuration audit log knows it, on the change's own line ("🔴 ✏️ **Tailnet policy** changed by alice@example.com via admin console", or on a "Changed by" line when the line is long), and fleet and schema summaries name the actors of the changes they stand for. There are no more "Changed by: actor unknown" lines; instead the header states "Attributed: 4 of 19 changes", or "Attribution unavailable" when the lookup failed. History, the API, and evidence packs keep their explicit "actor unknown" (#233).

### Fixed
- Microsoft Teams notifications no longer show raw `###` headings, backticks, and backslashes: Teams destinations get their own rendering for the Adaptive Card TextBlock subset (the title as the card title, `**bold**` names, plain values, `- ` list items, `[label](url)` links), with values escaped by look-alike characters instead of backslashes so they cannot form links or emphasis. The rendering is also available as the "Microsoft Teams" format override in Settings (#231).
- Markdown notifications no longer add backslashes to ordinary names and labels: values escape only the characters that change inline meaning (`*`, `_`, `[`, `]`, `` ` ``, `<`, `\`, `~`, `|`), so `prod-monitor (example.com)`, `ci-runner auth key`, and e-mail addresses read and copy as they are. Images, links, emphasis, HTML, and autolinks inside values stay inert, and a generated-value test checks that no rendered line in any format starts with tenant-controlled text (#232).

## [0.16.0] - 2026-10-06

- **Schema:** 17 (unchanged)
- **Rollback:** image-only rollback to 0.15.0 is safe.

### Changed
- Notification field lines and fleet summaries show readable values instead of raw JSON and hashes: policy sections as "section `acls` changed/added/removed" with 8-character fingerprints, redacted secrets as "secret changed (fingerprint … → …)", set, or removed, text without JSON quotes, list changes as `+added`/`−removed` elements, ordered DNS lists in their new order, and absent values as "(not set)". History, the API, and evidence packs keep the full values (#230).

### Fixed
- Slack notifications arrive as one message with a title, a non-empty preview text, and the body in Block Kit sections, instead of one attachment bar per line. The payload is sent by TailState's own bounded, redirect-rejecting HTTP client for both webhook and token URLs, with the same error classification, mention and link escaping, and size fitting as before (#229).
- Digests list changes by severity (high, then medium, then low; fleet and schema summaries included, by collector and name within a severity), so destinations with small message budgets such as Telegram and Pushover drop the least important changes first; when high-severity changes must still be dropped, the shortening note says how many (#226).
- Discord notifications longer than 10 lines no longer lose their first lines and repeat later ones: the body is sent in one webhook request as embeds of whole lines, with `splitlines=no` unless the URL sets it. A URL that forces `splitlines=yes` keeps Shoutrrr's behaviour and is flagged by the Settings test and `doctor` (`discord_splitlines_forced`) (#227).
- Notifications carry their title in the service's title field: email has a subject instead of none, Gotify and Pushbullet no longer show "Shoutrrr notification", and Discord, Slack, Teams, Telegram, ntfy, and Pushover show the title once instead of as the first body line. Only Shoutrrr parameters on a per-service allowlist derived from the pinned Shoutrrr release are passed, and a title set in the destination URL wins (#228).

## [0.15.0] - 2026-10-06

- **Schema:** 17 (migrates from 16)
- **Rollback:** restore the pre-upgrade backup; older releases refuse a schema 17 database.

### Changed
- Leases, token and session expiries, retry times, and retention compare correctly within the same second: timestamps are stored in a fixed-width UTC form (`2006-01-02T15:04:05.000000000Z`) instead of RFC 3339 with trailing zeros dropped, which sorted `…:00Z` after `…:00.1Z`. Schema 17 rewrites stored operational timestamps in bounded, resumable transactions; signed observation times keep their bytes and are compared against whole-second bounds. The web server, collector batch application, schema migrations, monitor engine, and Tailscale client are split into smaller files and named phases without other behaviour changes (#197).

### Documentation
- The README is split into focused pages under `docs/` (monitoring, notifications, history and evidence, operations, security, metrics) with a concise quick start; per-schema migration details moved to `UPGRADING.md`. New example Prometheus alert rules in `docs/prometheus/alerts.yml` (dead letters, stuck or paused delivery, collector failures and degraded readiness, storage pressure and an unenforced database limit, dead webhook triggers, failing attribution lookups) are validated with `promtool` in CI. Shoutrrr links point to the `nicholas-fedor/shoutrrr` fork's documentation, and `.env.example` lists every Compose variable, including the commented storage limits, with a pinned image version (#194).

## [0.14.0] - 2026-10-06

- **Schema:** 16 (migrates from 14 through 15)
- **Rollback:** restore the pre-upgrade backup; older releases refuse a schema 16 database. New evidence exports use format v5, which older releases cannot verify (v3 and v4 packs still verify).

### Added
- Change attribution from the Tailscale configuration audit log (`logs:configuration:read`, included in `all:read`): History, digests in every message format, `/api/v1/history`, and evidence packs (format version 5, signed in the ledger payload) name who made each change, or "actor unknown" without failing the batch. Only the actor, action, target, and time are stored, never the audit log's old/new values. A `403`/`404` degrades silently and shows as unsupported on the status page; lookups have a 10-second budget and are counted in `tailstate_attribution_lookups_total`. Schema 16 adds `events.attribution` and `event_batches.attribution_status`; version 3 and 4 packs still verify (#173).

### Changed
- `oauth_apps` changes (created, removed, or changed) are classified as high severity, like keys, because OAuth applications grant API access. Events recorded earlier keep their stored severity (#174).

### Fixed
- Each destination receives notifications in creation order after an outage, and a failing or hanging destination delays the others by at most one send timeout per delivery pass (#159).
- Large histories export as a chain of signed evidence packs instead of failing: a pack that reaches the read, event, ledger-link, or size budget carries the batches that fit with `truncated` and `next_cursor`, and the History page offers **Download next part** (#155).

### Security
- Administrator passwords follow a length-first policy with a common-password blocklist; Settings can change the password, list sessions, and sign out other sessions; sessions end after 60 minutes idle (the status auto-refresh does not count); HSTS on HTTPS requests only; `__Host-` session cookies when cookies are secure. Schema 15 adds `sessions.last_seen_at` (#189).
- Administrative audit trail (`admin_audit`, schema 15, 365-day retention) for sign-ins, password and session changes, settings (including OAuth scopes and expiry warnings), destinations, mute rules, Reconcile now, and Retry dead letters, with a "TailState configuration changed" notice to previously enabled destinations for high-risk changes (#177).
- Scoped, read-only API tokens (`status:read`, `history:read`, `evidence:read`; hashed in schema 15, shown once after Post/Redirect/Get) and `GET /api/v1/status`, `/api/v1/history` (NDJSON, History filters including dates, bidirectional cursors), and `/api/v1/evidence` (#196).

### Documentation
- `/metrics` documentation matches the code: Compose and `docker run -p` deployments set the bearer token in `.env` and scrape with a header file, the HTTPS override scrapes through the proxy, and token-less scraping is limited to local loopback (#160).

## [0.13.0] - 2026-10-06

- **Schema:** 14 (migrates from 13)
- **Rollback:** restore the pre-upgrade backup; older releases refuse a schema 14 database. New evidence exports use format v4, which older releases cannot verify (v3 packs still verify).

### Added
- Notifications name the instance and tailnet, state when the batch was observed, link to History and Status when `TAILSTATE_PUBLIC_URL` is set, and group collector health changes per poll with bounded reasons (#176).
- Built-in change severity and per-destination routing by severity, collector, and change kind (#174).
- Mute rules, fleet-wide summaries, and upstream schema-change detection; posture expiry timestamps are ignored (#175).
- Per-service rendering: Markdown, Slack mrkdwn, or plain text, chosen per destination (#185).
- Proactive warnings for expiring device node keys and auth keys, and an "Expiring soon" status card (#183).
- `services` and `oauth_apps` collectors, DNS read from `/dns/configuration`, and configurable OAuth scopes (#184).
- Status/Settings/History usability: correct labels and time zones, Reconcile now, retry dead letters, webhook state, readable storage, date filters, and bidirectional paging (#186).
- `help` at every level, documented exit codes, `admin backup` (online) and `admin compact` (offline) commands (#190).
- Used-bytes storage accounting, a WAL size cap, and a read-only connection pool for health, metrics, status, and History (#191).

### Changed
- One shared, responsive, accessible layout with a light theme (#187).
- Destination actions use Post/Redirect/Get; expired sessions return to the original page after login; removing a destination requires confirmation; a CSRF failure now returns `403` without ending the session (#188).
- The healthcheck follows `TAILSTATE_LISTEN_ADDR`; the listener is bound before polling starts (#190).

## [0.12.0] - 2026-10-06

- **Schema:** 13 (migrates from 12)
- **Rollback:** restore the pre-upgrade backup; older releases refuse a schema 13 database, and new encrypted values use a bound envelope that older releases cannot read.

### Security
- Credential-form challenges are stateless until submitted; GET floods can no longer lock out login, setup, or reset (#144).
- Throttling keys IPv6 by /64, adds a global failure budget, and returns `429` with `Retry-After` (#145).
- Encrypted values are bound to their storage location; database and WAL files are created private; `/data` is `0700` in the image (#166).
- Deleted notification destinations no longer keep decryptable credentials (#153).
- `evidence public-key` and `admin reset` never create or migrate a database (#154).

### Fixed
- Persisted collector deadlines survive restarts and settings saves (#146).
- `device_details` reports every missing device and refreshes stalest-first (#147).
- Failed or partial collectors back off; overlapping webhook triggers poll once (#148).
- Transient 502/503/504 and token-endpoint failures are retried; cursor pagination keeps its query (#149).
- Shared/external users are monitored (#150); one device change is reported once (#151).
- Unchanged polls no longer rewrite snapshots (#152).
- Settings are validated locally and the Tailscale test stays within the write deadline (#156).
- Notification code spans render without backslashes (#157); delivery failures are classified from the real HTTP response (#158).
- Identity changes dead-letter in-flight notifications (#161); single-object endpoints must return JSON objects (#162).
- `/metrics` is atomic with HELP/TYPE everywhere; consistent notification state; container `doctor` reports `ok` (#163).
- Unknown paths return `404` (#164); retention-cleanup errors back off (#165).
- Authentic out-of-bounds webhooks trigger a full reconciliation (#167).
- Matrix password URLs log in once per delivery through TailState's transport (#170).
- The evidence audit reads its head from one snapshot (#171); retention cleanup uses index searches only (#172).

### Added
- Sigstore-signed build provenance for release images (#178).
- Standalone binaries with checksums, SBOM, provenance, and a systemd unit (#195).

## [0.11.16] - 2026-10-05

- **Schema:** 12 (unchanged)
- **Rollback:** image-only rollback to 0.11.15 is safe.

### Fixed
- The HTTPS Compose override gives TailState outbound network access (#140).
- The SQLite storage budget stays enforced after interrupted statements (#141).
- Removing or adding a log stream is reported as drift (#142).
- Digests are fitted to each notification service's message limit (#143).

### Security
- Backup/restore helpers mount only the data volume and require checksums (#169).
- Compose and Caddy runtime hardening (#192); repository security settings, `SECURITY.md`, and templates (#179).

### Changed
- Images are cross-compiled natively; drifting base-image labels removed (#168, #181).
- CI lint guards, weekly vulnerability scan, and release workflow hardening (#180, #193).

## Earlier releases

Releases before 0.11.16 are described in their
[GitHub release notes](https://github.com/crypt0rr/TailState/releases); their
schema versions are listed in [UPGRADING.md](UPGRADING.md#schema-history).

[Unreleased]: https://github.com/crypt0rr/TailState/compare/v0.21.2...HEAD
[0.21.2]: https://github.com/crypt0rr/TailState/compare/v0.21.1...v0.21.2
[0.21.1]: https://github.com/crypt0rr/TailState/compare/v0.21.0...v0.21.1
[0.21.0]: https://github.com/crypt0rr/TailState/compare/v0.20.5...v0.21.0
[0.20.5]: https://github.com/crypt0rr/TailState/compare/v0.20.4...v0.20.5
[0.20.4]: https://github.com/crypt0rr/TailState/compare/v0.20.3...v0.20.4
[0.20.3]: https://github.com/crypt0rr/TailState/compare/v0.20.2...v0.20.3
[0.20.2]: https://github.com/crypt0rr/TailState/compare/v0.20.1...v0.20.2
[0.20.1]: https://github.com/crypt0rr/TailState/compare/v0.20.0...v0.20.1
[0.19.1]: https://github.com/crypt0rr/TailState/compare/v0.19.0...v0.19.1
[0.19.0]: https://github.com/crypt0rr/TailState/compare/v0.18.2...v0.19.0
[0.18.2]: https://github.com/crypt0rr/TailState/compare/v0.18.1...v0.18.2
[0.18.1]: https://github.com/crypt0rr/TailState/compare/v0.18.0...v0.18.1
[0.18.0]: https://github.com/crypt0rr/TailState/compare/v0.17.1...v0.18.0
[0.17.1]: https://github.com/crypt0rr/TailState/compare/v0.17.0...v0.17.1
[0.17.0]: https://github.com/crypt0rr/TailState/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/crypt0rr/TailState/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/crypt0rr/TailState/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/crypt0rr/TailState/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/crypt0rr/TailState/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/crypt0rr/TailState/compare/v0.11.16...v0.12.0
[0.11.16]: https://github.com/crypt0rr/TailState/compare/v0.11.15...v0.11.16
