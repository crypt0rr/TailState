# Notifications

TailState delivers every change digest, collector health alert, expiry
warning, storage pressure notice, and release notice through [Shoutrrr](https://shoutrrr.nickfedor.com/latest/)
destinations configured on the authenticated Settings page. Notifications are
an alerting channel, not the record: every change is also kept in
[History](evidence.md), and delivery problems are visible in
[metrics](metrics.md).

## Destinations

Any service registered by the pinned release of the [nicholas-fedor/shoutrrr](https://github.com/nicholas-fedor/shoutrrr) fork (see `go.mod`) is accepted. See the [Shoutrrr service overview](https://shoutrrr.nickfedor.com/latest/services/overview/) for supported endpoint schemes and provider-specific URL formats. Generic webhooks can be configured with `generic://` URLs and Shoutrrr query options such as `template=json&messagekey=text`.

Shoutrrr supports Mattermost natively, for example:

```text
mattermost://TailState@mattermost.example/hooks-token?icon=satellite
```

For Matrix, prefer an access-token URL such as `matrix://:<access-token>@matrix.example/?rooms=!roomid:matrix.example`. A `matrix://user:password@host/...` URL makes Shoutrrr log in to the homeserver on the first send through each sender, inside the same 15-second send timeout as the message. TailState creates a sender for every delivery attempt and every test send, so each one logs in once; saving a destination does not log in. Those logins use TailState's bounded, redirect-rejecting transport, and a rejected or rate-limited login is classified like any other provider response, but frequent logins can still hit homeserver login rate limits (for example Synapse's `rc_login`) and each one issues a new access token. Token URLs authenticate without a login request.

Destinations are added, edited, tested, and removed on the Settings page; see
[Web interface](operations.md#web-interface). Adding a destination, or changing
its URL, asks for the current administrator password (see
[Step-up](security.md#step-up-for-persistence-granting-actions)).

### URL validation

Shoutrrr v0.23.0 and later releases validate URLs and send configuration
more strictly. A URL accepted by an older TailState release can fail
validation or delivery after an upgrade. In particular:

- Discord webhook and thread IDs must be numeric; Twilio account SIDs must
  be `AC` followed by 32 hexadecimal characters.
- Google Chat URLs must include their space path, Zulip URLs need an API key,
  and a Lark token must be a single path segment.
- MQTT topics cannot contain `+`, `#`, or a null character. MQTT and SMTP
  ports must be between 1 and 65535.
- Every service except `generic`, `logger`, and Google Chat (`googlechat`,
  `hangouts`) rejects unknown query keys. Teams and Notifiarr ignored them
  before TailState 0.20.5.
- Queries cannot contain malformed escapes or literal semicolons (except in
  ntfy), a setting cannot appear under two spellings such as `title` and
  `Title`, and URLs cannot end in a bare `#`.
- A Matrix send joins each configured room before posting, even when the
  destination specifies a room ID. The account must be able to join the room.
  A send without configured rooms fails if the account has joined none.
- A Microsoft Teams workflow URL must include a non-empty `sig` query
  parameter. Use the signed URL from a workflow trigger that accepts requests
  without sign-in.

TailState checks the stored URL of every enabled destination when it starts,
in [`doctor`](operations.md#deployment-diagnostics), and on the Settings page.
A destination whose URL is rejected is named there, never with its URL.
TailState still starts, and the other destinations keep working.

A notification for a rejected URL is recorded as "destination URL is not
accepted by this release; edit the destination" and is not dead-lettered at
once: it stays queued with the normal retries. Correct the URL in Settings,
using the provider's current format, and the waiting notifications are
delivered at their next retry, at most 72 minutes later. Those that have
waited for 24 hours are dead-lettered. TailState does not rewrite stored
destination URLs.

The check only parses the URL. After upgrading, also use **Send test**
for every enabled destination in Settings.

For a self-hosted HTTPS endpoint, use a certificate trusted by TailState.
`skiptlsverify` has no effect for a service with an HTTP API, such as `ntfy`,
`gotify`, `mattermost`, `matrix`, or `generic`: the URL is accepted, but
TailState sends with its own HTTP client, which always verifies the certificate.
Only `mqtt`, `smtp`, and `xmpp` open their own connection and follow the option;
leave it out there too, because anyone on the network path could then read the
messages and the credentials. `disabletls` selects an unencrypted connection and
must not be used to solve certificate verification failures.

## Message content and rendering

- Every notification names the tailnet (prefixed by `TAILSTATE_INSTANCE_LABEL` when set) in its title and states when it was observed, in a compact UTC form such as `6 Oct 2026 09:14 UTC` (History and the API keep full RFC 3339 times): digests on their closing context line, other notifications on an `Observed at` line. With `TAILSTATE_PUBLIC_URL` set, digests link to their History batch (`/history?batch=<id>`) and health alerts and expiry warnings to `/status`; storage pressure notices link to `/settings`. The Settings test message names the instance, tailnet, TailState version, and time.
- Multiple changes in one poll become one digest, fanned out into one durable outbox item per enabled destination (subject to its [routing rules](#severity-and-routing)). The outbox stores a format-neutral message that is rendered when it is sent, in the format the receiving service displays: Slack mrkdwn for `slack`, `googlechat`, and `hangouts` (single-asterisk bold, no `###` headings, `<url|label>` links, and `&`, `<`, `>` escaped so a resource name cannot mention a channel), the Teams subset of Markdown for `teams` (see [Microsoft Teams](#microsoft-teams)), Telegram HTML for `telegram` (see [Telegram](#telegram)), plain text for `smtp`, `pushover`, `matrix`, `ntfy`, `gotify`, `signal`, `bark`, `join`, `lark`, `wecom`, `pushbullet`, `ifttt`, `opsgenie`, `pagerduty`, `mqtt`, `mqtts`, `twilio`, `xmpp`, `xmpps`, `signalgrid`, `healthchecks`, and `watchgoose`, and Markdown for every other service (`mattermost`, `discord`, `fluxer`, `rocketchat`, `zulip`, `homeassistant`, `notifiarr`, `generic`, and `logger`). Each destination can override the automatic choice under **Edit destination** in Settings (Markdown, Slack mrkdwn, plain text, Microsoft Teams, or Telegram HTML); the Settings test message uses the same format. Home Assistant shows its default persistent notification as Markdown; for a `homeassistant` URL that calls a notify action instead (such as `service=notify.mobile_app_phone`), choose plain text. Each digest is fitted to the receiving service's message limit (for example 4,096 bytes for Telegram, Lark, and ntfy, 2,048 for WeCom, 1,500 for Twilio, 1,024 for Pushover, 4,000 for Fluxer, and 10,000 for Healthchecks, Watchgoose, and Zulip) by dropping whole lines from the end and adding an explicit "lines omitted, see History" note. A `title` set in the URL counts toward the limit for the services that count it with the body (Discord, Fluxer, Healthchecks, Mattermost, Telegram, Twilio, Watchgoose, and Zulip). A digest near the Twilio limit is sent, and billed, as about 20 SMS segments, so consider a [routing rule](#severity-and-routing) for that destination. A message that is still too large, because Shoutrrr refuses to send it or the provider answers with HTTP 413, is dead-lettered immediately as "message too large for this destination" instead of being retried for 24 hours, so it does not hold back later alerts. A Zulip topic over the server's limit is reported the same way. A provider that answers with HTTP 400 instead is also dead-lettered immediately, with that status as the reason (see [Delivery semantics](#delivery-semantics)).

## Example digest

A batch of 19 changes (with attribution, 3 muted changes, and a 12-device
client rollout) as an email, ntfy, Gotify, or Pushbullet destination receives
it in plain text. The first line is the title, which these services show in
their own title field (see [Titles](#titles)):

```text
🔴 19 Tailscale changes (5 high) · prod (example.com)
2 created, 17 changed · 🔴 5 high, 🟠 2 medium, ⚪ 12 low

🔴 ✏️ web-02 (device) changed by ci-bot [api key]
  • tags: +tag:db
🔴 ➕ kAbc123CNTRL (key) created by alice@example.com
🔴 ✏️ Tailnet policy changed by alice@example.com
  • section acls changed (3f9a1c0e → c41b7e2a)
  • section ssh added (9e8d7c6b)
🔴 ✏️ bob@example.com (user) changed by alice@example.com
  • role: member → admin
🔴 ✏️ SIEM webhook (webhook) changed
  • endpointUrl: secret changed (fingerprint aa11bb22 → 99887766)
🟠 ➕ laptop-new (device) created
🟠 ✏️ DNS configuration changed
  • searchPaths: now example.com, corp.example.com
⚪ 📦 12 devices: clientVersion 1.80.2 → 1.82.1

3 muted changes not shown · 5 Oct 2026 12:00 UTC · Batch 1842 in History: https://tailstate.example/history?batch=1842
```

The layout is compact:

- **Title:** the number of changes, led by the icon of the highest severity
  and with the count of that severity (high or medium), so push and e-mail
  previews show volume and urgency. Services with a title field receive it
  there.
- **Header:** the counts by kind and by severity; zero counts are left out.
  The line is left out when the batch has a single kind and a single
  severity, since the title already says it ("⚪ 3 Tailscale changes" for
  three low-severity changes). When the configuration audit log lookup
  failed, the header states "Attribution unavailable" (see
  [Change attribution](monitoring.md#change-attribution)).
- **Actors:** a known actor is named on the change's own line ("changed by
  alice@example.com"), or on a "Changed by" line below it when the line would
  be long; fleet and schema summaries name the actors of the changes they
  stand for ("· by ci-bot [api key] (3 of 12)"). Changes without a known
  actor name none; History, the API, and evidence packs still record "actor
  unknown" for them.
- **Change lines:** the severity and kind icons, the name, the resource type
  ("device", "user", "key"; left out for the single policy, DNS, settings,
  contacts, and log streaming resources), and the kind as a word, so the line
  reads the same in plain text and to screen readers. Field changes follow as
  bullets. Device names lose the tailnet's MagicDNS suffix
  (`web-02.tail1234.ts.net` is shown as `web-02`); History, the API, and
  evidence packs keep the full name.
- **Fleet lines:** field transitions shared by the same resources are one line,
  for example "12 devices: clientVersion 1.80.2 → 1.82.0, updateAvailable
  true → false".
- **Context line:** the muted count, the observation time, and the History
  link close the digest. When a digest is shortened for a small destination,
  change lines are dropped before this line, so it is always delivered.

The same digest per service:

| Service | Title | Body |
| --- | --- | --- |
| Email (`smtp`) | Subject | Plain text as above, without the title line |
| Telegram | Bold first line (HTML mode) | Telegram HTML: names in bold, values in `<code>`, the History link as a labelled anchor (see [Telegram](#telegram)) |
| ntfy, Gotify, Pushbullet | Notification title | Plain text as above |
| Pushover | Notification title | Plain text as above, which fits in 1,024 bytes; a longer digest is shortened ("Shortened for this destination: 7 more lines omitted…" before the context line), so the high-severity changes stay |
| Discord | Embed title | Markdown in one embed (`**bob@example.com** (user) changed by alice@example.com`, `` `role`: `member` → `admin` ``) |
| Microsoft Teams | Card title | The Teams subset of Markdown, one text block per line (`**bob@example.com** (user) changed by alice@example.com`, `- role: member → admin`) |
| Slack | Header block and preview text | Slack mrkdwn in one section (`*bob@example.com*`, links as `<url\|label>`) |
| Mattermost, Rocket.Chat, Zulip, generic webhooks | `### 🔴 19 Tailscale changes (5 high) · prod (example.com)` heading line | Markdown |
| Matrix, Signal, other plain-text services | First line | Plain text as above |

The start of the same digest in Markdown (Discord, Mattermost, Rocket.Chat,
Zulip, generic webhooks; the `###` heading line only where the title is not a
separate field):

```markdown
### 🔴 19 Tailscale changes (5 high) · prod (example.com)
2 created, 17 changed · 🔴 5 high, 🟠 2 medium, ⚪ 12 low

🔴 ✏️ **web-02** (device) changed by ci-bot \[api key\]
  - `tags`: +`tag:db`
🔴 ✏️ **bob@example.com** (user) changed by alice@example.com
  - `role`: `member` → `admin`
…
3 muted changes not shown · 5 Oct 2026 12:00 UTC · [Batch 1842 in History](https://tailstate.example/history?batch=1842)
```

And in Slack mrkdwn (the title is the header block and preview text):

```text
2 created, 17 changed · 🔴 5 high, 🟠 2 medium, ⚪ 12 low

🔴 ✏️ *web-02* (device) changed by ci-bot [api key]
    • `tags`: +`tag:db`
…
3 muted changes not shown · 5 Oct 2026 12:00 UTC · <https://tailstate.example/history?batch=1842|Batch 1842 in History>
```

The Microsoft Teams and Telegram renderings are shown in
[Microsoft Teams](#microsoft-teams) and [Telegram](#telegram).

## How values are shown

Field changes are written for reading, not as raw JSON. History, the API, and
evidence packs keep the full normalized values; only notifications present
them this way, and every value stays escaped for the destination's format.

| Value | Shown as |
| --- | --- |
| Policy section (TailState stores only a SHA-256 fingerprint of each section, never policy text) | ``section `acls` changed (`3f9a1c0e` → `c41b7e2a`)``, ``section `ssh` added (`9e8d7c6b`)``, ``section `tests` removed`` |
| Redacted secret (`{"redacted_sha256": …}`) | ``secret changed (fingerprint `aa11bb22` → `99887766`)``, `secret set`, `secret removed` |
| Text, number, or boolean | Without JSON quotes: `` `member` → `admin` ``, `` `false` → `true` `` |
| Other 64-character fingerprints | The first 8 characters and `…` |
| List of values (tags, routes, addresses) | The elements added and removed: ``+`tag:db`, −`tag:old` `` (at most 10 per side, then "N more") |
| Ordered DNS lists (nameservers, search paths) | The new order, plus what was added or removed: ``now `8.8.8.8`, `1.1.1.1` (+`8.8.8.8`)`` |
| Element of a list of identified objects (see [Change detection](monitoring.md#change-detection)) | Added or removed as `` `splitDNS.corp`: +`10.0.0.53` `` or ``−`10.0.0.53` ``; a field inside an element under its element path, for example `` `splitDNS.corp[10.0.0.53].useWithExitNode`: `false` → `true` `` |
| Absent or null value | `(not set)`; an empty string is `(empty)` |
| Object | Bounded compact JSON, with fingerprints shortened |

Fleet summaries use the same presentation, for example
"🔴 📦 6 devices: `tags` +`tag:db`".

## Device shares

A device's share invites (`device_details.deviceInvites`) get their own
🔗 lines instead of field lines. Each invite is named by its recipient: the
login name of the user who accepted it, else the invited e-mail address, else
"invite link"; flags follow in parentheses. An invite that the snapshots do
not describe is named by its ID.

| Transition | Line | Severity |
| --- | --- | --- |
| Invite created | "🔴 🔗 **nas** shared via a new invite link (multi-use, exit node allowed)", "🟠 🔗 **printer** shared via a new invite to carol@example.com" | Medium; high when multi-use, the exit node is allowed, or it is already accepted |
| `accepted` false→true | "🔴 🔗 **build-01** share accepted by bob@example.com" | High |
| `acceptedBy` set to another user | "🔴 🔗 **build-01** share now accepted by erin@example.com" | High |
| Invite removed | "🟠 🔗 **camera** share with alice@example.com removed" | Medium |
| `allowExitNode` false→true | "🔴 🔗 **gateway** share with alice@example.com: exit node allowed" | High |
| `multiUse` false→true | "… : multi-use enabled" | Medium |
| `lastEmailSentAt` | "⚪ 🔗 **kiosk** share with carol@example.com: invite e-mail resent" | Low |
| Identifiers: `tailnetId`, `sharerId`, `deviceId`, `created`, `acceptedBy.id`, and the `inviteUrl` fingerprint of an accepted share | "… : `tailnetId` changed" | Low |
| Anything else (an invited e-mail address, a flag switched off, the invite URL of a pending share, an unknown field) | The field and its values, for example "exit node no longer allowed" | Medium |

A changed invite takes the highest severity of its fields, and a device
takes the highest severity of its invites and other detail fields (posture
attributes are medium). The same bookkeeping (an e-mail resend, an identifier
change) on two or more shares with the same recipient in one batch is one
line, naming at most three devices:

```text
⚪ 🔗 2 device shares with alice@example.com (ludus, spraakwater): `tailnetId` changed
```

Recipients and device names are tenant values and are escaped like any
other (see [Escaping](#escaping)). History, the API, and evidence packs keep
the recorded invite fields and values.

## Escaping

Resource names, field values, tags, actors, share recipients, the instance label, and the
tailnet are tenant- or operator-controlled, so every renderer escapes them
for its format, and control characters and Unicode line separators always
become spaces. Every line of a notification starts with text TailState
writes itself (an icon, a label, or a list marker), so a value can never
start a heading, quote, or list; a test checks this for generated values in
every message type and format.

- **Markdown:** values in names, prose, titles, and link labels escape only
  the characters that change inline meaning: `*` and `_` (emphasis), `[` and
  `]` (links and images), `` ` `` and `<` (code, HTML, and autolinks), `\`,
  and `~` and `|` (strike-through and tables). Hyphens, dots, parentheses,
  and `#` keep their form, so `prod-monitor (example.com)`, `ci-runner auth
  key`, and e-mail addresses read and copy without backslashes. Values in
  code spans are shown verbatim, with backticks replaced by apostrophes.
- **Slack:** `&`, `<`, and `>` become entities, so a value cannot mention a
  channel or create a link, and `*`, `~`, and `` ` `` in values are replaced
  by look-alike characters.
- **Microsoft Teams:** Teams shows backslash escapes literally, so values
  use look-alike characters instead, only where they could change the
  meaning: `*` becomes `∗`, an `_` that could start or end emphasis becomes
  `＿` (one inside a word, as in `tag:prod_db`, is kept), and a `]` followed
  by `(` becomes `］`, so a value cannot form a link.
- **Telegram HTML:** every value (and every other text) is HTML-escaped
  (`&`, `<`, `>`, `"`, `'`), so a value cannot add a tag, an attribute, or an
  entity; the only tags are TailState's own `<b>`, `<i>`, `<code>`, and
  `<a href>` to the configured public URL.
- **Plain text:** values are shown as they are.
- **HTML e-mail and Markdown ntfy:** an `smtp` URL with `usehtml=yes` puts
  the body into the e-mail's HTML part, so that rendering is HTML-escaped
  (whatever the destination's format) and its lines end in `<br>`. The
  `<br>` bytes are added after the digest is fitted to its budget, so such an
  e-mail can be up to four bytes per line longer than the budget; e-mail has
  no provider size limit, and the fitted digest is sent as it is. Shoutrrr
  writes the same body into the plain-text alternative, which therefore
  shows the escaped HTML in a mail client that cannot display HTML. An
  `ntfy` URL with `markdown=yes` always receives the Markdown rendering
  (ignoring a format override), with every line ending in a Markdown hard
  line break.

In every format, a value also cannot form a bare link or a broadcast
mention: an invisible word joiner (U+2060) is inserted inside `://` and
`www.`, and after the `@` of `@channel`, `@all`, `@here`, `@room`, and
`@everyone`, so a client does not autolink a URL from a resource name or an
actor's display name, and Mattermost, Rocket.Chat, or Matrix does not
notify a whole channel. Only values change: TailState's own links to the
configured public URL keep working. A value copied out of a notification
contains the invisible character; History shows the raw value.

## Titles

The title of every notification (its icon, title, instance label, and
tailnet, for example `🧪 TailState test · lab (example.com)`) is sent in the
service's own title field where Shoutrrr has one, and the body then starts
with the first content line instead of repeating the title:

| Service | Where the title appears |
| --- | --- |
| `smtp` (email) | Subject |
| `discord` | Embed title |
| `slack` | Header block, and the message text used for push previews |
| `teams` | Card title (a bolder, medium text block) |
| `telegram` | Bold first line (HTML mode) |
| `gotify`, `ntfy`, `pushover`, `pushbullet` | Notification title |

Every other service receives the title as the first line of the message. This
includes Mattermost and Matrix, which would only prepend a separate title as
unformatted text, and Zulip, which would use it as the stream topic.

Shoutrrr fails a send that carries a parameter the service does not know, so
TailState passes only the parameters on a per-service allowlist taken from the
pinned Shoutrrr release; a test fails when a Shoutrrr update drops or renames
one of them. A parameter set in the destination URL always wins: with
`?title=` (for email `?subject=` or `?title=`) in the URL, TailState keeps the
operator's title and leaves its own as the first line of the body. Telegram
always receives a separate title, because every Telegram message is sent in
HTML mode, the only one in which Shoutrrr shows a title (see
[Telegram](#telegram)), and a Discord URL with `json=yes` receives the body
unchanged.

## Discord

A Discord message arrives as one webhook request: the title is the embed
title, and the body follows as embeds of whole lines (at most 2,000
characters each, within Discord's 6,000-character message budget), so every
line arrives exactly once and in order. TailState also passes
`splitlines=no` unless the URL sets `splitlines`.

Shoutrrr's `splitlines=yes` mode preserves long messages, including when the
URL explicitly sets that value. TailState continues to send whole-line embeds
by default unless the URL sets `splitlines`. A URL with `json=yes` sends the
body as a raw Discord payload, unchanged.

## Slack

`slack://` destinations, in both forms Shoutrrr supports (an incoming-webhook
token or a bot/user token with a channel), receive one native Slack message
instead of Shoutrrr's one attachment per line: a top-level `text` with the
title (shown in push previews), a header block with the title, and the body as
Block Kit `section` blocks of whole lines (at most 3,000 characters each and 50
blocks per message). TailState builds this payload itself, parses the URL with
Shoutrrr's Slack parser, and sends it through the same bounded,
redirect-rejecting HTTP client as every other delivery, so failures are
classified the same way (permanent 4xx, `Retry-After`); a Slack error code in an
HTTP 200 response is classified by code (see [Delivery
semantics](#delivery-semantics)). The URL options
`botname`/`username`, `icon`, `thread_ts`, `color` (which replaces the
severity colour, see [Priority and colour](#priority-and-colour); the blocks
are wrapped in one attachment with the colour bar), and `title` keep their
meaning. A destination whose format is overridden to another format
receives `plain_text` sections, which Slack never parses for mentions or
links.

## Microsoft Teams

Shoutrrr delivers a `teams://` message to a Power Automate workflow as an
Adaptive Card: the title is the card title (a bolder, medium text block), and
every body line becomes its own `TextBlock`. TextBlocks render only a subset
of Markdown (bold, italic, bulleted lists, and links), so Teams destinations
receive their own rendering instead of CommonMark:

- no `###` heading (the title is the card title, or a `**bold**` first line
  when the URL sets its own `title`);
- names in `**bold**`, and values as plain text instead of code spans;
- detail lines as `- ` list items;
- links as `[label](url)`, only to the configured public URL;
- values escaped for the TextBlock subset without backslashes (see
  [Escaping](#escaping)).

```text
2 created, 17 changed · 🔴 5 high, 🟠 2 medium, ⚪ 12 low
🔴 ✏️ **web-02** (device) changed by ci-bot [api key]
- tags: +tag:db
🔴 ✏️ **Tailnet policy** changed by alice@example.com
- section acls changed (3f9a1c0e → c41b7e2a)
…
3 muted changes not shown · 5 Oct 2026 12:00 UTC · [Batch 1842 in History](https://tailstate.example/history?batch=1842)
```

The Teams rendering can also be chosen as a destination's format override,
and a Teams destination can be overridden to Markdown or plain text.

## Telegram

Telegram destinations receive Telegram's HTML subset: names and labels in
`<b>`, remarks in `<i>`, values in `<code>`, and the History and Status links
as `<a href>` anchors (only to the configured public URL). TailState sends
the message with `parsemode=HTML` and the title, which Shoutrrr puts in bold
on the first line:

```text
<b>🔴 19 Tailscale changes (5 high) · prod (example.com)</b>
2 created, 17 changed · 🔴 5 high, 🟠 2 medium, ⚪ 12 low

🔴 ✏️ <b>web-02</b> (device) changed by ci-bot [api key]
  • <code>tags</code>: +<code>tag:db</code>
…
3 muted changes not shown · 5 Oct 2026 12:00 UTC · <a href="https://tailstate.example/history?batch=1842">Batch 1842 in History</a>
```

The 4,096-byte budget is counted on the rendered HTML, tags and entities
included, after reserving the title; a longer digest is shortened at line
boundaries, so every tag stays closed, and a single line that is too long
for the budget is replaced by the "Shortened for this destination" note
instead of being cut. A `parsemode` set in the URL is replaced with
`parsemode=HTML`: Telegram's `Markdown` and `MarkdownV2` modes reject a
message with an unescaped `_`, `*`, `[`, or `` ` `` (and, for
`MarkdownV2`, `.`, `-`, `(`, and other punctuation), which collector names
such as `device_details` and many tenant values contain, and HTTP 400 would
dead-letter the alert. The first message to such a destination logs a
one-time notice that its parse mode is overridden; remove `parsemode` from
the URL to silence it. Plain text also stays available as the destination's
format override; Telegram HTML can likewise be chosen as an override. When
the URL sets a parse mode and the destination's override is another format,
that rendering is HTML-escaped, so it is shown as written; without a parse
mode in the URL, Shoutrrr escapes it in its own HTML mode.

## Severity and routing

Every change is classified with a built-in severity. The digest prefixes each
line with 🔴 high, 🟠 medium, or ⚪ low, the header counts the changes per
severity, and History can be filtered by severity.

The digest lists its lines by severity: every high-severity line comes before
any medium one, and every medium line before any low one. Fleet and schema
summaries are ordered by their own severity like individual changes (a low
client rollout summary never precedes a high-severity change), and lead their
severity group; within a group, changes are ordered by collector and then
name. Because a digest that is too large for a destination is shortened from
the end, the least important changes are dropped first. When high-severity
changes still have to be dropped (a batch with more of them than the
destination's budget holds), the closing note says how many, for example
"Shortened for this destination: 31 more lines omitted, including 29
high-severity changes. See TailState History for the full batch."

| Severity | Changes |
| --- | --- |
| High | Any `policy`, `log_streaming`, `settings` (tailnet settings), `webhooks`, or `oauth_apps` change (OAuth applications grant API access, like keys); a `keys` resource created; a `users` or `user_invites` resource created with a role other than `member` (for example `admin`); a `devices` resource created with tags or with `keyExpiryDisabled` true; a `users` change to `role`; a `devices` change to `tags`, `authorized` false→true, or `keyExpiryDisabled` false→true; a device share created multi-use, with the exit node allowed, or already accepted, accepted (or accepted by another user), or newly allowed to use the exit node (see [Device shares](#device-shares)) |
| Low | A `devices` change whose changed fields are all `clientVersion`, `updateAvailable`, `os`, or `distro`; a `device_details` change whose changed fields are all share bookkeeping (an invite e-mail resent, identifier changes) |
| Medium | Everything else, for example untagged devices created (with key expiry enabled), devices removed, route changes (`enabledRoutes`, `advertisedRoutes`), member users and member user invites created, other user invite changes, users removed, keys removed, DNS, contacts, posture, posture attributes, new single-use device shares, device shares removed, and `services` changes |

A changed resource takes the highest severity of its changed fields; a change
whose field list was truncated is at least medium, because the omitted fields
cannot be shown to be routine. A created resource is classified by its initial
state, so a new administrator or a device that joins already tagged reaches a
"high only" destination like the equivalent later edit would; a tag mute rule
still silences devices that routinely join with a muted tag (see
[Noise controls](#noise-controls)).

### Priority and colour

Services that support it deliver a notification with a priority, tags, or
colour taken from its severity: the highest severity in a digest, or a fixed
level for other notifications (high for collector failures, TailState
configuration changes, and storage pressure above 95%, medium for expiry
warnings and storage pressure above 80%, low for recoveries, release notices,
and the Settings test).

| Service | High | Medium | Low |
| --- | --- | --- | --- |
| ntfy (`priority`, `tags`) | 4, `rotating_light` | 3, `warning` | 2, `information_source` |
| Pushover (`priority`) | 1 | 0 | -1 |
| Gotify (`priority`) | 8 | 5 | 2 |
| Opsgenie (`priority`) | P2 | P3 | P5 |
| Discord (embed `color`) | red `0xd60510` | orange `0xff8c00` | grey `0x95a5a6` |
| Slack (attachment colour bar) | red `#d60510` | orange `#ff8c00` | grey `#95a5a6` |
| Microsoft Teams (card title `color`) | `attention` | `warning` | `default` |

A value set in the destination URL always wins, per parameter: an ntfy URL
with `?priority=5` keeps priority 5 and still receives the severity's tags.
No mapping uses a priority that needs acknowledgement (Pushover's emergency
priority 2). Services without these keys receive none, and messages queued
before this release keep the provider's default. The parameters are on the
same per-service allowlist as titles (see [Titles](#titles)).

Each destination has routing rules, edited under **Edit destination** in
Settings: a minimum severity (all, medium and high, or high only), collectors
to include (empty means all), collectors to exclude, and change kinds
(created, changed, removed; none selected means all). Fan-out renders one
digest per distinct rule set, so each destination receives only its matching
changes, and a destination whose rules match nothing in a batch receives no
digest. For example, a paging channel with "high only" receives nothing for a
batch of client upgrades, while a default destination still receives it.
Destinations created before routing existed, and new destinations, receive all
changes. Collector health, expiry warnings, storage pressure notices, and
release notifications are not inventory changes and always reach every enabled
destination.

## Noise controls

Predictable noise is reduced in the digest without losing the audit trail:

- **Mute rules** are managed under **Noise controls** in Settings (CSRF
  protected; adding one asks for the current administrator password, see
  [Step-up](security.md#step-up-for-persistence-granting-actions)). A rule
  mutes a collector (`dns`), one field path of a collector
  (`devices.clientVersion`, which also covers nested paths below it,
  `device_details.postureAttributes.attributes.custom:tier` for one posture
  attribute, and `device_details.deviceInvites`, which covers every invite
  such as `deviceInvites[5861427050514914].tailnetId`), every
  device carrying a tag (`tag:ci`), or one resource by ID or exact name. A tag
  rule silences noise on tagged devices, never the act of tagging: a device
  created or removed while carrying the tag is muted, but a changed device is
  muted only when it carries the tag both before and after the change and its
  tags did not change, so re-tagging a device out of `tag:ci` or into it is
  always notified. A tag rule also mutes posture attribute changes of a tagged
  device, judged by the device's latest recorded tags. It never mutes a
  [device share](#device-shares), which gives someone outside the tailnet
  access to the device: when one change touches both, only the share is
  notified. To mute shares, add a `device_details.deviceInvites` field rule. A
  tag rule does not cover auth keys that create devices with the tag. Muted
  changes are still recorded in History
  and in the signed evidence ledger, flagged `muted` in the History page and in
  evidence exports, but are left out of digests; the digest states how many
  muted changes it omitted, and a batch of only muted changes sends nothing. A
  change whose fields are only partly muted is notified with its remaining
  fields. Rules apply to batches recorded after they are added; at most 200
  rules are kept.
- **Mute preview:** after you add a rule, Settings shows how many of the
  recorded changes in History it would have muted, how many would have been
  notified without some of their fields, and the highest severity in each
  group, so a rule that hides something important or matches nothing is
  noticed at once. The preview uses the same evaluation as new changes and
  looks at the new rule alone. It covers the newest 1,000 changes and reads for
  at most two seconds; when older changes were not checked, the message says
  so. For a tag rule, `device_details` changes are matched by each device's
  current tags, because History does not record the tags it had at the time,
  so the counts are marked approximate, and changes whose tags are not known
  are counted separately. A preview that fails does not affect the saved rule.
- **Fleet summarisation:** when the same field transition (for example
  `updateAvailable` false→true) affects at least 5 resources of a collector in
  one batch, the digest shows one line such as "143 devices: `updateAvailable`
  `false` → `true`". Transitions that affect exactly the same resources share
  one line; the digest's context line links to the batch in History.
- **Schema-change detection:** when a field becomes newly present (or absent)
  on every resource a collector returned in one batch (at least 2 resources),
  the digest shows one "upstream schema change" line instead of one diff per
  resource. A field whose change is high severity (for example `tags` on
  devices, which the API omits for an untagged device) is never treated as a
  schema change: tagging every device of a small tailnet lists each device
  with its tag, or one fleet line with the tag from 5 devices.
- Both summaries treat the same field of different list elements as one
  field, shown with `[]` in place of the element: `backends[].weight`. An
  element added or removed is listed with its resource.

## Delivery semantics

- Each destination receives its notifications in the order they were created, also after an outage: while a destination's oldest undelivered item is backing off after a failure (or still in flight), its younger items wait behind it instead of overtaking it when their own shorter retry delay expires, so a "collector recovered" message cannot arrive before the matching "unhealthy" one. Destinations are independent: one that fails or hangs holds back only its own queue. After a destination's first failed send in a delivery pass, its remaining items in that pass are returned unsent (without counting an attempt), so a blackholed destination delays the others by at most one send timeout (15 seconds) per pass.
- Shoutrrr deliveries retry for up to 24 hours from when each item was queued (including time spent waiting behind an older item), across restarts, then remain visible as dead letters until the 30-day operational retention window expires. Delivery is at-least-once: each outbox row is leased while a sender is in flight, and if the process stops after a provider accepts a message but before the durable bookkeeping update commits, that message may be sent again after the lease expires. Per-lease fencing prevents a stale worker from changing a newer retry attempt. Disabling or removing a destination dead-letters its pending or in-flight items; newly added destinations receive only future notifications. Removing a destination also erases its encrypted URL (and overwrites the freed database space), so a leaked webhook credential is not carried into later backups; History keeps the destination name for past deliveries.
- Delivery failures are classified from the HTTP response TailState's transport actually received, never from provider error text (so a port such as `:443` or an SMTP code is not mistaken for an HTTP status). Connection failures are recorded as "failed" or "timed out". HTTP 400, 401, 403, 404, and 410 dead-letter on the first attempt as "notification rejected by provider (HTTP *n*)", because a malformed request, revoked token, deleted webhook, or archived channel cannot succeed on retry. Slack reports most Web API errors as HTTP 200 with an error code; every code except temporary ones (`ratelimited`, `internal_error`, `fatal_error`, `service_unavailable`, `request_timeout`) dead-letters on the first attempt as "notification rejected by Slack (*code*)" for known codes such as `invalid_auth`, `token_revoked`, `channel_not_found`, `not_in_channel`, and `invalid_blocks` (`msg_too_long` as "message too large"), and the Settings test shows the same reason. Other statuses (for example 429 and 5xx) are retried; a provider's `Retry-After` header (seconds or HTTP date) sets the next attempt, capped at one hour.
- If every destination is disabled, or the last destination is removed, monitoring continues and notifications are reported as paused. History keeps the changes recorded during a pause, but their digests are not sent afterwards. Notices about a condition that lasts wait for an enabled destination instead of being lost:
  - An expiry warning that comes due during the pause is queued within 15 minutes after a destination is enabled.
  - A collector that is still failing is reported by its next failed poll, and one that is still unsupported by its next recheck (every six hours).
  - A storage pressure notice is queued by the next check, at least hourly.
  - A condition that ends during the pause sends nothing, so no "recovered" message follows an "unhealthy" one that was never queued.

  A notice that was already queued when its destination was disabled stays a dead letter, and it still counts as sent: it is not repeated, and a "recovered" message can follow an "unhealthy" one that was dead-lettered. Enable the destination and use **Retry dead letters** to send it. Recoveries, the possible-mass-removal notice, and release notifications describe a moment rather than a lasting condition, so they are not sent after a pause; the Status page and History show the current state.

## Collector health alerts

- API collector failures alert after three consecutive failures and once on recovery. The failures observed in one poll are grouped into one "unhealthy" message per destination, each collector listed with a bounded reason: `auth rejected`, `rate limited`, `timeout`, `upstream 5xx`, `invalid response`, `unsupported`, `network error`, or `poll results could not be stored` (Tailscale answered, but the [database did not accept the results](operations.md#when-poll-results-cannot-be-stored)). Provider and database error text is never included. The "unhealthy" notice is committed together with the flag that marks the collector as notified, before the poll's results are applied, so a restart or shutdown during that poll does not drop it. The collectors that recover in one poll are grouped into one "recovered" message per destination. It is committed together with the poll's results, so it is queued exactly once: a poll that cannot store them sends nothing, and the recovery is sent by the next poll that can. A revoked OAuth credential therefore produces one grouped alert per poll schedule (device and inventory collectors are polled on separate schedules) instead of one alert per collector.
- A collector with an established baseline that answers `403` or `404` on two consecutive polls (see [Change detection](monitoring.md#change-detection)) stops detecting changes, so it is reported once in a grouped "unhealthy" message with reason `unsupported` and the HTTP status, for example "`policy`: unsupported (insufficient OAuth scope or plan: HTTP 403 on two consecutive polls; ...)", and once more as "recovered" when it answers again. Further `403`/`404` answers during the six-hourly rechecks send nothing. A collector that never had a baseline (an endpoint the plan or OAuth scopes never allowed) is still marked unsupported silently.
- When a complete response suddenly omits most of a collector's resources (at least 3, and more than remain), the mass-removal guard holds the removals back for two polls; the first guarded poll reports it once with reason `possible mass removal`, for example "`keys`: possible mass removal (5 of 8 resources missing from a complete response; removals are reported only if they stay missing)". If the resources stay missing, they are reported as removed a few polls later, attributed to the audit-log entries made before the guard engaged.
- A message that includes such a transition opens with "N collectors need attention" instead of "failed three consecutive polls". An unsupported or mass-removal notice that a poll decides while applying its results is queued as its own message, apart from that poll's failures, and is committed together with those results, also when the process is killed right after it.

## Storage pressure notices

- One notice is queued when the database uses more than 80% of `TAILSTATE_DATABASE_LIMIT_BYTES` and one when it uses more than 95%, naming the used size, the limit, and what to do. A full volume is not covered. See [Storage pressure notices](operations.md#storage-pressure-notices) for when they repeat and for the remedies.

## Release notifications

- Starting a different TailState release queues one durable notification containing the previous and current versions, provided monitoring is configured and at least one destination is enabled; otherwise the new version is recorded silently. Development builds (version `dev`) are not tracked.

Version tracking is introduced in v0.3.0. Its first startup records the release silently because earlier releases did not persist their version; subsequent upgrades include both exact versions in the notification.
