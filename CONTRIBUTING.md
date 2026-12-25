# Contributing to TailState

TailState is a read-only Tailscale inventory monitor. Contributions should
preserve that boundary, the encrypted-at-rest credential model, and the
explainable history guarantees described in [README.md](README.md) and the
pages under [docs/](docs/).

## Before opening a change

Use the Go version declared in `go.mod` and keep changes focused. CI and the
release container use this same compiler; verify the two pins with
`bash scripts/check-go-toolchain.sh`. Do not add
credentials, database files, backup archives, generated coverage output, or
local Compose state to a commit.

Run the same fast checks used by CI:

```console
gofmt -w cmd internal
go mod tidy -diff
go vet ./...
go test -race -covermode=atomic -coverpkg=./... -coverprofile=coverage.out ./...
bash scripts/check-go-toolchain.sh
bash scripts/invariant-suite.sh
go tool staticcheck ./...
go tool govulncheck ./...
git diff --check
```

When changing workflows, scripts, or the Dockerfile, run the same linters as
the CI `lint` job. Their versions are pinned only in `.github/workflows/ci.yml`;
`ci_image` reads them from there:

```console
ci_image() { grep -om1 "$1:[^ ]*" .github/workflows/ci.yml; }
shellcheck -S warning scripts/*.sh
docker run --rm -v "$PWD:/repo" -w /repo "$(ci_image rhysd/actionlint)" -no-color
docker run --rm -i "$(ci_image hadolint/hadolint)" < Dockerfile
docker run --rm -v "$PWD:/repo" -w /repo "$(ci_image ghcr.io/zizmorcore/zizmor)" \
  --offline --min-severity low --config .github/zizmor.yml .github/workflows
docker run --rm --entrypoint promtool -v "$PWD/docs/prometheus:/rules:ro" \
  "$(ci_image prom/prometheus)" check rules /rules/alerts.yml
docker run --rm --entrypoint promtool -v "$PWD/docs/prometheus:/rules:ro" \
  "$(ci_image prom/prometheus)" test rules /rules/alerts_test.yml
```

When changing dependency declarations or the Renovate configuration, also
validate the updater metadata and its local dependency lookup:

```console
npx --yes -p renovate renovate-config-validator renovate.json
RENOVATE_LOG_LEVEL=warn npx --yes -p renovate renovate --platform=local --dry-run=lookup
```

The module tidy check is intentional: Go analysis tools are declared in
`go.mod`, so their content checksums must be present in `go.sum` for a clean
runner to execute `go tool staticcheck` and `go tool govulncheck`.

For container or Compose changes, also run:

```console
docker build --build-arg VERSION=dev -t tailstate:dev .
bash scripts/container-smoke.sh tailstate:dev
bash scripts/compose-smoke.sh tailstate:dev
bash scripts/proxy-smoke.sh tailstate:dev
bash scripts/remote-compose-check.sh
bash scripts/container-backup-restore-smoke.sh tailstate:dev
```

The invariant tests listed in `.github/invariant-tests.txt` are intentionally
named and should be extended when a change affects security, drift detection,
delivery, persistence, or evidence verification. Keep one exact top-level Go
test name per line; CI rejects malformed or duplicate entries and reports a
stale or failing entry with its manifest line. Add a regression test that
expresses the operator guarantee, not only a branch-coverage test.

The persistence package is split by responsibility: `auth.go` owns setup,
password and setup/reset token state; `sessions.go` owns sessions, the idle
timeout, and password changes; `admin_audit.go` owns the administrative
audit trail and its notices; `api_tokens.go` owns hashed read-only API
tokens; `settings.go` owns encrypted application
settings; `snapshots.go` owns collector application and baseline transitions;
`outbox.go` owns notification delivery bookkeeping; `status.go` owns health,
scheduling, and retention queries; `evidence.go` builds signed evidence
packs, `evidence_verify.go` verifies them, and `checkpoint.go` owns the signed
ledger-head checkpoints; and `history.go`,
`destinations.go`, and `webhooks.go` contain the corresponding audit,
endpoint, and trigger seams. `migrations.go` holds the preflight checks and
the `migrations` table that drives every schema upgrade; the steps live in
`migrations_v*.go`, and a new step is one function plus one table row. Keep
changes in the narrowest seam and add a store regression test beside the
behavior it protects.

The web package follows the same rule: `server.go` owns construction,
routing, and rendering; `auth.go`, `credential_flow.go`, and `throttle.go`
own the credential forms; and the remaining files are named after the page
or endpoint they serve.

## Data and security rules

- Never log, render, or persist OAuth credentials, webhook secrets, Shoutrrr
  URL credentials, or raw provider error text.
- Keep notification delivery at-least-once and destination-specific; a failed
  destination must not suppress another destination.
- Preserve baselines across transient, unsupported, and partial collector
  responses. A change to normalization or diffing needs a named invariant test.
- Do not rewrite historical evidence or regenerate the Ed25519 signing key
  during a master-key rekey.
- Treat database migrations and restore scripts as recovery-sensitive code;
  test wrong-key startup, rollback/error paths, and unsafe archive entries.

## Documentation

The README is the entry point: what TailState is, the quick start, the
configuration summary, development, and releases. Behaviour is documented once,
in the matching page under `docs/` (`monitoring.md`, `notifications.md`,
`evidence.md`, `operations.md`, `security.md`, `metrics.md`); migration
details live in [UPGRADING.md](UPGRADING.md). Update that page in the same
change as the behaviour, link to it instead of repeating it, and keep
`docs/prometheus/alerts.yml` in step with renamed or removed metrics.

## Pull requests

Describe the user-visible behavior, migration/rollback implications, and the
validation commands you ran. Keep dependency and GitHub Actions updates
pin-aware and explain any change to the release or coverage gates.

## Changelog and releases

Add a line under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) for every
user-visible change, referencing its issue. When preparing a release, rename
that section to the version and date and add its `- **Schema:**` and
`- **Rollback:**` lines; the release workflow refuses a tag whose CHANGELOG
entry is missing either line. A release that migrates the schema is a minor
release, and [UPGRADING.md](UPGRADING.md#schema-history) gets a new row and a
[migration details](UPGRADING.md#migration-details) entry. After the release
is published, point the pinned `TAILSTATE_IMAGE` in `.env.example` and in the
README example at it; a test keeps the two equal.
