#!/usr/bin/env bash
set -euo pipefail

image="${1:?usage: container-backup-restore-smoke.sh IMAGE [PORT]}"
port="${2:-18083}"
run_id="${GITHUB_RUN_ID:-local}-${BASHPID}"
container_name="tailstate-backup-smoke-${run_id}"
port_blocker="tailstate-port-blocker-${run_id}"
key_file="$(mktemp)"
host_uid="$(id -u)"
host_gid="$(id -g)"
backup_dir="$(mktemp -d)"
repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
compose_file="$repo_dir/compose.yaml"
archive=""
backup_image="$(bash "$repo_dir/scripts/backup-image.sh")"

cleanup() {
    docker rm -f "$port_blocker" >/dev/null 2>&1 || true
    TAILSTATE_IMAGE="$image" \
        TAILSTATE_MASTER_KEY_FILE="$key_file" \
        TAILSTATE_CONTAINER_NAME="$container_name" \
        TAILSTATE_PORT="$port" \
        COMPOSE_PROJECT_NAME="tailstate-backup-smoke-${run_id}" \
        docker compose -f "$compose_file" down -v >/dev/null 2>&1 || true
    rm -rf "$backup_dir"
    if [[ -e "$key_file" ]]; then
        docker run --rm --user 0 \
            --volume "$key_file:/run/secrets/cleanup-key" \
            "$backup_image" \
            sh -ec 'chown "$1:$2" /run/secrets/cleanup-key && chmod 0600 /run/secrets/cleanup-key' \
            -- "$host_uid" "$host_gid" >/dev/null 2>&1 || true
    fi
    rm -f "$key_file"
}
wait_health() {
    local message="$1"
    for _ in $(seq 1 30); do
        if curl --fail --silent --show-error --max-time 2 "http://127.0.0.1:${port}/healthz" >/dev/null; then
            return 0
        fi
        sleep 1
    done
    docker compose -f "$compose_file" logs >&2 || true
    echo "$message" >&2
    return 1
}
trap cleanup EXIT

openssl rand -base64 32 >"$key_file"
if ! docker image inspect "$backup_image" >/dev/null 2>&1; then
    docker pull "$backup_image" >/dev/null
fi
# Match the documented Compose secret ownership and mode exactly. The pinned
# sidecar performs the host-file ownership change without requiring host tools.
docker run --rm --user 0 \
    --volume "$key_file:/run/secrets/tailstate_master_key" \
    "$backup_image" \
    sh -ec 'chown 10001:10001 /run/secrets/tailstate_master_key && chmod 0400 /run/secrets/tailstate_master_key'
export TAILSTATE_IMAGE="$image"
export TAILSTATE_MASTER_KEY_FILE="$key_file"
export TAILSTATE_CONTAINER_NAME="$container_name"
export TAILSTATE_PORT="$port"
export COMPOSE_PROJECT_NAME="tailstate-backup-smoke-${run_id}"

docker compose -f "$compose_file" up -d --no-build >/dev/null
wait_health "TailState health endpoint did not become ready before backup"

"$repo_dir/scripts/backup.sh" "$backup_dir"
archive="$(find "$backup_dir" -maxdepth 1 -type f -name 'tailstate-data-*.tar.gz' -print -quit)"
if [[ -z "$archive" ]]; then
    echo "backup helper did not create an archive" >&2
    exit 1
fi
"$repo_dir/scripts/restore.sh" "$archive" --yes
wait_health "TailState health endpoint did not become ready after restore"

# A port that is taken while the service is stopped makes only the start fail.
# The data is restored by then, so the helper must say that, name the
# pre-restore archive, and exit non-zero. A docker wrapper takes the port at the
# only moment it is free: just before the helper starts the service again.
port_conflict_dir="$backup_dir/port-conflict"
mkdir -p "$port_conflict_dir/bin"
port_conflict_archive="$port_conflict_dir/restore.tar.gz"
port_conflict_log="$port_conflict_dir/restore.log"
cp "$archive" "$port_conflict_archive"
cat >"$port_conflict_dir/bin/docker" <<EOF
#!/usr/bin/env bash
if [[ "\$1 \$2" == "compose start" ]]; then
    "$(command -v docker)" run -d --name "$port_blocker" --publish "127.0.0.1:${port}:8080" "$backup_image" sleep 600 >/dev/null
fi
exec "$(command -v docker)" "\$@"
EOF
chmod 700 "$port_conflict_dir/bin/docker"
docker run --rm --volumes-from "$container_name" "$backup_image" touch /data/replaced-by-restore
if PATH="$port_conflict_dir/bin:$PATH" "$repo_dir/scripts/restore.sh" "$port_conflict_archive" --yes --no-checksum >"$port_conflict_log" 2>&1; then
    cat "$port_conflict_log" >&2
    echo "restore helper reported success although the service could not start" >&2
    exit 1
fi
pre_restore_archive="$(find "$port_conflict_dir" -maxdepth 1 -type f -name 'restore-pre-restore-*.tar.gz' -print -quit)"
if ! grep -Fq 'The data was restored, but tailstate could not be started' "$port_conflict_log" \
    || [[ -z "$pre_restore_archive" ]] \
    || ! grep -Fq "Pre-restore backup: $pre_restore_archive" "$port_conflict_log" \
    || grep -Fq 'restore failed' "$port_conflict_log"; then
    cat "$port_conflict_log" >&2
    echo "restore helper did not separate the start failure from the restore" >&2
    exit 1
fi
if docker run --rm --volumes-from "$container_name" "$backup_image" test -e /data/replaced-by-restore; then
    echo "restore helper reported restored data without replacing it" >&2
    exit 1
fi
docker rm -f "$port_blocker" >/dev/null
# The command that the helper names must bring the service back with its port.
grep -Fq 'docker compose up -d --force-recreate tailstate' "$port_conflict_log"
docker compose -f "$compose_file" up -d --no-build --force-recreate tailstate >/dev/null
wait_health "TailState health endpoint did not become ready after the port was free again"

# A signal ends the helper with the status of the last command that finished.
# The helper must not take that for a complete restore: it reports a failure
# and does not start the service. The docker wrapper interrupts the helper right
# after it has stopped the service.
interrupted_dir="$backup_dir/interrupted"
mkdir -p "$interrupted_dir/bin"
interrupted_archive="$interrupted_dir/restore.tar.gz"
interrupted_log="$interrupted_dir/restore.log"
cp "$archive" "$interrupted_archive"
cat >"$interrupted_dir/bin/docker" <<EOF
#!/usr/bin/env bash
"$(command -v docker)" "\$@" || exit
if [[ "\$1 \$2" == "compose stop" ]]; then
    kill -TERM "\$PPID"
fi
EOF
chmod 700 "$interrupted_dir/bin/docker"
if PATH="$interrupted_dir/bin:$PATH" "$repo_dir/scripts/restore.sh" "$interrupted_archive" --yes --no-checksum >"$interrupted_log" 2>&1; then
    cat "$interrupted_log" >&2
    echo "interrupted restore helper reported success" >&2
    exit 1
fi
if ! grep -Fq 'restore failed before the data volume was changed' "$interrupted_log" \
    || [[ "$(docker inspect --format '{{.State.Running}}' "$container_name")" != "false" ]]; then
    cat "$interrupted_log" >&2
    echo "interrupted restore helper did not report a failed restore" >&2
    exit 1
fi
docker compose -f "$compose_file" start tailstate >/dev/null
wait_health "TailState health endpoint did not become ready after an interrupted restore"

# Maintenance run as root must not leave lock files that the service account
# cannot open, also when no lock file exists yet.
data_source="$(bash "$repo_dir/scripts/data-volume.sh" "$container_name")"
docker compose -f "$compose_file" stop tailstate >/dev/null
docker run --rm --network none --volume "$data_source:/data" "$backup_image" \
    rm -f /data/tailstate.db.lock /data/tailstate.db.maintenance.lock
docker run --rm --network none --user 0 --volume "$data_source:/data" \
    --volume "$key_file:/run/secrets/tailstate_master_key:ro" "$image" admin compact
docker compose -f "$compose_file" start tailstate >/dev/null
wait_health "TailState did not start after a compaction run as root"

# A permission failure while validating the checksum must happen before the
# service is stopped, so the running instance remains available and its data
# volume is untouched.
chmod 000 "$archive.sha256"
if "$repo_dir/scripts/restore.sh" "$archive" --yes; then
    echo "restore helper accepted an unreadable checksum file" >&2
    exit 1
fi
chmod 600 "$archive.sha256"
wait_health "TailState became unavailable after rejecting an unreadable checksum"

permission_dir="$backup_dir/read-only"
mkdir "$permission_dir"
permission_archive="$permission_dir/restore.tar.gz"
cp "$archive" "$permission_archive"
(cd "$permission_dir" && sha256sum "$(basename "$permission_archive")" >"$(basename "$permission_archive").sha256")
chmod 500 "$permission_dir"
if "$repo_dir/scripts/restore.sh" "$permission_archive" --yes; then
    echo "restore helper accepted a read-only archive directory" >&2
    exit 1
fi
chmod 700 "$permission_dir"
wait_health "TailState became unavailable after rejecting a read-only archive directory"

# Build a readable archive whose member order makes extraction fail after the
# first member is staged. The live volume must remain unchanged and the failed
# restore must leave the service stopped for operator inspection.
extraction_failure_dir="$(mktemp -d)"
mkdir -p "$extraction_failure_dir/child-source/conflict"
printf 'SQLite format 3\000' >"$extraction_failure_dir/tailstate.db"
printf 'file\n' >"$extraction_failure_dir/conflict"
printf 'child\n' >"$extraction_failure_dir/child-source/conflict/child"
extraction_failure_tar="$backup_dir/extraction-failure.tar"
extraction_failure_archive="$backup_dir/extraction-failure.tar.gz"
tar -cf "$extraction_failure_tar" -C "$extraction_failure_dir" tailstate.db conflict
tar -rf "$extraction_failure_tar" -C "$extraction_failure_dir/child-source" conflict/child
gzip -c "$extraction_failure_tar" >"$extraction_failure_archive"
rm -rf "$extraction_failure_dir" "$extraction_failure_tar"
sentinel="restore-live-sentinel-${run_id}"
docker run --rm --volumes-from "$container_name" "$backup_image" \
    sh -ec 'printf "%s\\n" "$1" > /data/restore-live-sentinel' -- "$sentinel"
if "$repo_dir/scripts/restore.sh" "$extraction_failure_archive" --yes --no-checksum; then
    echo "restore helper accepted an archive that fails during extraction" >&2
    exit 1
fi
if [[ "$(docker inspect --format '{{.State.Running}}' "$container_name")" != "false" ]]; then
    echo "failed restore unexpectedly restarted the service" >&2
    exit 1
fi
docker compose start tailstate >/dev/null
wait_health "TailState health endpoint did not recover after staged extraction failure"
sentinel_after="$(docker run --rm --volumes-from "$container_name" "$backup_image" cat /data/restore-live-sentinel)"
if [[ "$sentinel_after" != "$sentinel" ]]; then
    echo "failed restore changed the live data volume: expected $sentinel, got $sentinel_after" >&2
    exit 1
fi

unsafe_dir="$(mktemp -d)"
ln -s /data "$unsafe_dir/escape"
unsafe_archive="$backup_dir/unsafe-special-file.tar.gz"
tar czf "$unsafe_archive" -C "$unsafe_dir" escape
rm -rf "$unsafe_dir"
if "$repo_dir/scripts/restore.sh" "$unsafe_archive" --yes --no-checksum; then
    echo "restore helper accepted an unsafe symlink archive" >&2
    exit 1
fi
wait_health "TailState became unavailable after rejecting an unsafe archive"

corrupt_archive="$backup_dir/corrupt-archive.tar.gz"
printf 'this is not a gzip archive\n' >"$corrupt_archive"
if "$repo_dir/scripts/restore.sh" "$corrupt_archive" --yes --no-checksum; then
    echo "restore helper accepted a corrupt archive" >&2
    exit 1
fi
wait_health "TailState became unavailable after rejecting a corrupt archive"
# An archive without its checksum file is refused unless the operator opts
# out explicitly, and the running service is left untouched.
unchecked_archive="$backup_dir/unchecked.tar.gz"
cp "$archive" "$unchecked_archive"
if "$repo_dir/scripts/restore.sh" "$unchecked_archive" --yes; then
    echo "restore helper accepted an archive without a checksum file" >&2
    exit 1
fi
wait_health "TailState became unavailable after rejecting an archive without a checksum"

# An unrelated archive (no tailstate.db) is refused before the service stops.
foreign_dir="$(mktemp -d)"
printf 'not tailstate\n' >"$foreign_dir/notes.txt"
foreign_archive="$backup_dir/foreign.tar.gz"
tar czf "$foreign_archive" -C "$foreign_dir" notes.txt
rm -rf "$foreign_dir"
if "$repo_dir/scripts/restore.sh" "$foreign_archive" --yes --no-checksum; then
    echo "restore helper accepted an archive without tailstate.db" >&2
    exit 1
fi
if [[ "$(docker inspect --format '{{.State.Running}}' "$container_name")" != "true" ]]; then
    echo "rejecting a foreign archive stopped the service" >&2
    exit 1
fi

# Helpers mount only the data volume: the master-key secret is not visible.
data_source="$(bash "$repo_dir/scripts/data-volume.sh" "$container_name")"
if docker run --rm --network none --volume "$data_source:/data:ro" "$backup_image" test -e /run/secrets/tailstate_master_key; then
    echo "backup helper mount exposes the master-key secret" >&2
    exit 1
fi
if ! docker run --rm --network none --volume "$data_source:/data:ro" "$backup_image" test -f /data/tailstate.db; then
    echo "backup helper mount does not expose the TailState database" >&2
    exit 1
fi

# A backup taken under one master key must not be reported as restored into a
# service that runs with another key. Start a fresh instance with a different
# key, restore the original archive, and require a non-zero exit, the master key
# as a possible cause, the pre-restore archive, and a stopped service.
wrong_key_file="$backup_dir/wrong-master-key"
openssl rand -base64 32 >"$wrong_key_file"
docker run --rm --user 0 \
    --volume "$wrong_key_file:/run/secrets/tailstate_master_key" \
    "$backup_image" \
    sh -ec 'chown 10001:10001 /run/secrets/tailstate_master_key && chmod 0400 /run/secrets/tailstate_master_key'
docker compose -f "$compose_file" down -v >/dev/null
TAILSTATE_MASTER_KEY_FILE="$wrong_key_file" docker compose -f "$compose_file" up -d --no-build >/dev/null
wait_health "TailState health endpoint did not become ready with the replacement master key"
mismatch_log="$backup_dir/key-mismatch-restore.log"
if "$repo_dir/scripts/restore.sh" "$archive" --yes >"$mismatch_log" 2>&1; then
    cat "$mismatch_log" >&2
    echo "restore helper reported success for a backup made with a different master key" >&2
    exit 1
fi
if ! grep -Fq 'One possible cause is a master key file' "$mismatch_log" \
    || ! grep -Fq "Pre-restore backup: ${archive%.tar.gz}-pre-restore-" "$mismatch_log"; then
    cat "$mismatch_log" >&2
    echo "restore helper did not print the master key hint and the pre-restore archive" >&2
    exit 1
fi
if [[ "$(docker inspect --format '{{.State.Running}}' "$container_name")" != "false" ]]; then
    echo "failed restore left the service running with a mismatched master key" >&2
    exit 1
fi

echo "TailState backup/restore smoke test passed"
