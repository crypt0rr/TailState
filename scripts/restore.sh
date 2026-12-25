#!/usr/bin/env bash
set -euo pipefail

usage() {
    echo "usage: $0 ARCHIVE.tar.gz --yes [--no-checksum] [COMPOSE_SERVICE]" >&2
    echo "       A pre-restore archive is created beside ARCHIVE before replacement." >&2
    echo "       ARCHIVE.sha256 is required unless --no-checksum is given." >&2
    echo "       TAILSTATE_BACKUP_IMAGE may override the pinned BusyBox sidecar" >&2
}

if [[ ${1:-} == "-h" || ${1:-} == "--help" ]]; then
    usage
    exit 0
fi
if [[ $# -lt 2 || ${2:-} != "--yes" ]]; then
    usage
    exit 2
fi
source_archive="$1"
shift 2
verify_checksum=true
service=tailstate
service_set=false
for argument in "$@"; do
    case "$argument" in
        --no-checksum) verify_checksum=false ;;
        -*) usage; exit 2 ;;
        *)
            if [[ "$service_set" == true ]]; then
                usage
                exit 2
            fi
            service="$argument"
            service_set=true
            ;;
    esac
done
set -- "$source_archive"

archive="$(cd "$(dirname "$1")" && pwd -P)/$(basename "$1")"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
backup_image="$(bash "$script_dir/backup-image.sh")"
host_uid="$(id -u)"
host_gid="$(id -g)"

if [[ ! -f "$archive" ]]; then
    echo "archive not found: $archive" >&2
    exit 1
fi
archive_dir="$(dirname "$archive")"
archive_name="$(basename "$archive")"
checksum="$archive.sha256"
if [[ -f "$checksum" ]]; then
    (cd "$archive_dir" && sha256sum -c "$(basename "$checksum")")
elif [[ "$verify_checksum" == true ]]; then
    echo "checksum file not found: $checksum (pass --no-checksum to restore an archive without one)" >&2
    exit 1
else
    echo "warning: restoring $archive without checksum verification" >&2
fi

# The successful path writes a pre-restore archive beside the source archive.
# Check that destination before stopping TailState; otherwise a read-only or
# full backup directory would leave a healthy service stopped even though no
# restore mutation had begun.
write_probe="$(mktemp "$archive_dir/.tailstate-restore-write.XXXXXX")" || {
    echo "restore directory is not writable: $archive_dir" >&2
    exit 1
}
rm -f "$write_probe"

mapfile -t containers < <(docker compose ps -aq "$service")
if [[ ${#containers[@]} -ne 1 || -z "${containers[0]}" ]]; then
    echo "expected exactly one existing Compose container for service $service" >&2
    exit 1
fi
container="${containers[0]}"
running="$(docker inspect --format '{{.State.Running}}' "$container")"
data_source="$(bash "$script_dir/data-volume.sh" "$container")"

# The pre-restore archive is written after the service is stopped. Refuse to
# enter that state when the destination filesystem cannot conservatively hold
# an uncompressed copy of the data volume plus a small metadata margin. This
# turns a predictable disk-full condition into a safe preflight failure; the
# atomic swap and rollback still handle space exhaustion that occurs later.
available_kib="$(df -Pk "$archive_dir" | awk 'NR == 2 { print $4; exit }')"
if [[ "$available_kib" =~ ^[0-9]+$ ]]; then
    if ! data_kib="$(docker run --rm --network none --volume "$data_source:/data:ro" "$backup_image" du -sk /data | awk 'NR == 1 { print $1; exit }')"; then
        echo "could not measure the data volume before restore" >&2
        exit 1
    fi
    if [[ "$data_kib" =~ ^[0-9]+$ ]]; then
        required_kib=$((data_kib + 1024))
        if (( available_kib < required_kib )); then
            echo "insufficient free space for the pre-restore archive: ${available_kib} KiB available, ${required_kib} KiB required" >&2
            exit 1
        fi
    fi
fi

if ! entries="$(docker run --rm --network none --volume "$archive_dir:/backup:ro" "$backup_image" tar tzf "/backup/$archive_name")"; then
    echo "archive cannot be listed: $archive" >&2
    exit 1
fi
if printf '%s\n' "$entries" | grep -Eq '(^/|(^|/)\.\.(\/|$))'; then
    echo "archive contains an unsafe absolute or parent-directory path" >&2
    exit 1
fi
if ! entry_types="$(docker run --rm --network none --volume "$archive_dir:/backup:ro" "$backup_image" tar tvzf "/backup/$archive_name")"; then
    echo "archive metadata cannot be inspected: $archive" >&2
    exit 1
fi
unsafe_type="$(printf '%s\n' "$entry_types" | awk 'substr($1, 1, 1) ~ /^[lbcpsh]$/ { print; exit }')"
if [[ -n "$unsafe_type" ]]; then
    echo "archive contains an unsafe link or special file: $unsafe_type" >&2
    exit 1
fi

# Refuse an archive that is not a TailState data volume before the service is
# stopped; restoring an unrelated archive would otherwise start TailState as a
# fresh, unclaimed installation.
if ! printf '%s\n' "$entries" | grep -Eqx '(\./)?tailstate\.db'; then
    echo "archive does not contain tailstate.db; it is not a TailState data backup" >&2
    exit 1
fi
db_entry="$(printf '%s\n' "$entries" | grep -Ex '(\./)?tailstate\.db' | head -n 1)"
if ! docker run --rm --network none --volume "$archive_dir:/backup:ro" "$backup_image" \
    sh -ec 'tar xzf "/backup/$1" -O "$2" | head -c 15 | grep -q "^SQLite format 3$"' -- "$archive_name" "$db_entry"; then
    echo "archive tailstate.db is not an SQLite database" >&2
    exit 1
fi

timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
pre_restore_name="${archive_name%.tar.gz}-pre-restore-$timestamp.tar.gz"
pre_restore_path="$archive_dir/$pre_restore_name"
# Docker's HEALTHCHECK decides whether the restored service is usable. A health
# result from before the restart must not count, so the status is read only
# after this run's first probe, which follows one 30-second interval (the image
# and Compose default) plus its timeout. Until then only a container that stops
# or restarts fails. A healthy restore therefore takes about 30 seconds.
restore_health_timeout=120
restore_health_grace=35
# Why the last wait failed, for the message to the operator.
health_problem=""
wait_for_service_health() {
    local started="$SECONDS" deadline=$((SECONDS + restore_health_timeout)) state health
    echo "waiting up to ${restore_health_timeout}s for $service to report healthy; the data was restored, and the previous data is in $pre_restore_path" >&2
    while (( SECONDS < deadline )); do
        state="$(docker inspect --format '{{.State.Status}}' "$container" 2>/dev/null || true)"
        if [[ "$state" != running ]]; then
            health_problem="it did not keep running (container state: ${state:-unknown})"
            return 1
        fi
        if (( SECONDS - started < restore_health_grace )); then
            sleep 2
            continue
        fi
        health="$(docker inspect --format '{{with .State.Health}}{{.Status}}{{end}}' "$container" 2>/dev/null || true)"
        case "$health" in
            healthy) return 0 ;;
            starting) sleep 2 ;;
            "") health_problem="it has no Docker health check"; return 1 ;;
            *) health_problem="its health check reports $health"; return 1 ;;
        esac
    done
    health_problem="its health check did not pass within ${restore_health_timeout}s"
    return 1
}

# Set once the pre-restore archive is complete, so every later message can say
# where the previous data is.
pre_restore_created=false
# Set once the data volume has been replaced. A signal, such as Ctrl-C or a lost
# SSH session, also runs the EXIT trap, with the status of the last command that
# finished. Only this flag proves that a status of 0 means a complete restore.
data_restored=false
restart() {
    local status=$?
    trap - EXIT
    if [[ "$status" -eq 0 && "$data_restored" != true ]]; then
        status=1
    fi
    # A service that does not come up after the data volume has been replaced is
    # not a failed restore, and restoring again would not help, so the messages
    # keep the two apart.
    if [[ "$status" -eq 0 && "$running" == "true" ]]; then
        if ! docker compose start "$service" >/dev/null; then
            # Some Docker versions start a container without its published port
            # after a start that failed on that port, so name the command that
            # recreates it.
            echo "The data was restored, but $service could not be started. Do not restore again: fix the error above (for example a port that is already in use), then start it with: docker compose up -d --force-recreate $service" >&2
            status=1
        elif ! wait_for_service_health; then
            # Stop the instance so a crash-looping service does not keep
            # restarting against the restored data.
            docker compose stop "$service" >/dev/null 2>&1 || true
            echo "The data was restored, but $service did not report healthy: $health_problem. It is now stopped. Before you restore again, look for the cause with: docker compose logs $service. One possible cause is a master key file that is not the key the archive was taken with." >&2
            status=1
        fi
    elif [[ "$status" -ne 0 && "$pre_restore_created" == true ]]; then
        echo "restore failed; $service was left stopped so the data volume can be inspected or recovered from the pre-restore archive" >&2
    elif [[ "$status" -ne 0 ]]; then
        echo "restore failed before the data volume was changed; $service was not started again" >&2
    fi
    # Print the summary only after the restart and health verification, so a
    # service that does not come up never follows a success line.
    if [[ "$status" -eq 0 ]]; then
        printf 'Restored %s into the %s data volume.\nPre-restore backup: %s\n' "$archive" "$service" "$pre_restore_path"
        echo "The password, sessions, API tokens, and notification destinations are again those of the backup; see \"What a restore brings back\" in docs/operations.md."
    elif [[ "$pre_restore_created" == true ]]; then
        echo "Pre-restore backup: $pre_restore_path" >&2
    fi
    exit "$status"
}
trap restart EXIT

if [[ "$running" == "true" ]]; then
    docker compose stop "$service" >/dev/null
fi

docker run --rm \
    --network none \
    --volume "$data_source:/data:ro" \
    --volume "$archive_dir:/backup" \
    "$backup_image" \
    sh -ec 'umask 077; tar czf "/backup/$1" -C /data .; chown "$2:$3" "/backup/$1"' -- "$pre_restore_name" "$host_uid" "$host_gid"
pre_restore_created=true
(
    cd "$archive_dir"
    sha256sum "$pre_restore_name" >"$pre_restore_name.sha256"
)

docker run --rm \
    --network none \
    --volume "$data_source:/data" \
    --volume "$archive_dir:/backup:ro" \
    "$backup_image" \
    sh -ec '
        restore_dir="$(mktemp -d /data/.tailstate-restore.XXXXXX)"
        previous_dir="$(mktemp -d /data/.tailstate-previous.XXXXXX)"
        # 0: staged only, 1: old entries are moving, 2: new entries are
        # moving, 3: replacement committed. The phase lets rollback restore
        # the right set if a rename fails midway through either pass.
        phase=0
        move_entries() {
            source="$1"
            target="$2"
            for entry in "$source"/* "$source"/.[!.]* "$source"/..?*; do
                [ -e "$entry" ] || [ -L "$entry" ] || continue
                [ "$entry" = "$restore_dir" ] && continue
                [ "$entry" = "$previous_dir" ] && continue
                mv -- "$entry" "$target"/
            done
        }
        restore_failed() {
            status=$?
            trap - EXIT
            if [ "$status" -ne 0 ] && [ "$phase" -eq 1 ]; then
                move_entries "$previous_dir" /data || status=1
            elif [ "$status" -ne 0 ] && [ "$phase" -eq 2 ]; then
                # Both temporary directories live in the data volume, so all
                # moves are same-filesystem renames. Roll back any partially
                # applied replacement without copying the original database.
                move_entries /data "$restore_dir" || status=1
                move_entries "$previous_dir" /data || status=1
                if [ "$status" -ne 0 ]; then
                    echo "restore rollback failed; recover from the pre-restore archive" >&2
                fi
            fi
            rm -rf "$restore_dir" "$previous_dir" 2>/dev/null || true
            exit "$status"
        }
        trap restore_failed EXIT
        tar xzf "/backup/$1" -C "$restore_dir"
        unsafe="$(find "$restore_dir" \( -type l -o -type b -o -type c -o -type p \) -print -quit)"
        if [ -n "$unsafe" ]; then
            echo "archive contains an unsafe special file: $unsafe" >&2
            exit 1
        fi
        phase=1
        move_entries /data "$previous_dir"
        phase=2
        move_entries "$restore_dir" /data
        phase=3
        rm -rf "$restore_dir" "$previous_dir"
    ' -- "$archive_name"
data_restored=true
