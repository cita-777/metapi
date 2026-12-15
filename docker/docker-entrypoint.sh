#!/bin/sh
set -eu

# Some panels replay the entire 1.3.x Cmd. Only the runner should migrate.
if [ "$#" -eq 3 ] && { [ "$1" = sh ] || [ "$1" = /bin/sh ]; } && [ "$2" = -c ]; then
    case "$3" in
        'node dist/server/db/migrate.js && node dist/server/index.js'|\
        'node /app/dist/server/db/migrate.js && node /app/dist/server/index.js')
            set -- node /app/docker-runner.mjs ;;
    esac
fi

uid=$(/usr/bin/id -u)
permission_error() {
    target=$(/usr/bin/printf '%q' "$1")
    printf '[metapi] Cannot access %s. Mount it read-write and grant %s access.\n' "$target" "$2" >&2
    echo "Stop Metapi, back up the volume and check for shared hard links. On the mounted volume as root:" >&2
    printf 'chown -h %s %s && chmod u+rwX %s\n' "$2" "$target" "$target" >&2
    exit 1
}

check_mount() {
    # Match equivalent paths in the runner's working directory without resolving symlinks.
    [ "$(/usr/bin/realpath -sm -- "$1")" = "$2" ] || return 0
    mount=$2
    set -- -P "$mount" -xdev
    # -xdev still visits the mount point itself and does not exclude same-device binds.
    while read -r _ _ _ _ nested _; do
        case "$nested" in
            "$mount"/*) set -- "$@" -samefile "$(printf '%b' "$nested")" -prune -o ;;
        esac
    done < /proc/self/mountinfo

    if [ "$uid" = 0 ]; then
        # A previous root run can leave private locks, floor records and entire releases.
        /usr/bin/find "$@" -user 0 \
            \( -type d -o -type l -o \( -type f -links 1 \) \) \
            -execdir /usr/bin/chown -h --from=0 1000:1000 -- {} + || permission_error "$mount" 1000:1000
        return
    fi

    # Only inspect live database files in data. Release payloads are immutable;
    # switching pointers and pruning releases require writable parent directories.
    blocked=$(/usr/bin/find "$@" \
        \( -path '/app/data/*' ! -path '/app/data/.locks-*' ! -name '.metapi-database-floor-*.json' \
            ! -name 'hub.db' ! -name 'hub.db-wal' ! -name 'hub.db-shm' ! -name 'hub.db-journal' -prune \) -o \
        \( \( -type d \( ! -readable -o ! -writable -o ! -executable \) \) -o \
           \( -type f \( ! -readable -o \( ! -path '/app/runtime/releases/*' ! -writable \) \) \) \) \
        -print -quit) || permission_error "$mount" "$uid:$(/usr/bin/id -g)"
    if [ -n "$blocked" ]; then
        permission_error "$blocked" "$uid:$(/usr/bin/id -g)"
    fi
}

if [ "$#" -eq 2 ] && [ "$1" = node ] && [ "$2" = /app/docker-runner.mjs ]; then
    check_mount "${DATA_DIR:-/app/data}" /app/data
    check_mount "${UPDATE_CENTER_RUNTIME_DIR:-/app/runtime}" /app/runtime
fi

if [ "$uid" = 0 ]; then
    # Recheck access as the service user before running any Node or custom command.
    set -- /usr/local/bin/docker-entrypoint.sh "$@"
    if [ -z "${HOME:-}" ] || [ "$HOME" = /root ]; then
        service_home=$(/usr/bin/getent passwd 1000 | /usr/bin/cut -d: -f6)
        set -- /usr/bin/env "HOME=${service_home:-/home/node}" "$@"
    fi

    # Preserve Docker group_add grants, but never retain the root group.
    extra_groups=
    for gid in $(/usr/bin/id -G); do
        if [ "$gid" != 0 ]; then
            extra_groups="${extra_groups:+$extra_groups,}$gid"
        fi
    done
    if [ -n "$extra_groups" ]; then
        set -- --groups "$extra_groups" "$@"
    else
        set -- --clear-groups "$@"
    fi
    exec /usr/bin/setpriv --reuid=1000 --regid=1000 --no-new-privs "$@"
fi
exec /usr/local/bin/node-entrypoint.sh "$@"
