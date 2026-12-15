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
check_mount() {
    path=$1
    if [ "$uid" = 0 ]; then
        # Never recurse into releases, follow links, or take over another user's files.
        /usr/bin/chown -h --from=0 1000:1000 "$path" && return
        owner=1000:1000
    else
        if [ -w "$path" ] && { [ ! -d "$path" ] || [ -x "$path" ]; }; then return; fi
        owner="$uid:$(/usr/bin/id -g)"
    fi
    echo "[metapi] Cannot write $path. Mount it read-write and grant $owner write access on the host (chown $owner on the corresponding path)." >&2
    exit 1
}

if [ "$#" -eq 2 ] && [ "$1" = node ] && [ "$2" = /app/docker-runner.mjs ]; then
    if [ "${DATA_DIR:-}" = /app/data ]; then
        check_mount /app/data
        if [ -z "${DB_URL:-}" ]; then
            for db in /app/data/hub.db /app/data/hub.db-wal /app/data/hub.db-shm /app/data/hub.db-journal; do
                if [ ! -L "$db" ] && [ -f "$db" ] && [ "$(/usr/bin/stat -c %h "$db")" = 1 ]; then
                    check_mount "$db"
                fi
            done
        fi
    fi
    if [ "${UPDATE_CENTER_RUNTIME_DIR:-}" = /app/runtime ]; then
        check_mount /app/runtime
    fi
fi

if [ "$uid" = 0 ]; then
    # Recheck access as the service user before running any Node or custom command.
    exec /usr/bin/setpriv --reuid=1000 --regid=1000 --clear-groups --no-new-privs /usr/local/bin/docker-entrypoint.sh "$@"
fi
exec /usr/local/bin/node-entrypoint.sh "$@"
