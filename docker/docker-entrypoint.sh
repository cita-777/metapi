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
if [ "$#" -eq 2 ] && [ "$1" = node ] && [ "$2" = /app/docker-runner.mjs ]; then
    # Do not load user-supplied Node options as root or expose DB_URL in argv.
    printf '%s\0' "${DATA_DIR:-/app/data}" "${UPDATE_CENTER_RUNTIME_DIR:-/app/runtime}" \
        "${DB_TYPE:-}" "${DB_URL:-}" | /usr/bin/env -i /usr/local/bin/node /app/volume-access.mjs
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
