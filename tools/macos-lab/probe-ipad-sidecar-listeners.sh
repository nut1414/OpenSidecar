#!/bin/sh
set -u

# Read-only listener reachability check for an iPad on a Mac USB-NCM link.
# Browse and resolve current DNS-SD endpoints; never send app-protocol bytes.
# Output is deliberately limited to service counts and connection outcomes.

interface_index=${1:-6}
case "$interface_index" in
    ''|*[!0-9]*)
        echo "usage: $0 [dns-sd-interface-index]" >&2
        exit 2
        ;;
esac

for command in dns-sd nc awk mktemp; do
    if ! command -v "$command" >/dev/null 2>&1; then
        echo "required macOS command not found: $command" >&2
        exit 2
    fi
done

workdir=$(mktemp -d "${TMPDIR:-/tmp}/opensidecar-listeners.XXXXXX") || exit 2
trap 'if [ -n "${browse_pid:-}" ]; then kill "$browse_pid" 2>/dev/null || true; fi; if [ -n "${resolve_pid:-}" ]; then kill "$resolve_pid" 2>/dev/null || true; fi; rm -rf "$workdir"' EXIT HUP INT TERM

probe_service() {
    service_type=$1
    browse_file=$workdir/browse
    resolve_file=$workdir/resolve

    dns-sd -B "$service_type" local. "$interface_index" >"$browse_file" 2>&1 &
    browse_pid=$!
    sleep 5
    kill "$browse_pid" 2>/dev/null || true
    wait "$browse_pid" 2>/dev/null || true
    browse_pid=

    add_count=$(awk -v type="$service_type." \
        '$2 == "Add" && $6 == type { count++ } END { print count+0 }' \
        "$browse_file")
    instance=$(awk -v type="$service_type." \
        '$2 == "Add" && $6 == type { value=$7; for (i=8; i<=NF; i++) value=value " " $i; print value }' \
        "$browse_file" | tail -1)

    printf '%s add_events=%s interface_index=%s' \
        "$service_type" "$add_count" "$interface_index"
    if [ -z "$instance" ]; then
        printf ' resolution=not-advertised\n'
        return
    fi

    dns-sd -L "$instance" "$service_type" local. "$interface_index" \
        >"$resolve_file" 2>&1 &
    resolve_pid=$!
    sleep 4
    kill "$resolve_pid" 2>/dev/null || true
    wait "$resolve_pid" 2>/dev/null || true
    resolve_pid=

    hostport=$(awk '
        /can be reached at/ {
            for (i=1; i<NF; i++) if ($i == "at") { print $(i+1); exit }
        }
    ' "$resolve_file")
    if [ -z "$hostport" ]; then
        printf ' resolution=failed\n'
        return
    fi

    host=${hostport%:*}
    port=${hostport##*:}
    case "$port" in
        ''|*[!0-9]*)
            printf ' resolution=invalid\n'
            return
            ;;
    esac

    if nc -z -G 3 -w 4 "$host" "$port" </dev/null >/dev/null 2>&1; then
        printf ' resolution=success tcp_connect=success app_bytes_sent=0\n'
    else
        printf ' resolution=success tcp_connect=failed app_bytes_sent=0\n'
    fi
}

probe_service _companion-link._tcp
probe_service _rdlink._tcp
probe_service _remoted._tcp
