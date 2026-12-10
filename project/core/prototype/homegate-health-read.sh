#!/bin/sh
# Candidate status/check: locked configuration plus bounded fixed runtime probe.
set -u
umask 077
export LC_ALL=C
health_status_enabled=false
fail() { printf '{"api_version":1,"prototype":true,"ok":false,"phase":"common-runtime","effect":"none","write_ready":false,"error":"Health diagnostic refused"}\n';exit "${1:-7}"; }
[ "$#" -eq 1 ] && [ "$health_status_enabled" = true ] || fail 2
action=$1;case "$action" in status|check|configuration-report|configuration-report-held) ;; *) fail 2;; esac
PATH=/usr/sbin:/usr/bin:/sbin:/bin;export PATH
unset IPKG_INSTROOT INIT_TRACE LUA_INIT LUA_PATH LUA_CPATH HOMEGATE_CONFIG_PROTO_STORE HOMEGATE_RUNTIME_STATE HOMEGATE_HOME_DIR
exec 2>/dev/null
[ "$(id -u)" = 0 ] || fail
exec 3>&- 4>&- 5>&- 8>&- 9>&-
dir=$(CDPATH= cd "$(dirname "$0")" && pwd) || fail
run=/var/run/homegate;store=/etc/homegate/transactions
private_dir() { [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c '%u:%a' "$1")" = 0:700 ]; }
private_file() { [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c '%u:%a:%h' "$1")" = 0:600:1 ]; }
private_dir "$run" && private_dir "$store" && private_file "$run/frontend.lock" && private_file "$store/.supervisor.lock" || fail
locks_match() {
    for fd in 6 7; do
        lock=$run/frontend.lock;[ "$fd" != 7 ] || lock=$store/.supervisor.lock
        [ "$(stat -Lc '%d:%i:%u:%a:%h' /proc/self/fd/$fd)" = "$(stat -c '%d:%i:%u:%a:%h' "$lock")" ] || return 1
    done
}
if [ "$action" = configuration-report-held ]; then
    if ! locks_match; then fail 4; fi
    action=configuration-report
else
    exec 6>&- 7>&-
    exec 6>>"$run/frontend.lock" 7>>"$store/.supervisor.lock" || fail
fi
flock -n 6 && flock -n 7 || fail 4
locks_match || fail 4
if [ "$action" != configuration-report ]; then
    ash "$dir/homegate-config-prototype.sh" --persistent writer-check >/dev/null 2>/dev/null
    state=$?;[ "$state" != 4 ] || fail 4
fi
revision=$(lua "$dir/cloudflare-codec.lua" context < "$store/current") || fail
snapshot_command=runtime-ddns-snapshot-read
snapshot() { ash "$dir/homegate-config-prototype.sh" --persistent "$snapshot_command" 3>&1 4>&- 5>&- 8>&- 9>&- >/dev/null 2>/dev/null; }
if [ "$action" = configuration-report ]; then
    # The production coordinator verifies its own runtime receipt. Read only
    # the bound configuration here, without creating a legacy observation.
    snapshot_command=runtime-active-snapshot-read
    snapshot | lua "$dir/homegate-health.lua" configuration-report "$revision" 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-
    exit $?
fi
for old in "$run/".health-read-*; do [ ! -e "$old" ] && [ ! -L "$old" ] || fail 4;done
configuration() { snapshot | lua "$dir/homegate-health.lua" configuration "$revision" 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-; }
context=$(configuration) || fail
ticket=$(lua "$dir/cloudflare-codec.lua" nonce < /proc/sys/kernel/random/uuid) || fail
job=$$;work=$run/.health-read-$job
mkdir "$work" || fail
(set -C; : > "$work/result" && : > "$work/public") || fail
private_dir "$work" && private_file "$work/result" && private_file "$work/public" || fail
observation_identity=$(stat -c '%d:%i' "$work" "$work/result" "$work/public") || fail
observe_exit=0
snapshot | setsid ash "$dir/homegate-service-observer-watchdog.sh" --health-status "$ticket" "$revision" "$job" 3>"$work/result" 8>&- 9>&- >/dev/null 2>/dev/null || observe_exit=$?
if [ "$observe_exit" -ne 0 ]; then
    # 125 proves the health watchdog's family is quiet. The native launcher
    # returns 126 only if it refused before handing off to the watchdog.
    case "$observe_exit" in
        125|126)
            locks_match && private_dir "$work" && private_file "$work/result" && private_file "$work/public" || fail
            [ "$(stat -c '%d:%i' "$work" "$work/result" "$work/public")" = "$observation_identity" ] &&
                [ "$(stat -c '%s' "$work/result" "$work/public")" = "$(printf '0\n0')" ] || fail
            for entry in "$work"/* "$work"/.[!.]* "$work"/..?*; do
                [ -e "$entry" ] || [ -L "$entry" ] || continue
                case "$entry" in "$work/result"|"$work/public") ;; *) fail;; esac
            done
            rm -f "$work/result" "$work/public" && rmdir "$work" || fail;;
    esac
    fail
fi
locks_match || fail 4
[ "$(configuration)" = "$context" ] || fail
result=0
lua "$dir/homegate-health.lua" result "$revision" "$action" "$context" < "$work/result" > "$work/public" || result=$?
case "$result" in 0|1) ;; *) fail;; esac
private_file "$work/public" && [ -s "$work/public" ] && [ "$(stat -c %s "$work/public")" -le 8192 ] || fail
# Check the bytes actually stored, including a partial/failed final write.
verified=0
lua "$dir/homegate-health.lua" result "$revision" "$action" "$context" < "$work/public" >/dev/null || verified=$?
[ "$verified" -eq "$result" ] || fail
exec 5<"$work/public" || fail
rm -f "$work/result" "$work/public" && rmdir "$work" || fail
cat <&5;exec 5<&-
exit "$result"
