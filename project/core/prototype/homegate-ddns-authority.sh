#!/bin/sh
# Explicit DDNS authority for a published ordinary generation. Never starts services.
set -u
umask 077
export LC_ALL=C
ddns_authority_enabled=false
ddns_multi_authority_enabled=false
native_ddns_authority_reads=false
fail() { printf '{"api_version":1,"prototype":true,"ok":false,"phase":"ddns-authority","effect":"none","error":"DDNS authority is unavailable"}\n';exit "${1:-7}"; }
[ "$ddns_authority_enabled" = true ] || fail 2
action=${1:-}
cleanup=false
writer_failure=4
case "$action" in
 cleanup-check-rule|cleanup-snapshot-rule)
  [ "$native_ddns_authority_reads" = true ] || fail 2
  cleanup=true;shift;set -- "${action#cleanup-}" "$@";action=$1;;
esac
case "$action" in preview|preview-rules) [ "$#" -eq 2 ] || fail 2;selected=$2;; commit) [ "$#" -eq 2 ] && [ "${#2}" -eq 32 ] || fail 2;case "$2" in *[!0-9a-f]*) fail 2;; esac;confirmation=$2;; revoke|cancel) [ "$#" -eq 2 ] && [ "$2" = --confirm ] || fail 2;;
 check-rule|check-state-rule|snapshot-rule)
    [ "$#" -eq 2 ] || fail 2;selected=$2;id_action=$action;action=check
    case "$id_action" in check-state-rule) writer_failure=6;; snapshot-rule) action=snapshot;; esac;;
 check|snapshot) [ "$#" -eq 1 ] || fail 2;; *) fail 2;; esac
PATH=/usr/sbin:/usr/bin:/sbin:/bin;export PATH
unset IPKG_INSTROOT INIT_TRACE LUA_INIT LUA_PATH LUA_CPATH
owner=$(id -u) || fail
[ "$owner" = 0 ] || fail
exists() { [ -e "$1" ] || [ -L "$1" ]; }
private_dir() { [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c '%u:%a' "$1")" = "$owner:700" ]; }
private_file() { [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c '%u:%a:%h' "$1")" = "$owner:600:1" ]; }
hex() { [ "${#1}" -eq "$2" ] || return 1;case "$1" in *[!0-9a-f]*) return 1;; esac; }
hash() { sum=$(sha256sum "$1" 2>/dev/null) || return 1;sum=${sum%% *};hex "$sum" 64; }
id() { [ -n "$1" ] && [ "${#1}" -le 64 ] || return 1;case "$1" in *[!a-zA-Z0-9_-]*) return 1;; esac; }
if [ -n "${id_action:-}" ]; then id "$selected" || fail 2;fi
store=/etc/homegate/transactions;run=/var/run/homegate
active=$store/ddns-authority;pending=$store/ddns-authority-pending;next=$store/.ddns-authority-next;preview_next=$store/.ddns-authority-preview
dir=$(CDPATH= cd "$(dirname "$0")" && pwd) || fail
private_dir "$store" && private_dir "$run" && private_file "$run/frontend.lock" && private_file "$store/.supervisor.lock" || fail
for fd in 6 7; do
    lock=$run/frontend.lock;[ "$fd" != 7 ] || lock=$store/.supervisor.lock
    if [ "$(stat -Lc '%d:%i:%u:%a:%h' /proc/self/fd/$fd 2>/dev/null)" != "$(stat -c '%d:%i:%u:%a:%h' "$lock")" ]; then
        case "$fd" in 6) exec 6>>"$lock" || fail;; 7) exec 7>>"$lock" || fail;; esac
    fi
    flock -n "$fd" || fail 4
done
# Explicit revocation/cancellation remain possible behind a main-switch
# preparation fence. The same source and all DNS/application fences hold.
validation=writer-check
case "$action" in revoke|cancel)
 if exists "$store/startup-intent" || exists "$store/.startup-intent-next" || exists "$store/.startup-active-next";then validation=runtime-startup-snapshot-read;fi;; esac
if [ "$validation" = runtime-startup-snapshot-read ];then
 validated=$(
  exec 5>&1
  { ash "$dir/homegate-config-prototype.sh" --persistent "$validation" 3>&1 >/dev/null 2>/dev/null;printf '%s\n' "$?" >&5; } | cat >/dev/null
 )
 [ "$validated" = 0 ] || fail 4
else ash "$dir/homegate-config-prototype.sh" --persistent writer-check 3>/dev/null >/dev/null 2>/dev/null || fail "$writer_failure";fi
if [ "$cleanup" = false ] && exists "$store/startup-active";then
 check=check
 [ "$native_ddns_authority_reads" = false ] || check=check-current
 case "$action" in revoke|cancel) ;; *) ash "$dir/homegate-startup-active.sh" "$check" >/dev/null 2>/dev/null || fail 4;; esac
fi
body() { printf '%s\n' "$format" "$state" "$identity" "$revision" "$generation" "$source_hash" "$rule" "$nonce" "$boot" "$created" "$previous"; }
framed() { frame=$(body) || return 1;digest=$(printf '%s\n' "$frame" | sha256sum) || return 1;printf '%s\n' "$frame" "${digest%% *}"; }
read_record() {
    private_file "$1" && [ "$(stat -c %s "$1")" -le 4096 ] || return 1
    exec 8<"$1" || return 1
    IFS= read -r format <&8 && IFS= read -r state <&8 && IFS= read -r identity <&8 && IFS= read -r revision <&8 &&
        IFS= read -r generation <&8 && IFS= read -r source_hash <&8 && IFS= read -r rule <&8 && IFS= read -r nonce <&8 &&
        IFS= read -r boot <&8 && IFS= read -r created <&8 && IFS= read -r previous <&8 && IFS= read -r checksum <&8 || return 1
    if IFS= read -r extra <&8; then return 1;fi
    exec 8<&-
    case "$format" in
        HGDDNSAUTH1) id "$rule" || return 1;;
        HGDDNSAUTH2) canonical=$(lua "$dir/homegate-ddns-authority.lua" selection "$rule" 2>/dev/null) && [ "$canonical" = "$rule" ] || return 1;case "$rule" in *,*) ;; *) return 1;; esac;;
        *) return 1;;
    esac
    { [ "$state" = enabled ] || [ "$state" = disabled ]; } || return 1
    case "$revision:$created" in *[!0-9:]*) return 1;; esac
    case "$revision" in ''|0*) return 1;; esac
    case "$created" in ''|0?*) return 1;; esac
    [ "${#revision}" -le 9 ] && [ "$revision" -le 999999999 ] && [ "${#created}" -le 9 ] && hex "$nonce" 32 || return 1
    for value in "$identity" "$generation" "$source_hash"; do hex "$value" 64 || return 1;done
    [ "$previous" = none ] || hex "$previous" 64 || return 1
    [ "${#boot}" -eq 36 ] || return 1;case "$boot" in *[!0-9a-f-]*) return 1;; esac
    expected=$(framed) || return 1
    [ "$(stat -c %s "$1")" -eq "$((${#expected}+1))" ] && [ "$(cat "$1")" = "$expected" ]
}
current() {
    current_revision=$(lua "$dir/cloudflare-codec.lua" context < "$store/current" 2>/dev/null) || return 1
    hash "$store/identity" || return 1;current_identity=$sum
    hash "$store/gen-$current_revision/manifest" || return 1;current_generation=$sum
    hash "$store/gen-$current_revision/public.conf" || return 1;current_source=$sum
}
same_current() { [ "$identity:$revision:$generation:$source_hash" = "$current_identity:$current_revision:$current_generation:$current_source" ]; }
scope() {
    [ "$format" != HGDDNSAUTH2 ] || [ "$ddns_multi_authority_enabled" = true ] || return 1
    provider=$(ash "$dir/homegate-config-prototype.sh" --persistent "$snapshot_command" 3>&1 4>&- 8>&- 9>&- >/dev/null 2>/dev/null |
        lua "$dir/homegate-ddns-authority.lua" scope "$revision" "$rule" 3>&- 4>&- 8>&- 9>&- 2>/dev/null) || return 1
    case "$provider" in cloudflare|aliyun|dnspod|multiple) ;; *) return 1;; esac
}
public_scope() {
    if [ "$format" = HGDDNSAUTH2 ]; then
        names=$(lua "$dir/homegate-ddns-authority.lua" names "$rule" 2>/dev/null) || return 1
        printf '"rules":%s' "$names"
    else printf '"rule":"%s"' "$rule";fi
}
active_hash() { previous_seen=none;if exists "$active"; then private_file "$active" && [ "$(stat -c %s "$active")" -le 4096 ] && hash "$active" || return 1;previous_seen=$sum;fi; }
discard_inert() { if exists "$1"; then private_file "$1" && [ "$(stat -c %s "$1")" -le 4096 ] && rm -f "$1" || return 1;fi; }
publish_active() {
    desired=$(framed) || return 1
    if exists "$next"; then
        private_file "$next" && [ "$(stat -c %s "$next")" -eq "$((${#desired}+1))" ] && [ "$(cat "$next")" = "$desired" ] || return 1
    else (set -C; : > "$next") 2>/dev/null && printf '%s\n' "$desired" > "$next" || return 1;fi
    fsync "$next" "$store" 2>/dev/null && mv -f "$next" "$active" && fsync "$active" "$store" 2>/dev/null
}
if [ "$action" = cancel ]; then
    discard_inert "$pending" && discard_inert "$preview_next" && fsync "$store" 2>/dev/null || fail
    printf '{"api_version":1,"prototype":true,"ok":true,"phase":"ddns-authority","cancelled":true,"effect":"none"}\n';exit 0
fi
current || fail
snapshot_command=runtime-ddns-snapshot-read
[ "$native_ddns_authority_reads" = false ] || snapshot_command=runtime-active-snapshot-read
if [ "$action" = preview ] || [ "$action" = preview-rules ]; then
    ! exists "$next" || fail 2
    preview_format=HGDDNSAUTH1
    if [ "$action" = preview-rules ]; then
        [ "$ddns_multi_authority_enabled" = true ] || fail 2
        selected=$(lua "$dir/homegate-ddns-authority.lua" selection "$selected" 2>/dev/null) || fail 2
        case "$selected" in *,*) ;; *) fail 2;; esac
        preview_format=HGDDNSAUTH2
    else id "$selected" || fail 2;fi
    # Verify an existing record before replacing a grant's confirmation context.
    if exists "$active"; then read_record "$active" || fail;fi
    active_hash || fail;previous=$previous_seen
    format=$preview_format;rule=$selected;revision=$current_revision;identity=$current_identity;generation=$current_generation;source_hash=$current_source;state=enabled
    scope || fail
    nonce=$(lua "$dir/cloudflare-codec.lua" nonce < /proc/sys/kernel/random/uuid 2>/dev/null) || fail
    boot=$(cat /proc/sys/kernel/random/boot_id) || fail;created=$(lua "$dir/worker-process.lua" now 2>/dev/null) || fail
    discard_inert "$preview_next" || fail
    if exists "$pending"; then private_file "$pending" && [ "$(stat -c %s "$pending")" -le 4096 ] || fail;fi
    (set -C; : > "$preview_next") 2>/dev/null && framed > "$preview_next" && read_record "$preview_next" && fsync "$preview_next" "$store" 2>/dev/null && mv -f "$preview_next" "$pending" && fsync "$store" 2>/dev/null || fail
    public=$(public_scope) || fail
    printf '{"api_version":1,"prototype":true,"ok":true,"phase":"ddns-authority","confirmation":"%s","configuration_revision":%s,%s,"provider":"%s","expires_in":300,"authorized":false,"service_started":false}\n' "$nonce" "$revision" "$public" "$provider";exit 0
fi
if [ "$action" = revoke ]; then
    read_record "$active" && [ "$identity" = "$current_identity" ] || fail 5
    state=disabled
    # Explicit revocation may discard this tool's bounded unfinished grant stage.
    discard_inert "$next" || fail
    publish_active && discard_inert "$pending" && discard_inert "$preview_next" && fsync "$store" 2>/dev/null || fail
    printf '{"api_version":1,"prototype":true,"ok":true,"phase":"ddns-authority","authorized":false,"revoked":true,"service_started":false}\n';exit 0
fi
if [ "$cleanup" = true ]; then
    # Removal already authorizes the exact configured DDNS resource. This
    # path does not publish a runtime grant or enable a disabled service.
    revision=$current_revision;rule=$selected;format=HGDDNSAUTH1
    [ "$action" = snapshot ] || scope || fail
elif [ "$action" = commit ]; then
    read_record "$pending" && [ "$state:$nonce" = "enabled:$confirmation" ] && same_current || fail 5
    now=$(lua "$dir/worker-process.lua" now 2>/dev/null) || fail
    [ "$(cat /proc/sys/kernel/random/boot_id)" = "$boot" ] && [ "$now" -ge "$created" ] && [ "$now" -le "$((created+300))" ] || fail 5
    scope || fail
    desired=$(framed) || fail
    active_hash || fail
    if [ "$previous_seen" != "$previous" ]; then
        private_file "$active" && [ "$(stat -c %s "$active")" -eq "$((${#desired}+1))" ] && [ "$(cat "$active")" = "$desired" ] || fail 5
        ! exists "$next" && fsync "$active" "$store" 2>/dev/null || fail
    else publish_active || fail;fi
    discard_inert "$pending" && discard_inert "$preview_next" && fsync "$store" 2>/dev/null || fail
else
    ! exists "$next" && read_record "$active" && [ "$state" = enabled ] && same_current || fail
    [ "$action" = snapshot ] || scope || fail
    fsync "$active" "$store" 2>/dev/null || fail
fi
[ -z "${id_action:-}" ] || lua "$dir/homegate-ddns-authority.lua" member "$rule" "$selected" >/dev/null 2>/dev/null || fail
if [ "$action" = snapshot ]; then
    [ "$format" != HGDDNSAUTH2 ] || [ "$ddns_multi_authority_enabled" = true ] || fail
    [ -p /proc/self/fd/3 ] && [ -f /proc/self/fd/4 ] && [ "$(stat -Lc '%u:%a:%h' /proc/self/fd/4)" = "$owner:600:1" ] || fail
    provider=$(ash "$dir/homegate-config-prototype.sh" --persistent "$snapshot_command" 3>&1 4>&- 8>&- 9>&- >/dev/null 2>/dev/null |
        lua "$dir/homegate-ddns-authority.lua" snapshot "$revision" "$rule" ${selected:+"$selected"} 8>&- 9>&- 2>/dev/null) || fail
    case "$provider" in cloudflare|aliyun|dnspod|multiple) ;; *) fail;; esac
fi
public=$(public_scope) || fail
printf '{"api_version":1,"prototype":true,"ok":true,"phase":"ddns-authority","configuration_revision":%s,%s,"provider":"%s","authorized":true,"service_started":false}\n' "$revision" "$public" "$provider"
