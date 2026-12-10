#!/bin/sh
# Bind legacy account observations and publication to the issuance locks.
set -u
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin;export PATH LC_ALL=C TZ=UTC0
unset IPKG_INSTROOT INIT_TRACE LUA_INIT LUA_PATH LUA_CPATH OPENSSL_CONF OPENSSL_MODULES OPENSSL_ENGINES RANDFILE
unset CURL_HOME CURL_CA_BUNDLE SSL_CERT_FILE SSL_CERT_DIR SSLKEYLOGFILE
exec 2>/dev/null
exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-
fail() {
    printf '{"api_version":1,"ok":false,"phase":"%s","status":"blocked","reason":"%s","effect":"none","write_ready":false,"ca_account_verified":false}\n' "$phase" "$1"
    exit "$2"
}
phase=acme-legacy-account-preflight
[ "$#" -ge 1 ] && [ "$#" -le 2 ] && [ "$(id -u)" = 0 ] || fail invalid_request 2
case "$1" in ''|*[!a-zA-Z0-9_-]*) fail invalid_request 2;; esac
[ "${#1}" -le 64 ] || fail invalid_request 2
base=/usr/libexec/homegate
run=/var/run/homegate
store=/etc/homegate/transactions
case "${2:-}" in
    --confirm-ca) exec lua "$base/native-acme-account-confirm.lua" "$1";;
    --import) exec lua "$base/native-acme-account-confirm.lua" "$1" import;;
    --snapshot) [ -p /proc/self/fd/1 ] || fail invalid_request 2;;
    --publish) phase=acme-legacy-account-import;[ -p /proc/self/fd/0 ] || fail invalid_request 2;;
    --recover) phase=acme-legacy-account-recover;[ "$1" = recover ] || fail invalid_request 2;;
    --eab-reset) [ "$1" = recover ] || fail invalid_request 2;;
    '') [ "$#" -eq 1 ] || fail invalid_request 2;;
    *) fail invalid_request 2;;
esac
if [ -e /etc/homegate/package-state ] || [ -L /etc/homegate/package-state ] ||
    [ -e /etc/.homegate-transition/hold ] || [ -L /etc/.homegate-transition/hold ]; then
    fail configuration_unavailable 4
fi
for path in "$run" /etc/homegate "$store"; do
    [ -d "$path" ] && [ ! -L "$path" ] && [ "$(stat -c '%u:%a' "$path")" = 0:700 ] || fail configuration_unavailable 7
done
for pair in "6:$run/frontend.lock" "7:$store/.supervisor.lock"; do
    fd=${pair%%:*};path=${pair#*:}
    [ -f "$path" ] && [ ! -L "$path" ] && [ "$(stat -c '%u:%a:%h:%s' "$path")" = 0:600:1:0 ] || fail configuration_unavailable 7
    case "$fd" in 6) exec 6<"$path";;7) exec 7<"$path";;esac
    flock -n "$fd" && [ "$(stat -Lc '%d:%i' /proc/$$/fd/$fd)" = "$(stat -c '%d:%i' "$path")" ] || fail configuration_busy 4
done
case "${2:-}" in
    --recover) exec lua "$base/native-acme-account-preflight.lua" recover recover;;
    --eab-reset) exec lua "$base/project/core/prototype/homegate-acme.lua" eab-reset;;
esac
ash "$base/project/core/prototype/homegate-config-prototype.sh" --persistent writer-check >/dev/null || fail configuration_unavailable 4
case "${2:-}" in
    --snapshot) exec lua "$base/native-acme-account-preflight.lua" "$1" snapshot;;
    --publish) exec lua "$base/native-acme-account-preflight.lua" "$1" publish;;
esac
exec lua "$base/native-acme-account-preflight.lua" "$1"
