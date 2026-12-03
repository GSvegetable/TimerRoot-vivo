#!/usr/bin/env bash
# Fill the identity fields of the dirty profile from the running device and
# drop it where the TimerRoot app looks for it.
#
#   adb shell getprop ro.product.model          -> device_model   (Build.MODEL)
#   adb shell getprop ro.product.system.model  -> fallback
#   adb shell getprop ro.build.version.release  -> android_release
#   adb shell getprop ro.build.version.sdk      -> sdk_int
#
# The app reads /data/local/tmp/timer-conf/dirty/<release>.conf and matches
# the release string plus those identity fields, so they have to match the
# device exactly.
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$HERE/ipa2453.conf"
SERIAL="${SERIAL:-}"

A() { if [ -n "$SERIAL" ]; then adb -s "$SERIAL" "$@"; else adb "$@"; fi; }

[ -f "$SRC" ] || { echo "[x] missing $SRC"; exit 1; }
A wait-for-device >/dev/null 2>&1 || { echo "[x] no device"; exit 1; }

MODEL=$(A shell getprop ro.product.model 2>/dev/null | tr -d "\r")
[ -n "$MODEL" ] || MODEL=$(A shell getprop ro.product.system.model 2>/dev/null | tr -d "\r")
[ -n "$MODEL" ] || MODEL=$(A shell getprop ro.product.vendor.model 2>/dev/null | tr -d "\r")
AREL=$(A shell getprop ro.build.version.release 2>/dev/null | tr -d "\r")
SDK=$(A shell getprop ro.build.version.sdk 2>/dev/null | tr -d "\r")
KREL=$(A shell uname -r 2>/dev/null | tr -d "\r")

echo "[*] model        : $MODEL"
echo "[*] release      : $AREL (sdk $SDK)"
echo "[*] kernel       : $KREL"

case "$KREL" in
  6.1.172-android14-11-maybe-dirty) : ;;
  *) echo "[!] kernel is not the one this profile was derived for" ;;
esac

OUT=$(mktemp)
sed -e "s|^device_model = .*|device_model = \"$MODEL\"|" \
    -e "s|^android_release = .*|android_release = \"$AREL\"|" \
    -e "s|^sdk_int = .*|sdk_int = $SDK|" \
    "$SRC" > "$OUT"

echo "--- profile ---"
grep -E "^(device_model|android_release|sdk_int|release) " "$OUT"

A shell "mkdir -p /data/local/tmp/timer-conf/dirty" >/dev/null 2>&1
A push "$OUT" /data/local/tmp/timer-conf/dirty/6.1.172-android14-11-maybe-dirty.conf >/dev/null 2>&1 \
  || { echo "[x] push failed"; exit 1; }
A shell "ls -l /data/local/tmp/timer-conf/dirty/"
echo "[+] profile installed for the TimerRoot app"
rm -f "$OUT"
