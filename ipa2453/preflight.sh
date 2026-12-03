#!/usr/bin/env bash
# iQOO Pad 2 (iPA2453) preflight -- a READ-ONLY self check.
#
# It tells us, before anything risky is attempted, whether the exploit will
# actually work on this device.  No exploit code runs, no partition is
# touched, nothing is written to a kernel object and a reboot is never
# needed.  If every check passes, the next command is ./run_root.sh.
#
#   ./preflight.sh          # push, run the check, print everything
#
# Env: SERIAL=<adb serial>

set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="$HERE/timer_ipa2453"
SERIAL="${SERIAL:-}"
LOGD="/data/local/tmp"

A() { if [ -n "$SERIAL" ]; then adb -s "$SERIAL" "$@"; else adb "$@"; fi; }
say() { printf "\033[1;36m==>\033[0m %s\n" "$*"; }
die() { printf "\033[1;31m[x]\033[0m %s\n" "$*" >&2; exit 1; }

[ -f "$BIN" ] || die "missing binary: $BIN"
command -v adb >/dev/null 2>&1 || die "adb not found in PATH"
A wait-for-device >/dev/null 2>&1 || die "no device (check adb devices)"

say "pushing the read-only checker"
A push "$BIN" "$LOGD/timer_ipa2453" >/dev/null 2>&1 || die "push failed"
A shell "chmod 755 $LOGD/timer_ipa2453" >/dev/null 2>&1

say "device facts"
echo "--- identity ---"
A shell 'getprop ro.product.model; getprop ro.product.system.model; getprop ro.build.version.release; getprop ro.build.version.sdk; getprop ro.build.fingerprint; uname -a; cat /proc/version' 2>/dev/null | tr -d '\r'
echo "--- tracefs permissions ---"
A shell 'ls -ld /sys/kernel/tracing /sys/kernel/debug/tracing 2>&1; ls -l /sys/kernel/tracing/per_cpu/cpu0/trace_pipe_raw /sys/kernel/tracing/tracing_on /sys/kernel/tracing/buffer_size_kb 2>&1; cat /proc/sys/kernel/kptr_restrict 2>&1' 2>/dev/null | tr -d '\r'
echo "--- environment ---"
A shell 'getenforce 2>&1; pm list packages 2>/dev/null | grep -i -E "kernelsu|sukisu|bakasu|finasu"; ls -ld /data/adb 2>&1; cat /proc/cmdline; nproc' 2>/dev/null | tr -d '\r'

say "running the self check (read only)"
A shell "cd $LOGD && ./timer_ipa2453 preflight 2>&1 | tee $LOGD/preflight.log" 2>/dev/null | tr -d "\r"
A shell "cat $LOGD/preflight.log" 2>/dev/null | tr -d "\r" > "$HERE/preflight.log"

say "log saved: $HERE/preflight.log (and $LOGD/preflight.log on the device)"
echo "send that file to me if any check FAILED."
