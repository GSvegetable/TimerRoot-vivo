#!/system/bin/sh
# Read-only evidence collector for the iPA2453 exploit runs.
#
#   adb shell sh /data/local/tmp/collect.sh
#   (or from Termux: sh /data/local/tmp/collect.sh)
#
# It reads only.  It never writes a kernel object, never runs the exploit,
# never reboots.  Everything lands in /data/local/tmp/collect.txt.
#
# Why this exists: the exploit log that the wrapper shows is a tail -25 and
# cuts off exactly the lines that matter (the child's own [child] and
# [childdiag] output, the SELinux-permissive confirmation, the layout that
# was actually used).  This pulls the raw files instead.

D=/data/local/tmp
OUT="$D/collect.txt"

: > "$OUT"
say() { echo "$*" >> "$OUT"; }
run() {
  say ""
  say "===== $ $* ====="
  "$@" >> "$OUT" 2>&1
}

say "iPA2453 evidence dump  (read only)"
say "collected: $(date 2>/dev/null)"

# ---- 1. what is actually on disk, with timestamps -------------------------
run ls -l $D
run ls -l $D/ksu_stage.sh $D/ksud-init.log

# ---- 2. the full exploit logs (all modes) --------------------------------
for f in $D/timer_*.log; do
  [ -f "$f" ] || continue
  run cat "$f"
done

# ---- 3. the child's own artefacts ----------------------------------------
# If these do not exist, the child never got as far as writing them.
run ls -l $D/child_report.bin $D/child_status.txt
if [ -f $D/child_report.bin ]; then
  say ""
  say "===== child_report.bin (od) ====="
  od -An -tx1 $D/child_report.bin >> "$OUT" 2>&1
  say "===== child_report.bin (size) ====="
  wc -c < $D/child_report.bin >> "$OUT" 2>&1
fi
if [ -f $D/child_status.txt ]; then
  run cat $D/child_status.txt
fi

# ---- 4. the preflight log ------------------------------------------------
run cat $D/preflight.log

# ---- 5. BTF: is it absent, or is it a permission problem? ----------------
# This decides whether the runtime layout resolver can work at all.
run ls -l /sys/kernel/btf
run stat /sys/kernel/btf/vmlinux
say ""
say "===== BTF header (first 24 bytes) ====="
head -c 24 /sys/kernel/btf/vmlinux 2>/dev/null | od -An -tx1 >> "$OUT" 2>&1
say "===== read test as shell ====="
cat /sys/kernel/btf/vmlinux > /dev/null 2>&1 && echo "readable" >> "$OUT" || echo "NOT readable" >> "$OUT"

# ---- 6. the kernel and the state the run depends on ---------------------
run uname -a
run cat /proc/version
run id
run getenforce
run cat /sys/fs/selinux/enforce
run cat /proc/sys/kernel/panic_on_warn
run cat /proc/sys/kernel/kptr_restrict

# ---- 7. slab geometry ----------------------------------------------------
say ""
say "===== slabinfo: cred_jar / posix_timers_cache ====="
grep -E '^(cred_jar|posix_timers_cache)' /proc/slabinfo >> "$OUT" 2>&1

# ---- 8. is anything still running? --------------------------------------
run ps -A -o PID,PPID,NAME 2>/dev/null
say ""
say "===== done ====="
echo "written: $OUT"
