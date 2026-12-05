#!/data/data/com.termux/files/usr/bin/sh
# go_root12.sh -- iPA2453：跑 timer_vivo12（v11 + 泄漏过滤修复）
#
#   bash go_root12.sh                 # 全流程
#   SKIP_REBOOT=1 bash go_root12.sh   # 内核干净时不重启
#
# 只需要平板上的 Termux + adb（无线调试连自己）。

set -u

BIN=timer_vivo12
MD5=abb91f6be809f6ff1579806c26135178
URL=https://cdn.jsdelivr.net/gh/GSvegetable/TimerRoot-vivo@main/ipa2453/timer_vivo12
D=/data/local/tmp
CONF=$D/timer.conf
LOG=$D/timer_last.log
HERE="$(cd "$(dirname "$0")" && pwd)"

say() { printf '\n=== %s ===\n' "$*"; }

say "0/6  adb 连接"
adb get-state >/dev/null 2>&1 || { echo "[!] adb 没连上"; exit 1; }

say "1/6  写入修正后的 conf"
if [ -f "$HERE/timer.conf" ]; then
    adb push "$HERE/timer.conf" "$CONF" >/dev/null && echo "[+] 已推送 timer.conf"
else
    adb shell "sed -i -e 's/^cred_req[[:space:]]*=.*/cred_req = 0xb0/' -e 's/^cred_size[[:space:]]*=.*/cred_size = 0xb0/' -e 's/^cred_uid_off[[:space:]]*=.*/cred_uid_off = 0x4/' -e 's/^cred_cap_off[[:space:]]*=.*/cred_cap_off = 0x28/' $CONF"
fi
adb shell "cat $CONF" | grep -E '^(cred_req|cred_alloc|cred_size|cred_uid_off|cred_euid_off|cred_cap_off|cred_security_off|fake_cred_off|task_cred_off|task_alloc_bytes|timer_site|copy_process_low21)' | sed 's/^/    /'

say "2/6  下载并校验 $BIN"
if [ ! -f "$HERE/$BIN" ] || [ "$(md5sum "$HERE/$BIN" | cut -d' ' -f1)" != "$MD5" ]; then
    curl -L --retry 3 -o "$HERE/$BIN" "$URL" || exit 1
fi
md5sum "$HERE/$BIN"
[ "$(md5sum "$HERE/$BIN" | cut -d' ' -f1)" = "$MD5" ] || { echo "[!] md5 不对，别跑"; exit 1; }

say "3/6  只读自检"
adb push "$HERE/$BIN" "$D/$BIN" >/dev/null
adb shell chmod 755 "$D/$BIN"
adb shell "$D/$BIN" --conf "$CONF" selfcheck 2>&1 | tail -45

say "4/6  现场 BTF 布局（只读）"
if command -v python3 >/dev/null 2>&1 && [ -f "$HERE/btf2.py" ]; then
    python3 "$HERE/btf2.py" /sys/kernel/btf/vmlinux 2>&1 | head -30 | sed 's/^/    /'
fi

say "5/6  执行"
if [ "${SKIP_REBOOT:-0}" = "1" ]; then
    echo "    SKIP_REBOOT=1 -> 不重启"
else
    adb reboot
    sleep 45
    i=0
    while [ $i -lt 30 ]; do
        [ "$(adb get-state 2>/dev/null)" = "device" ] && break
        sleep 2; i=$((i+1))
    done
    echo "    adb state = $(adb get-state 2>/dev/null)"
fi
adb shell svc power stayon true
adb push "$HERE/$BIN" "$D/$BIN" >/dev/null
adb shell chmod 755 "$D/$BIN"
adb shell "$D/$BIN" --conf "$CONF" fake
adb pull "$LOG" "$HERE/timer_last.log" >/dev/null 2>&1

say "6/6  判读"
grep -E '\[cred\]|child-rec|child report|plant|\[\+\]' "$HERE/timer_last.log" | tail -40
echo
tail -25 "$HERE/timer_last.log"
echo
if grep -q 'child report uid=0 euid=0' "$HERE/timer_last.log"; then
    echo "[成功] 屏幕上的 # 就是 root：敲 id 看 uid=0(root)"
elif grep -q 'recs=0' "$HERE/timer_last.log"; then
    echo "[仍卡在泄漏] 把 timer_last.log 全文发我，里面有 [cred-diag] child-rec 的原始记录"
elif grep -q 'child report missing' "$HERE/timer_last.log"; then
    echo "[失败] 把 timer_last.log 全文 + 'adb shell dmesg | tail -40' 发我"
else
    echo "[待判读] 把 timer_last.log 全文发我"
fi
