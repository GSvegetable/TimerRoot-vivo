#!/data/data/com.termux/files/usr/bin/sh
# go_root13.sh -- iPA2453：跑 timer_vivo14（原始链 real-cred 零写）
#
#   bash go_root13.sh            # 不重启，直接跑（默认）
#   REBOOT=1 bash go_root13.sh   # 先重启一次再跑（会自动重连无线 adb）
#   QUICK=1  bash go_root13.sh   # 跳过下载/自检，设备上已有二进制时用
#
# v13 = v12 + 握手自愈 + 原始链 section C；运行模式 = shell。
# 只需要平板上的 Termux + adb（无线调试连自己）。

set -u

BIN=timer_vivo14
MD5=a46dc41544ac5f455e022e4611c95528
URL=https://raw.githubusercontent.com/GSvegetable/TimerRoot-vivo/main/ipa2453/timer_vivo14
URL2=https://cdn.jsdelivr.net/gh/GSvegetable/TimerRoot-vivo@main/ipa2453/timer_vivo14
D=/data/local/tmp
CONF=$D/timer.conf
LOG=$D/timer_last.log
PROOF=$D/root_proof.txt
STEP=$D/child_step.txt
HERE="$(cd "$(dirname "$0")" && pwd)"
LOCAL_LOG=$HERE/timer_last.log

say() { printf '\n=== %s ===\n' "$*"; }
die() { printf '[!] %s\n' "$*"; exit 1; }

# 无线调试的 connect 地址（重启后端口一般不变，配对端口会变）
ADDR=""
save_addr() {
    ADDR=$(adb devices | awk '$2=="device" && $1 ~ /:/ {print $1; exit}')
}
reconnect() {
    i=0
    while [ $i -lt 60 ]; do
        [ "$(adb get-state 2>/dev/null)" = "device" ] && return 0
        [ -n "$ADDR" ] && adb connect "$ADDR" >/dev/null 2>&1
        sleep 2
        i=$((i + 1))
    done
    return 1
}

say "0/8  adb 连接"
adb start-server >/dev/null 2>&1
save_addr
[ -n "$ADDR" ] && adb connect "$ADDR" >/dev/null 2>&1
reconnect || die "adb 连不上：无线调试端口可能变了，重新配对一次再跑"
echo "    adb device = $ADDR"

if [ "${QUICK:-0}" != "1" ]; then
    say "1/8  写入 conf"
    [ -f "$HERE/timer.conf" ] || die "缺 timer.conf"
    adb push "$HERE/timer.conf" "$CONF" >/dev/null || die "推 conf 失败"
    echo "    已推送 timer.conf"

    say "2/8  下载并校验 $BIN"
    if [ ! -f "$HERE/$BIN" ] || [ "$(md5sum "$HERE/$BIN" | cut -d' ' -f1)" != "$MD5" ]; then
        curl -L --retry 3 -o "$HERE/$BIN" "$URL" || curl -L --retry 3 -o "$HERE/$BIN" "$URL2" || die "下载失败"
    fi
    [ "$(md5sum "$HERE/$BIN" | cut -d' ' -f1)" = "$MD5" ] || die "本地 md5 不对，别跑"
    echo "    本地 md5 = $MD5"

    say "3/8  只读自检（注意：自检会写满 timer_last.log）"
    adb push "$HERE/$BIN" "$D/$BIN" >/dev/null || die "推二进制失败"
    adb shell chmod 755 "$D/$BIN"
    adb shell "$D/$BIN" --conf "$CONF" selfcheck 2>&1 | tail -20
else
    say "1/8  QUICK=1：跳过下载与自检"
fi

say "4/8  重启"
if [ "${REBOOT:-0}" = "1" ]; then
    echo "    REBOOT=1 -> 先重启"
    adb reboot
    sleep 20
    reconnect || die "重启后 adb 没回来（无线调试端口可能变了）：先重新配对，再 REBOOT=0 跑"
    echo "    adb 已重连：$ADDR"
else
    echo "    默认不重启（REBOOT=1 可开启）"
fi

say "5/8  推送二进制并核对设备端 md5"
if [ "${QUICK:-0}" != "1" ]; then
    adb push "$HERE/$BIN" "$D/$BIN" >/dev/null || die "推二进制失败"
fi
adb shell chmod 755 "$D/$BIN"
DMD5=$(adb shell "md5sum $D/$BIN" | awk '{print $1}' | tr -d '\r')
echo "    设备端 md5 = $DMD5"
[ "$DMD5" = "$MD5" ] || die "设备端二进制不对（$DMD5），别跑"

say "6/8  执行（shell 模式 = 原始链）"
adb shell "rm -f $LOG $PROOF $STEP" >/dev/null 2>&1
adb shell "$D/$BIN" --conf "$CONF" shell

say "7/8  取日志"
rm -f "$LOCAL_LOG"
adb pull "$LOG" "$LOCAL_LOG" >/dev/null 2>&1
adb shell "cat $PROOF 2>/dev/null" | sed 's/^/    proof: /'
adb shell "cat $STEP 2>/dev/null" | sed 's/^/    step : /'

say "8/8  判读"
if [ ! -s "$LOCAL_LOG" ]; then
    echo "[!] 设备上没有日志：利用进程根本没启动（不是失败了，是没跑）"
    exit 1
fi
if ! grep -q '^\[+\] pid=' "$LOCAL_LOG"; then
    echo "[!] 日志里只有自检、没有利用的启动行：利用进程没跑起来"
    tail -20 "$LOCAL_LOG"
    exit 1
fi
grep -E '\[cred\]|child|plant|uid/gid|\[\+\]|\[!\]|\[v13\]' "$LOCAL_LOG" | tail -60
echo
tail -30 "$LOCAL_LOG"
echo
if grep -q 'child confirmed uid=0' "$LOCAL_LOG"; then
    echo "[成功] 屏幕上的 # 就是 root：敲 id 看 uid=0(root)"
elif grep -q 'uid/gid block zeroed' "$LOCAL_LOG"; then
    echo "[半程] cred 已清零但握手没走完：把 timer_last.log 全文发我"
elif grep -q 'recs=0' "$LOCAL_LOG"; then
    echo "[仍卡在泄漏] 把 timer_last.log 全文发我"
else
    echo "[待判读] 把 timer_last.log 全文发我"
fi
