#!/data/data/com.termux/files/usr/bin/sh
# go_root25.sh -- iPA2453 (vivo iQOO Pad 2): 跑 timer_vivo25
#
#   bash go_root25.sh            # 准备：推送 + 校验 + 自检
#   bash go_root25.sh shell      # 交互式 adb shell，跑低风险 shell 模式
#   bash go_root25.sh kern       # 交互式 adb shell，跑满 capability 的 kern 模式
#   bash go_root25.sh collect    # 取日志并判读
#   REBOOT=1 bash go_root25.sh   # 先重启一次再跑
#   QUICK=1  bash go_root25.sh   # 跳过下载/自检
#
# ---------------------------------------------------------------------
# v25 = v24 + 三处修改，全部对着 android14-6.1 的内核源码核过
#
# 1) 补一笔零写，重置受害者的 timer 树
#    假 cred 那笔 plant 会把一颗 stale rb_node 留在树里，它的
#    parent_colour 指向假 cred。下一次树遍历就会把假 cred 当成
#    rb_node 重新挂链，8 字节写落在 fake+0，也就是 usage/uid 那个字，
#    uid 会被写坏；顺着 rb_right 还会解引用一个用户态地址。
#    零写的 parent==0，rb_erase 会把树根换成写入目标 —— 于是补一笔
#    目标为 fake+8 的零写，既清掉被污染的 gid/suid 字，又让那颗
#    stale 节点彻底不可达。
#
# 2) 保险闸改看主观 cred
#    v24 的闸看 /proc/self/status 的 CapEff，那是客观 cred
#    (task->real_cred)，假 cred 模式下永远是 0，闸必然 FAIL。
#    v25 换成 prctl(PR_CAPBSET_READ)（读主观 cred）：子进程上报前
#    先取 CAP_SYS_MODULE / CAP_DAC_OVERRIDE / CAP_SYS_ADMIN 三个值，
#    三个都是 1 才 fork。
#
# 3) 日志保真
#    logf() 改成先写日志文件再写终端（pty 缓冲满了会把日志行吃掉）；
#    log_open() 发现 stdout 和日志文件是同一个 inode 时只写文件，
#    避免两条流互相覆盖。
#
# ---------------------------------------------------------------------
# 只需要平板上的 Termux + adb（无线调试连自己）。
set -u

BIN=timer_vivo25
FRZ=freezer16
MD5=bb53eaad383faeda33a693db6ebcdcf3
FRZ_MD5=4e2e40077a13d45feb55bd312f4ded0f
CONF_MD5=253d615fb2b1b48b5359441663fe6cc4
SHA=96f3dfbc92d3fa1ae9fe457a9bf6f4fabc60abce
BASE=https://cdn.jsdelivr.net/gh/GSvegetable/TimerRoot-vivo$SHA/ipa2453
RAWBASE=https://raw.githubusercontent.com/GSvegetable/TimerRoot-vivo/$SHA/ipa2453
URL=$RAWBASE/$BIN
URL2=$BASE/$BIN
CONF_URL=$RAWBASE/timer.conf
CONF_URL2=$BASE/timer.conf
FRZ_URL=$RAWBASE/$FRZ
FRZ_URL2=$BASE/$FRZ
D=/data/local/tmp
CONF=$D/timer.conf
LOG=$D/timer_last.log
PROOF=$D/root_proof.txt
STEP=$D/child_step.txt
FLOG=$D/freezer.log
HERE="$(cd "$(dirname "$0")" && pwd)"
LOCAL_LOG=$HERE/timer_last.log
CMD="$D/$BIN --conf $CONF shell"

say()  { printf '\n=== %s ===\n' "$*"; }
die()  { printf '[!] %s\n' "$*"; exit 1; }

fetch_verified() {
    _out=$1; _want=$2; shift 2
    for _u in "$@"; do
        for _i in 1 2 3; do
            curl -L --max-time 180 --retry 2 -o "$_out" "$_u" >/dev/null 2>&1
            if [ -f "$_out" ] && [ "$(md5sum "$_out" | cut -d' ' -f1)" = "$_want" ]; then
                return 0
            fi
            sleep 2
        done
    done
    return 1
}

ADDR=""
save_addr() { ADDR=$(adb devices | awk '$2=="device" && $1 ~ /:/ {print $1; exit}'); }
reconnect() {
    i=0
    while [ $i -lt 60 ]; do
        [ "$(adb get-state 2>/dev/null)" = "device" ] && return 0
        [ -n "$ADDR" ] && adb connect "$ADDR" >/dev/null 2>&1
        sleep 2
        i=$(($i + 1))
    done
    return 1
}

case "${1:-}" in
  run)
    say "直接跑"
    adb start-server >/dev/null 2>&1
    save_addr
    [ -n "$ADDR" ] && adb connect "$ADDR" >/dev/null 2>&1
    reconnect || die "adb 连不上：无线调试端口可能变了，重新配对一次再跑"
    adb shell "rm -f $LOG $PROOF $STEP" >/dev/null 2>&1
    echo "    设备端执行：$CMD"
    adb shell "$CMD"
    say "取日志"
    rm -f "$LOCAL_LOG"
    adb pull "$LOG" "$LOCAL_LOG" >/dev/null 2>&1
    tail -30 "$LOCAL_LOG" 2>/dev/null
    exit 0
    ;;
  collect)
    say "取日志"
    rm -f "$LOCAL_LOG"
    adb pull "$LOG" "$LOCAL_LOG" >/dev/null 2>&1
    echo "--- proof ---"; adb shell "cat $PROOF 2>/dev/null" | sed 's/^/    /'
    echo "--- step  ---"; adb shell "cat $STEP 2>/dev/null" | sed 's/^/    /'
    if [ ! -s "$LOCAL_LOG" ]; then
        echo "[!] 设备上没有日志：程序根本没启动（不是失败了，是没跑）"
        exit 1
    fi
    echo "--- log tail ---"; tail -60 "$LOCAL_LOG"
    echo
    if grep -q 'ROOT_SHELL_OK' "$LOCAL_LOG" 2>/dev/null; then
        echo "[成功] root shell 已经起来了"
    elif grep -q 'GATE PASS' "$LOCAL_LOG" 2>/dev/null; then
        echo "[半程] 保险闸放行：假 cred 是活的，已经 fork（崩溃点在这之后）"
        echo "       把 timer_last.log 全文发我"
    elif grep -q 'GATE FAIL' "$LOCAL_LOG" 2>/dev/null; then
        echo "[已拦住] 保险闸判定假 cred 没生效，已干净退出，平板不会重启"
        echo "       把 timer_last.log 全文发我"
    elif grep -q 'status caps:' "$LOCAL_LOG" 2>/dev/null; then
        echo "[半程] 假 cred 生效、capability 真值已打印；把 timer_last.log 全文发我"
    elif grep -q 'woke uid=0' "$LOCAL_LOG" 2>/dev/null; then
        echo "[半程] 假 cred 生效（uid=0），但没能继续；把 timer_last.log 全文发我"
    elif grep -q 'fake cred self check FAILED' "$LOCAL_LOG" 2>/dev/null; then
        echo "[已拦住] 假 cred 自检没过，已放弃这次 plant；把全文发我"
    else
        echo "[待判读] 把 timer_last.log 全文发我（不要只给截图尾巴）"
    fi
    echo
    echo "!! 需要的是 timer_last.log 全文，不是最后 40 行："
    echo "   adb pull /data/local/tmp/timer_last.log ."
    exit 0
    ;;
  shell|kern)
    if [ "$1" = "kern" ]; then
        CMD="$D/$BIN --conf $CONF kern"
        say "交互式 adb shell：满 capability 的 kern 模式"
        echo "    v25 保险闸看主观 cred（PR_CAPBSET_READ）：假 cred 不对就干净退出"
    else
        say "交互式 adb shell：低风险 shell 模式"
        echo "    这一步走 v19 已验证过的老路径，用来确认早期链路是好的"
    fi
    adb start-server >/dev/null 2>&1
    save_addr
    [ -n "$ADDR" ] && adb connect "$ADDR" >/dev/null 2>&1
    reconnect || die "adb 连不上：无线调试端口可能变了，重新配对一次再跑"
    echo "    设备端执行：$CMD"
    echo "    退出后按 Ctrl-D 结束这次 adb shell。"
    trap 'stty echo 2>/dev/null' EXIT INT TERM
    stty -echo 2>/dev/null || true
    { printf '%s\n' "$CMD"; cat; } | adb shell -t
    stty echo 2>/dev/null || true
    trap - EXIT INT TERM
    exit 0
    ;;
esac

say "1/6  adb 连接"
adb start-server >/dev/null 2>&1
save_addr
[ -n "$ADDR" ] && adb connect "$ADDR" >/dev/null 2>&1
reconnect || die "adb 连不上：无线调试端口可能变了，重新配对一次再跑"
echo "    adb device = $ADDR"

if [ "${QUICK:-0}" != "1" ]; then
    say "2/6  写入 conf"
    if [ ! -f "$HERE/timer.conf" ]; then
        echo "    本地没有 timer.conf，从 CDN 取一份（带 md5 校验）"
        fetch_verified "$HERE/timer.conf" "$CONF_MD5" "$CONF_URL" "$CONF_URL2" \
            || die "下载 timer.conf 失败（md5 不匹配）"
    fi
    adb push "$HERE/timer.conf" "$CONF" >/dev/null || die "推 conf 失败"
    echo "    已推送 timer.conf"

    say "3/6  下载并校验 $BIN"
    if [ ! -f "$HERE/$BIN" ] || [ "$(md5sum "$HERE/$BIN" | cut -d' ' -f1)" != "$MD5" ]; then
        fetch_verified "$HERE/$BIN" "$MD5" "$URL" "$URL2" || die "下载失败（md5 不匹配）"
    fi
    [ "$(md5sum "$HERE/$BIN" | cut -d' ' -f1)" = "$MD5" ] || die "本地 md5 不对，别跑"
    echo "    本地 md5 = $MD5"
    if [ ! -f "$HERE/$FRZ" ] || [ "$(md5sum "$HERE/$FRZ" | cut -d' ' -f1)" != "$FRZ_MD5" ]; then
        fetch_verified "$HERE/$FRZ" "$FRZ_MD5" "$FRZ_URL" "$FRZ_URL2" || echo "    (freezer16 下载失败，不影响主链)"
    fi

    say "4/6  推送并核对设备端 md5"
    adb push "$HERE/$BIN" "$D/$BIN" >/dev/null || die "推二进制失败"
    adb shell chmod 755 "$D/$BIN"
    [ -f "$HERE/$FRZ" ] && { adb push "$HERE/$FRZ" "$D/$FRZ" >/dev/null 2>&1; adb shell chmod 755 "$D/$FRZ" 2>/dev/null; }
    DMD5=$(adb shell "md5sum $D/$BIN" | awk '{print $1}' | tr -d '\r')
    echo "    设备端 md5 = $DMD5"
    [ "$DMD5" = "$MD5" ] || die "设备端二进制不对（$DMD5），别跑"

    say "5/6  只读自检（会写满 timer_last.log，正式跑之前会再清一次）"
    adb shell "$D/$BIN --conf $CONF selfcheck" 2>&1 | tail -14
else
    say "2-5/6  QUICK=1：跳过下载、自检"
    adb shell chmod 755 "$D/$BIN"
    DMD5=$(adb shell "md5sum $D/$BIN" | awk '{print $1}' | tr -d '\r')
    echo "    设备端 md5 = $DMD5"
    [ "$DMD5" = "$MD5" ] || die "设备端二进制不对（$DMD5），别跑"
fi

if [ "${REBOOT:-0}" = "1" ]; then
    say "6/6  重启后再跑"
    adb reboot
    sleep 20
    reconnect || die "重启后 adb 没回来（无线调试端口可能变了）：先重新配对，再 REBOOT=0 跑"
    echo "    adb 已重连：$ADDR"
else
    say "6/6  清掉旧日志"
    adb shell "rm -f $LOG $PROOF $STEP $FLOG" >/dev/null 2>&1
fi

cat <<EOF
----------------------------------------------------------------
跑之前先重启一次平板（REBOOT=1 bash go_root25.sh），把上一次 park
的父进程和残留清干净；重启是唯一安全的清理方式。

第一步（低风险，v19 验证过的同一条路径）：

    bash go_root25.sh shell

  看到 '#' 就是 uid=0 的 root shell。敲 exit 退出。
  这一步用来确认「平板状态 + 校准 + spray + cred 清零」整条早期链路
  是好的。跑完先 collect。

第二步（满 capability，v25 有保险闸）：

    bash go_root25.sh kern

  预期 uid=0 / CapEff=0x1ffffffffff / CAP_SYS_MODULE=1。
  如果假 cred 没生效，保险闸会打印 GATE FAIL 然后干净退出，
  平板不会重启。
  v25 新增两行证据：'timer tree reset' 和 'capbset proof module=1 dac=1
  admin=1'。看到 capbset proof 三个都是 1，就说明假 cred 已经活在内核里。

每一步跑完（不管成功还是失败）都执行：

    bash go_root25.sh collect

  然后把 timer_last.log 全文给我（adb pull /data/local/tmp/timer_last.log .），
  不要只给最后几十行 —— 我要看的是启动横幅里的 fake_caps_off、
  plant 段、以及 status caps 那几行。

拿到 root 之后收尾：
         $D/$FRZ 15000
  日志：$FLOG
----------------------------------------------------------------

EOF
