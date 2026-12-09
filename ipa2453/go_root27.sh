#!/data/data/com.termux/files/usr/bin/sh
# go_root27.sh -- iPA2453 (vivo iQOO Pad 2): 跑 timer_vivo27
#
#   bash go_root27.sh            # 准备：推送 + 校验 + 自检
#   bash go_root27.sh shell      # 交互式 adb shell，跑低风险 shell 模式
#   bash go_root27.sh kern       # 交互式 adb shell，跑满 capability 的 kern 模式
#   bash go_root27.sh collect    # 取日志并判读
#   REBOOT=1 bash go_root27.sh   # 先重启一次再跑
#   QUICK=1  bash go_root27.sh   # 跳过下载/自检
#
# ---------------------------------------------------------------------
# v26 = v25 + 五处修改，全部对着 android14-6.1 的内核源码核过
#
# v25 已经证明假 cred 是活的（capbset proof 三个 1），但平板还是重启，
# 而且日志在「status caps」那里就断了。断的原因和重启前卡住的原因都
# 查清了：
#
# 1) 日志为什么被截断 —— 子进程根本没开逐行落盘
#    子进程是被重新 exec 的，argv = {"/proc/self/exe","wait","kern"}。
#    它重走一遍 main()，argv[1] 是 "wait"，mode 解析根本看不到
#    "kern"，所以 g_fsync_each 没打开：子进程换 cred 之后写的每一行都
#    只躺在 page cache 里，平板一重启就全没了 —— 这才是 v25 日志停在
#    「status caps」的原因，不是子进程死在那儿。v26 让子进程认出
#    argv[2] == "kern"，它的日志从此逐行落盘。
#
# 2) 父进程为什么没走完握手 —— pty_drain() 是阻塞读
#    pty_drain() 里是对 pty master 的阻塞 read。子进程没话可说时，父
#    进程就永远卡在这一行，后面的 poll(报告管道) 根本没机会执行，报告
#    永远读不到，子进程永远不被放行，fork / worker / exec / root shell
#    这一整段从来没跑过。这就是 v25 日志里连 "[+] child report" 这一行
#    都没有的原因。v26 改成 0 超时的 poll，纯中继，不再卡。
#
# 3) 换 cred 到 fork 之间不再碰文件系统
#    child_note() 原来要 open(child_step.txt) + readlink(/proc/self/fd/1)
#    + fsync，三个都要拿伪造的 cred 过一遍 SELinux 检查。v26 在 kern
#    模式下只往早就打开好的日志 fd 写。
#
# 4) 内核自己会说话
#    dmesg 在这台机器上 shell 域读不到，但 shell 用户在 log 组里，
#    logcat -b kernel 能读。v26 在子进程死掉、或握手超时时，自动把内核
#    环形缓冲区抓进日志（[klog] 段）。
#
# 5) 握手每一轮都留痕
#    "[v26] handshake round N: still no report" 让父进程卡在哪一轮一目
#    了然。
#
# ---------------------------------------------------------------------
# 只需要平板上的 Termux + adb（无线调试连自己）。
#
# v27 = v26 + 一处关键新增：启动时自动把「上一轮崩溃的证据」抓进日志
#
#   [pstore] ...   上一轮 panic 的原文（ramoops 持久化，重启不会丢）
#   [lastkmsg] ... 某些高通内核的 /proc/last_kmsg
#   [kmsg] ...     dmesg（如果 shell 域能读）
#   [logcatk] ...  logcat -b kernel（如果能读）
#
# ⇒ 所以 v27 跑任意模式（包括低风险的 shell 模式）都会把上一轮的
#    panic 原文写进 /data/local/tmp/timer_last.log。
#
# 下载源有三个，逐个试，每个都带 md5 校验：
#   raw.githubusercontent（钉 commit） -> jsdelivr（钉 commit） -> Release 资产
# jsdelivr 对新提交会算整个仓库的包体积，仓库攒到 50MB 以后二进制就走不通
# 了，所以 Release 资产是必需的兜底，不是可选项。
set -u

BIN=timer_vivo27
FRZ=freezer16
MD5=900c22d80df84b1105d5aa562125f82a
FRZ_MD5=4e2e40077a13d45feb55bd312f4ded0f
CONF_MD5=253d615fb2b1b48b5359441663fe6cc4
SHA=5e05e553dcb4fdf07d8ede99f5baa8449fbf54c7
BASE=https://cdn.jsdelivr.net/gh/GSvegetable/TimerRoot-vivo$SHA/ipa2453
RAWBASE=https://raw.githubusercontent.com/GSvegetable/TimerRoot-vivo/$SHA/ipa2453
REL=https://github.com/GSvegetable/TimerRoot-vivo/releases/download/v27
URL=$RAWBASE/$BIN
URL2=$BASE/$BIN
URL3=$REL/$BIN
CONF_URL=$RAWBASE/timer.conf
CONF_URL2=$BASE/timer.conf
CONF_URL3=$REL/timer.conf
FRZ_URL=$RAWBASE/$FRZ
FRZ_URL2=$BASE/$FRZ
FRZ_URL3=$REL/$FRZ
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
    echo "--- 内核环形缓冲区（崩溃时最有价值的一段）---"
    adb shell "logcat -b kernel -d 2>/dev/null | tail -60" 2>/dev/null | sed 's/^/    /'
    echo
    echo "--- pstore：上一轮 panic 的原文（重启也不丢）---"
    adb shell 'for f in /sys/fs/pstore/*; do echo "== $f =="; cat "$f" 2>&1; done 2>/dev/null | tail -80' 2>/dev/null | sed 's/^/    /'
    echo
    echo "--- last_kmsg ---"
    adb shell "cat /proc/last_kmsg 2>&1 | tail -40" 2>/dev/null | sed 's/^/    /'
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
        fetch_verified "$HERE/timer.conf" "$CONF_MD5" "$CONF_URL" "$CONF_URL2" "$CONF_URL3" \
            || die "下载 timer.conf 失败（md5 不匹配）"
    fi
    adb push "$HERE/timer.conf" "$CONF" >/dev/null || die "推 conf 失败"
    echo "    已推送 timer.conf"

    say "3/6  下载并校验 $BIN"
    if [ ! -f "$HERE/$BIN" ] || [ "$(md5sum "$HERE/$BIN" | cut -d' ' -f1)" != "$MD5" ]; then
        fetch_verified "$HERE/$BIN" "$MD5" "$URL" "$URL2" "$URL3" || die "下载失败（md5 不匹配）"
    fi
    [ "$(md5sum "$HERE/$BIN" | cut -d' ' -f1)" = "$MD5" ] || die "本地 md5 不对，别跑"
    echo "    本地 md5 = $MD5"
    if [ ! -f "$HERE/$FRZ" ] || [ "$(md5sum "$HERE/$FRZ" | cut -d' ' -f1)" != "$FRZ_MD5" ]; then
        fetch_verified "$HERE/$FRZ" "$FRZ_MD5" "$FRZ_URL" "$FRZ_URL2" "$FRZ_URL3" || echo "    (freezer16 下载失败，不影响主链)"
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
跑之前先重启一次平板（REBOOT=1 bash go_root27.sh），把上一次 park
的父进程和残留清干净；重启是唯一安全的清理方式。

第一步（低风险，v19 验证过的同一条路径）：

    bash go_root27.sh shell

  看到 '#' 就是 uid=0 的 root shell。敲 exit 退出。
  这一步用来确认「平板状态 + 校准 + spray + cred 清零」整条早期链路
  是好的。跑完先 collect。

第二步（满 capability，v25 有保险闸）：

    bash go_root27.sh kern

  预期 uid=0 / CapEff=0x1ffffffffff / CAP_SYS_MODULE=1。
  如果假 cred 没生效，保险闸会打印 GATE FAIL 然后干净退出，
  平板不会重启。
  v25 新增两行证据：'timer tree reset' 和 'capbset proof module=1 dac=1
  admin=1'。看到 capbset proof 三个都是 1，就说明假 cred 已经活在内核里。

  v26 的证据：
    '[+] child report uid=0 ...'   父进程终于读到了子进程的报告
    '[child] GATE PASS'             保险闸放行，开始 fork
    '[klog] ...'                    内核自己说的话（崩溃点就在里面）

每一步跑完（不管成功还是失败）都执行：

    bash go_root27.sh collect

  然后把 timer_last.log 全文给我（adb pull /data/local/tmp/timer_last.log .），
  不要只给最后几十行 —— 我要看的是启动横幅里的 fake_caps_off、
  plant 段、以及 status caps 那几行。

拿到 root 之后收尾：
         $D/$FRZ 15000
  日志：$FLOG
----------------------------------------------------------------

EOF
