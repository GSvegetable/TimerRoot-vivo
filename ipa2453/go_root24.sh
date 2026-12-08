#!/data/data/com.termux/files/usr/bin/sh
# go_root23.sh -- iPA2453 (vivo iQOO Pad 2): 跑 timer_vivo24
#
#   bash go_root24.sh            # 准备：推送 + 校验 + 自检
#   bash go_root24.sh shell      # 交互式 adb shell，跑低风险 shell 模式
#   bash go_root24.sh kern       # 交互式 adb shell，跑满 capability 的 kern 模式
#   bash go_root24.sh collect    # 取日志并判读
#   REBOOT=1 bash go_root23.sh   # 先重启一次再跑
#   QUICK=1  bash go_root23.sh   # 跳过下载/自检
#
# ---------------------------------------------------------------------
# v24 = v23 + 一件事：让日志在崩溃时活下来
#
# v23 的 kern 模式又崩了，而且日志被吞了：collect 拉回来的 timer_last.log
# 里是上一次 shell 模式的内容（完整、正常），kern 那次的行全部没了。
# 原因很直白：log_open() 在顶层调用时用 O_TRUNC 截断文件，之后的行一直
# 只在 page cache 里，崩溃把没落盘的部分一起带走了 —— 于是重启后文件
# 回到了「上一次提交」的内容。
#
# v24 的三处改动：
#   1) log_open() 永远不再截断，只追加，并在每次运行开头写一行
#      "=== RUN ... ===" 分隔符。旧运行的日志永远不会被新运行抹掉。
#   2) kern 阶段每行日志都 fsync。v21 也这么干过，当时把重启归咎于它，
#      但现在确认重启的原因是假 cred，不是 fsync；相比之下「证据全丢」
#      才是现在更大的风险。
#   3) fork 前的保险闸判词同时写进 child_step.txt（那个文件是 fsync 过的，
#      就算主日志丢了也还在）。
#
# v23 = v22 + 三处修改，都是为了让「平板瞬间重启」变成「看得见的失败」
#
# 1) copy_back / build_payload 顺序 bug（真 bug，v20 引入、v21/v22 未修）
#    build_payload() 第一行是 memset(buf, 0, SOCKBUF)。v20~v22 的 mode-0
#    分支里 copy_back() 先跑、build_payload() 后跑，等于把刚恢复回来的
#    假 cred 字节又整块清零。任何一次后续零喷洒都会把假 cred 打成半残：
#    uid=0、euid=0、capability 全 0 —— 这正是 v22 日志里看到的
#    「capget inh=0 prm=0 eff=0，而 PR_CAPBSET_READ 仍看到满 bounding set」。
#    v23 把 copy_back 挪到 build_payload 之后。
#
# 2) capget 解析按内核真实布局重写
#    android14-6.1 kernel/capability.c:sys_capget 填两个 12 字节项：
#    第 0 项是三组的低 32 位，第 1 项是高 32 位。v22 把这 24 字节当成
#    一整块平铺读，字段全串位，所以它打印的每一个数字都是错的。
#    v23 同时加打 /proc/self/status 的 Cap* —— 那是内核直接从
#    task->cred 打印的 64 位真值，不存在任何布局猜测。
#
# 3) fork 前的保险闸（不再拿平板当代价）
#    fork() 是整个程序最危险的一步：copy_creds() 会拷贝假 cred、
#    对 keyring 字做 key_get()、对 user/user_ns 指针做 get_uid()。
#    v22 就是在这里把平板带走。v23 在 fork 之前先问内核：
#    uid==0 && euid==0 && CapEff==fullcap。三者缺一就不 fork，
#    干净退出、写日志、平板不重启。
#
# 另外：造完假 cred 立刻把 11 个关键字段读回来打日志 + 自检
#      （capability 五个字是不是 FULLCAP、user/user_ns 是不是符号地址、
#        四个 keyring 是不是全 0），任何一项不对就直接放弃这次 plant。
#
# v22 = v21 + 把「每行 fsync」改回 250ms 节流 + 启动时 log_durable()
# v21 = v20 + 假 cred 整块 memset（当时以为 key_get 会解引用 NULL；
#       2026-12-08 核对 android14-6.1 的 include/linux/key.h 后确认
#       key_get() 本身有 NULL 判断，这个理由是错的，但 memset 无害）
# v20 = v19 + 满 capability 的 fake-cred 终局（kern 模式）
# v19 = v18 + 修掉 fd 泄漏 + 缩短 uid-0 窗口（目前唯一真机验证成功的版本）
#
# 只需要平板上的 Termux + adb（无线调试连自己）。
set -u

BIN=timer_vivo24
FRZ=freezer16
MD5=695d9c1797ba8d820958e11f46138cb0
FRZ_MD5=4e2e40077a13d45feb55bd312f4ded0f
CONF_MD5=253d615fb2b1b48b5359441663fe6cc4
SHA=fa6306525dd488786b8c7fc1f09b502deccdbfbd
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
        echo "    v23 有 fork 前保险闸：假 cred 不对就干净退出，不会再重启平板"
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
跑之前先重启一次平板（REBOOT=1 bash go_root23.sh），把上一次 park
的父进程和残留清干净；重启是唯一安全的清理方式。

第一步（低风险，v19 验证过的同一条路径）：

    bash go_root23.sh shell

  看到 '#' 就是 uid=0 的 root shell。敲 exit 退出。
  这一步用来确认「平板状态 + 校准 + spray + cred 清零」整条早期链路
  是好的。跑完先 collect。

第二步（满 capability，v23 有保险闸）：

    bash go_root23.sh kern

  预期 uid=0 / CapEff=0x1ffffffffff / CAP_SYS_MODULE=1。
  如果假 cred 没生效，保险闸会打印 GATE FAIL 然后干净退出，
  平板不会重启。

每一步跑完（不管成功还是失败）都执行：

    bash go_root23.sh collect

  然后把 timer_last.log 全文给我（adb pull /data/local/tmp/timer_last.log .），
  不要只给最后几十行 —— 我要看的是启动横幅里的 fake_caps_off、
  plant 段、以及 status caps 那几行。

拿到 root 之后收尾：
         $D/$FRZ 15000
  日志：$FLOG
----------------------------------------------------------------

EOF
