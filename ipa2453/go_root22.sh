#!/data/data/com.termux/files/usr/bin/sh
# go_root22.sh -- iPA2453 (vivo iQOO Pad 2): 跑 timer_vivo22
#
#   bash go_root22.sh            # 准备：推送 + 校验 + 自检，然后提示下一步
#   bash go_root22.sh shell      # 一条命令进交互式 adb shell 并自动下发命令
#   bash go_root22.sh collect    # 取日志并判读
#   REBOOT=1 bash go_root22.sh   # 先重启一次再跑
#   QUICK=1  bash go_root22.sh   # 跳过下载/自检（设备上已有二进制时）
#
# v22 = v21 + 把「每行 fsync」改回去，并把日志改成可证伪的落盘方式
#   v21 在这台平板上瞬间重启，而且连 timer_last.log 都没有生成。
#   这两件事放在一起只指向一个结论：崩溃发生在 main() 的头几毫秒里——
#   log_open() 是 main() 的第一条语句，它 open() 了日志文件；文件都没
#   出现在 /data/local/tmp，说明这次崩溃把还没提交的元数据一起带走了。
#   v21 相对 v20 唯一影响「启动路径」的改动就是 logf() 里每行 fsync：
#   v19/v20 是每 250 ms 同步一次（在这台平板上验证过无数次），v21 改成
#   每行都同步。fsync 本身不是问题，频率才是——校准和 spray 是竞态窗口，
#   中间插一次 fsync 就是竞态中间的一次停顿。
#   所以 v22：
#     1) 恢复 250 ms 节流同步（v19/v20 验证过的行为）
#     2) 启动时 log_durable()：fsync 日志文件 + fsync 父目录，
#        把「日志文件存在」这件事写进磁盘。以后只要进程启动过，
#        重启后一定能看到 timer_last.log，不会再出现「什么都没有」
#     3) 6 个关键节点显式 log_sync_now()：换 cred、子进程醒、capget、
#        父进程收到报告、释放子进程、worker setuid —— 这些行不会丢
#     4) 保留 v21 的假 cred 修复（6.1 prepare_creds() 的 key_get 野指针）
#     5) 保留 v21 的 capget/capbset 自检输出
#
# v21 = v20 + 修掉「平板自动重启」
#   6.1 的 prepare_creds() 会对 session/process/thread/request_key_auth
#   做 key_get()，而 key_get() 会解引用传进去的指针；v20 填假 cred 时
#   把 0x50..0x78（jit_keyring + 四个 keyring 指针）和 0xa0 的 rcu union
#   留成了 payload 堆内存的原始内容——四个字是野指针，子进程一 fork 就
#   死在内核里。v21 先把整块 cred memset 成 0。
#
# v20 = v19 + 满 capability 的 fake-cred 终局（kern 模式）
# v19 = v18 + 修掉 fd 泄漏（v18 真正卡住的地方）+ 缩短 uid-0 窗口
# v19.1 = v19 + step/proof 文件建完再 chmod 0666
#   附带 freezer16（root 收尾：迁 cgroup + 释放 + 冻结）
#
# 只需要平板上的 Termux + adb（无线调试连自己）。
set -u

BIN=timer_vivo22
FRZ=freezer16
MD5=73229c48ddd3106fb01b287916630d86
FRZ_MD5=4e2e40077a13d45feb55bd312f4ded0f
CONF_MD5=253d615fb2b1b48b5359441663fe6cc4
CONF_URL=https://raw.githubusercontent.com/GSvegetable/TimerRoot-vivo/main/ipa2453/timer.conf
CONF_URL2=https://cdn.jsdelivr.net/gh/GSvegetable/TimerRoot-vivo@main/ipa2453/timer.conf
URL=https://raw.githubusercontent.com/GSvegetable/TimerRoot-vivo/main/ipa2453/timer_vivo22
URL2=https://cdn.jsdelivr.net/gh/GSvegetable/TimerRoot-vivo@main/ipa2453/timer_vivo22
FRZ_URL=https://raw.githubusercontent.com/GSvegetable/TimerRoot-vivo/main/ipa2453/freezer16
FRZ_URL2=https://cdn.jsdelivr.net/gh/GSvegetable/TimerRoot-vivo@main/ipa2453/freezer16
D=/data/local/tmp
CONF=$D/timer.conf
LOG=$D/timer_last.log
PROOF=$D/root_proof.txt
STEP=$D/child_step.txt
FLOG=$D/freezer.log
HERE="$(cd "$(dirname "$0")" && pwd)"
LOCAL_LOG=$HERE/timer_last.log
CMD="$D/$BIN --conf $CONF kern"

say()  { printf '\n=== %s ===\n' "$*"; }
die()  { printf '[!] %s\n' "$*"; exit 1; }

# Download and check the md5 after every attempt: raw.githubusercontent
# sometimes answers 200 with an empty body, so a 'curl || curl' chain
# would happily accept the broken mirror.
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
        i=$((($i + 1)))
    done
    return 1
}

case "${1:-}" in
  run)
    say "直接跑（非交互也行的原因：父进程自己建 pty 并中继）"
    adb start-server >/dev/null 2>&1
    save_addr
    [ -n "$ADDR" ] && adb connect "$ADDR" >/dev/null 2>&1
    reconnect || die "adb 连不上：无线调试端口可能变了，重新配对一次再跑"
    adb shell "rm -f $LOG $PROOF $STEP" >/dev/null 2>&1
    echo "    设备端执行：$CMD"
    echo "    拿到 # 提示符就是 root；敲 exit 收工。"
    echo "    想要满 capability 请用 kern 模式：$D/$BIN --conf $CONF kern"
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
        echo "[!] 设备上没有日志：利用进程根本没启动（不是失败了，是没跑）"
        exit 1
    fi
    echo "--- log tail ---"; tail -40 "$LOCAL_LOG"
    echo
    if grep -q 'ROOT_SHELL_OK' "$LOCAL_LOG" 2>/dev/null || grep -q 'child confirmed uid=0' "$LOCAL_LOG" 2>/dev/null; then
        echo "[成功] root shell 已经起来了"
    elif grep -q 'capget inh=' "$LOCAL_LOG" 2>/dev/null; then
        echo "[半程] 假 cred 生效、fork 之前还活着，卡在 fork/exec 之后：把 timer_last.log 全文发我"
    elif grep -q 'woke uid=0' "$LOCAL_LOG" 2>/dev/null; then
        echo "[半程] 假 cred 生效（uid=0），但没能继续：把 timer_last.log 全文发我"
    elif grep -q 'fake cred keyrings' "$LOCAL_LOG" 2>/dev/null; then
        echo "[半程] 假 cred 已写进 task->cred，握手没走完：把 timer_last.log 全文发我"
    elif grep -q 'recs=0' "$LOCAL_LOG" 2>/dev/null; then
        echo "[仍卡在泄漏] 把 timer_last.log 全文发我"
    else
        echo "[待判读] 把 timer_last.log 全文发我"
    fi
    exit 0
    ;;
  shell)
    say "交互式 adb shell（一次性下发命令）"
    adb start-server >/dev/null 2>&1
    save_addr
    [ -n "$ADDR" ] && adb connect "$ADDR" >/dev/null 2>&1
    reconnect || die "adb 连不上：无线调试端口可能变了，重新配对一次再跑"
    echo "    设备端执行：$CMD"
    echo "    退出 root shell 后按 Ctrl-D 结束这次 adb shell。"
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
    adb shell "$D/$BIN" --conf "$CONF" selfcheck 2>&1 | tail -12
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
分两步跑，每一步跑完先 collect 看日志，再决定要不要继续。

第一步（低风险，v19 验证过的同一条路径）：

    adb shell
    /data/local/tmp/timer_vivo22 --conf /data/local/tmp/timer.conf shell

  看到 '#' 就是 uid=0 的 root shell。敲 exit 退出。
  这一步走的是已经在这台平板上成功过的老路径，用来确认
  「平板现在的状态 + 校准 + spray + cred 清零」整条早期链路是好的。
  跑完先 collect：如果这步就崩，说明问题不在假 cred 上。

第二步（满 capability）：

    /data/local/tmp/timer_vivo22 --conf /data/local/tmp/timer.conf kern

  预期 uid=0 / CapEff=0x1ffffffffff / CAP_SYS_MODULE=1。

每一步跑完（不管成功还是崩了）都执行：

    bash go_root22.sh collect

  它会把 timer_last.log 拉回来并打关键行。

  拿到 root 之后收尾：
         $D/$FRZ 15000
  日志：$FLOG
----------------------------------------------------------------

EOF
