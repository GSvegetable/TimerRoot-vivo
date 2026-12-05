#!/data/data/com.termux/files/usr/bin/bash
# 无电脑方案第一步：在平板的 Termux 里把 adb 客户端跑起来，并让它连上本机。
#
#   bash termux_boot.sh
#   bash termux_boot.sh <ip:port> <配对码>      # 直接指定，跳过 mDNS 探测
#
# 原理：Android 11+ 的「无线调试」可以让设备给自己配对。系统的 adbd 一直在跑，
# 只是监听在一个随机端口；无线调试打开后这个端口会通过 mDNS 广播出来，而 adb 的
# pair/connect 客户端就在设备本地（Termux 里），所以不需要任何外部设备参与。
#
# 做完这一步，Termux 里就有了一个真正的 adb shell（uid 2000，shell 域），
# 和电脑上的 adb 完全等价 —— 后面 preflight.sh / run_root.sh 可以原样跑。

set -u

say() { printf "\033[1;36m==> %s\033[0m\n" "$*"; }
die() { printf "\033[1;31m[x] %s\033[0m\n" "$*" >&2; exit 1; }

command -v pkg >/dev/null 2>&1 || die "这个脚本要在 Termux 里跑"
if ! command -v adb >/dev/null 2>&1; then
  say "installing android-tools (adb + fastboot)"
  pkg install -y android-tools >/dev/null 2>&1 || die "pkg install android-tools 失败"
fi
adb version 2>/dev/null | head -1

say "starting the adb server"
adb start-server >/dev/null 2>&1 || true

# ---- discover the pairing service ------------------------------------
PAIR_IPPORT="${1:-}"
CODE="${2:-}"

if [ -z "$PAIR_IPPORT" ]; then
  say "looking for the wireless debugging pairing service (mDNS)"
  for i in 1 2 3 4 5 6 7 8 9 10; do
    PAIR_IPPORT=$(adb mdns services 2>/dev/null | grep -i "_adb-tls-pairing._tcp" | head -1 | sed "s/.* //")
    [ -n "$PAIR_IPPORT" ] && break
    say "nothing advertised yet - turn wireless debugging ON and keep the pairing dialog open (retry $i/10)"
    sleep 3
  done
fi
[ -n "$PAIR_IPPORT" ] || die "找不到配对服务：确认『开发者选项 → 无线调试』已打开，并且『使用配对码配对设备』的对话框正在显示"

say "pairing with $PAIR_IPPORT"
if [ -n "$CODE" ]; then
  adb pair "$PAIR_IPPORT" "$CODE" || die "pair failed"
else
  say "现在输入系统对话框里显示的 6 位配对码"
  adb pair "$PAIR_IPPORT" || die "pair failed"
fi

# ---- connect ---------------------------------------------------------
say "connecting"
CONN_IPPORT=""
for i in 1 2 3 4 5 6 7 8 9 10; do
  CONN_IPPORT=$(adb mdns services 2>/dev/null | grep -i "_adb-tls-connect._tcp" | head -1 | sed "s/.* //")
  [ -n "$CONN_IPPORT" ] || CONN_IPPORT="$PAIR_IPPORT"
  if adb connect "$CONN_IPPORT" >/dev/null 2>&1; then break; fi
  sleep 2
done
adb devices
adb shell id || die "adb shell 失败"

say "done - 这台平板现在有一个真正的 adb shell 了"
say "下一步: bash preflight.sh   # 只读自检，30 秒"
say "      bash run_root.sh     # 正式提权"
