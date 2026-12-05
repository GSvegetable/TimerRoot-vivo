#!/data/data/com.termux/files/usr/bin/bash
# 在 Termux 里把本项目的文件抓下来。
#
#   bash termux_get.sh            # 装到 ~/ipa2453/
#
# 三个下载源依次尝试；每个源都带断点续传和重试。
# 二进制会做 sha256 校验 —— 移动网络下经常只下到一半，
# 一个被截断的二进制跑起来会「什么都没发生」，而不是报错。

set -u

say() { printf "\033[1;36m==> %s\033[0m\n" "$*"; }
die() { printf "\033[1;31m[x] %s\033[0m\n" "$*" >&2; exit 1; }

DIR="${1:-$HOME/ipa2453}"
REPO="GSvegetable/TimerRoot-vivo"
BR="main"
BIN_SHA="0ea2f2fd455b5cd89b6df0b1d1926def3e6d4f5431f057f92de2abc5f63f79a1"
FILES="timer_ipa2453 preflight.sh run_root.sh probe.sh on_device.sh make_dirty_conf.sh ipa2453.conf test_credlayout.c timer_ipa2453.c termux_boot.sh btf_layout.py collect.sh NEXT_STEPS.md"

command -v curl >/dev/null 2>&1 || { say "installing curl"; pkg install -y curl >/dev/null 2>&1 || die "pkg install curl 失败"; }
command -v sha256sum >/dev/null 2>&1 || { pkg install -y coreutils >/dev/null 2>&1 || true; }

mkdir -p "$DIR" || die "mkdir failed"
cd "$DIR" || die "cd failed"

get_one() {
  f="$1"
  for u in \
    "https://raw.githubusercontent.com/$REPO/$BR/ipa2453/$f" \
    "https://github.com/$REPO/raw/$BR/ipa2453/$f" \
    "https://cdn.jsdelivr.net/gh/$REPO@$BR/ipa2453/$f"; do
    # -C - 断点续传，--retry-all-errors 连 TLS 断了也重试
    if curl -fL --retry 5 --retry-all-errors --retry-delay 3 --connect-timeout 15 \
            --max-time 600 -C - -o "$f.part" "$u" 2>/dev/null; then
      mv -f "$f.part" "$f"
      return 0
    fi
  done
  rm -f "$f.part"
  return 1
}

have_it() {
  f="$1"
  [ -f "$f" ] || return 1
  if [ "$f" = "timer_ipa2453" ] && command -v sha256sum >/dev/null 2>&1; then
    [ "$(sha256sum "$f" | cut -d" " -f1)" = "$BIN_SHA" ] || return 1
  fi
  return 0
}

say "downloading into $DIR"
FAIL=""
for f in $FILES; do
  if have_it "$f"; then
    say "have $f (already there)"
    continue
  fi
  ok=0
  for round in 1 2 3; do
    if get_one "$f"; then ok=1; break; fi
  done
  if [ "$ok" = 1 ]; then
    say "ok   $f"
  else
    say "FAIL $f"
    FAIL="$FAIL $f"
  fi
done

# ---- checksum gate ----------------------------------------------------
if [ -f timer_ipa2453 ] && command -v sha256sum >/dev/null 2>&1; then
  GOT=$(sha256sum timer_ipa2453 | cut -d" " -f1)
  if [ "$GOT" != "$BIN_SHA" ]; then
    say "sha256 mismatch, retrying"
    rm -f timer_ipa2453
    get_one timer_ipa2453 && GOT=$(sha256sum timer_ipa2453 | cut -d" " -f1)
  fi
  if [ "$GOT" != "$BIN_SHA" ]; then
    die "二进制校验失败（可能是截断的下载）：期望 $BIN_SHA 实际 $GOT"
  fi
  say "binary sha256 ok"
fi

chmod +x timer_ipa2453 ./*.sh 2>/dev/null || true
ls -la

if [ -n "$FAIL" ]; then
  die "这些文件没拿到:$FAIL"
fi
say "全部就绪"
say "下一步: bash termux_boot.sh   # 让 adb 连上本机"
