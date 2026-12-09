#!/system/bin/sh
# 特权任务脚本：由 timer 的特权 worker 以 uid=0 / 满 caps / kernel 域执行
# 目标：把属主 u0_a0、权限 660 的 /sdcard/aaabbww/zhuyehei-start.sh 读出来并原地运行

echo "=== TASK START $(date) ==="
echo "--- identity ---"
id
grep -E '^(Uid|Gid|Cap|Seccomp)' /proc/self/status
cat /proc/self/attr/current 2>/dev/null
getenforce 2>/dev/null

echo "--- target ---"
ls -l /sdcard/aaabbww/zhuyehei-start.sh 2>&1
ls -ld /sdcard/aaabbww 2>&1

SRC=/data/local/tmp/zhuyehei-start.sh
rm -f $SRC

echo "--- copy via FUSE path ---"
cp /sdcard/aaabbww/zhuyehei-start.sh $SRC 2>&1
echo "cp-fuse rc=$?"
if [ ! -s $SRC ]; then
  echo "--- copy via /data/media backing path ---"
  cp /data/media/0/aaabbww/zhuyehei-start.sh $SRC 2>&1
  echo "cp-media rc=$?"
fi
ls -l $SRC 2>&1

if [ -s $SRC ]; then
  echo "--- run ---"
  chmod 755 $SRC 2>&1
  cd /data/local/tmp || exit 9
  timeout 600 sh ./zhuyehei-start.sh 2>&1 | head -200
  echo "run rc=$?"
else
  echo "=== NO FILE ==="
fi

echo "=== TASK END ==="
