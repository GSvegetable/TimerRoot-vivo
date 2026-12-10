#!/system/bin/sh
# 特权任务脚本：由 timer 的特权 worker 以 uid=0 / 满 caps / kernel 域执行
# 目标：把属主 u0_a0、权限 660 的 /sdcard/aaabbww/zhuyehei-start.sh 读出来并原地运行

echo "=== TASK START $(date) ==="
echo "--- identity ---"
id
grep -E '^(Uid|Gid|Cap|Seccomp|NoNewPrivs)' /proc/self/status
cat /proc/self/attr/current 2>/dev/null
getenforce 2>/dev/null

echo "--- target ---"
ls -l /sdcard/aaabbww/zhuyehei-start.sh 2>&1
ls -ld /sdcard/aaabbww 2>&1

SRC=/data/local/tmp/zhuyehei-start.sh
LOG=/data/local/tmp/task.log
rm -f $SRC $LOG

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
  # toybox may not ship "timeout"; fall back to a plain run.
  # No "head" in the pipeline: closing the pipe early would SIGPIPE the
  # script and kill it halfway through.
  if command -v timeout >/dev/null 2>&1; then
    timeout 1800 sh ./zhuyehei-start.sh 2>&1 | tee $LOG
  else
    sh ./zhuyehei-start.sh 2>&1 | tee $LOG
  fi
  echo "run rc=$?"
  echo "--- log tail ---"
  tail -60 $LOG 2>&1
  echo "--- full log: $LOG ---"
else
  echo "=== NO FILE ==="
fi

echo "=== TASK END ==="
