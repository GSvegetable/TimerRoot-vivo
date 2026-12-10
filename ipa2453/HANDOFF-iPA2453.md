# iPA2453 (vivo iQOO Pad 2) timer root —— 交接说明

更新时间：2026-12-11。仓库：GSvegetable/TimerRoot-vivo（main 分支）。

## 0. 一句话现状

timer 写原语（rb_erase 往任意内核地址写 8 字节）已经跑通、fake cred 也能构造出来；
**唯一没解决的是"plant 之后子进程在唤醒瞬间静默退出(0)"**，以及**目标脚本在设备上
当前找不到**。v36 已经把现场自动打进日志，下一步跑一次 v36 就能定位。

## 1. 目标

拿到 uid=0 + 满 capability + kernel SELinux 域 的 root，用来读并运行
/sdcard/aaabbww/zhuyehei-start.sh（属主 u0_a0，模式 660，FUSE 后端在
/data/media/0/aaabbww/...）。该文件在最近一次实测中**已不在 /sdcard/aaabbww 下**，
接手后第一件事请确认文件在哪（见第 9 节）。

## 2. 设备与固件

* vivo iQOO Pad 2 标准版，iPA2453 / DPD2345
* 骁龙 8s Gen 3，Android 16 (SDK 36)
* kernel：6.1.172-android14-11-maybe-dirty（uname -r 就是这个）
* 固件：DPD2345_A_16.2.11.5.W10  ← **严禁升级到 16.2.12.1**，只有这一台机器，没有备机
* 页大小 4096，timer slab 几何 order=1 / 0x2000（slabinfo 实测 obj=264 per=31）
* KASLR slide 实测 0x18a2000000（运行时算，不要硬编码）
* 直映区（linear map）起点实测投票值 0xffffff7f80000000，上界 0xffffffc000000000

## 3. 仓库清单（ipa2453/）

| 文件 | md5 | 状态 |
|---|---|---|
| timer_vivo31 | b08083d7928b82c57d4c2fc2d9b16ced | 历史 |
| timer_vivo32 | e2992a3db78c122ada2d884308e73177 | 历史（修 system() 致命 bug） |
| timer_vivo33 | 04c40db96ee911b80c0d48b403ef65f6 | 历史（修报告顺序） |
| timer_vivo34 | 70d91641f8be56df3263779b729c5ea7 | 历史（脚本内嵌二进制） |
| timer_vivo35 | ed5b9765bdb720c3617ac98236a4e40b | **已实测**，能跑通到 leak 阶段 |
| timer_vivo36 | e4e93c8e3a240e905f61b8b0a1a45ccc | **未实测**，只加了失败时 dump 日志尾部；conf 改成 task_size=0x1500 |
| timer_vivo35.c / timer_vivo36.c | a5a461e5... / de4da879... | 对应源码 |
| timer.conf / timer36.conf | 2a3a6eccd65c9e8fd07179f14d049ff4 | **task_size=0x1500**（本机实测值） |
| user_task.sh | 6a9393eca0732668a410a62e98acc409 | 独立脚本副本（v34 起已内嵌进二进制） |
| V31..V36-iPA2453.md | - | 每个版本的改动说明 |

p7a/ 是另一个机型（Samsung）的 profile，不要和本机混用。
CDN 取文件用：
https://cdn.jsdelivr.net/gh/GSvegetable/TimerRoot-vivo@main/ipa2453/<文件名>

## 4. 已经用反汇编钉死的内核事实（别再重复推导）

工作区的 vmlinux.elf（BASE=0xffffffc008000000）+ boot.img 导出的 BTF，
工具：/workspace/tools/kdis.py、/workspace/tools/dis_tail.py、/workspace/tools/btf.py。

* dup_task_struct @0xffffffc0080ada30
  - kmem_cache_alloc_node 调用点返回地址 = **0xffffffc0080ada88**（low21 = 0xada88）
  - **注意**：这份 elf 来自另一个 build，它的 fork_init 里 sizeof(task_struct)=0x1110；
    **本机实测是 0x1500**（BTF 的值对，elf 的值不对）
* fork_init @0xffffffc009dad4c0：kmem_cache_create("task_struct", <size>, 0x40,
  SLAB_HWCACHE_ALIGN|SLAB_PANIC|SLAB_ACCOUNT, NULL)
* task_struct：real_cred@**0x830**，cred@**0x838**（从 commit_creds/copy_creds 的
  指令读出来的，BTF 也一致，**这两个偏移是对的**）
* commit_creds @0xffffffc0080e9bac 带 BUG_ON(task->cred != task->real_cred)
  → 只改 task->cred 时，子进程**不能**调用 setuid/setresgid（会 panic 重启）
* copy_creds @0xffffffc0080e9a2c：str x20,[x19,#0x830] + str x20,[x19,#0x838]
  → fork 出来的 worker cred==real_cred，worker 里 setuid 是安全的
* exit_creds @0xffffffc0080e9250：分别 put 两本 cred，没有 cred!=real_cred 断言
* struct cred（6.1，cap 是 u64）：usage@0 uid@4 gid@8 suid@c sgid@10 euid@14
  egid@18 fsuid@1c fsgid@20 securebits@24 cap_inh@0x28 prm@0x30 eff@0x38
  bset@0x40 ambient@0x48 jit@0x50 session@0x58 process@0x60 thread@0x68
  req_key_auth@0x70 security@0x78 user@0x80 user_ns@0x88 ucounts@0x90
  group_info@0x98，sizeof 0xb0；cred 分配记录 req=0xb8 alloc=0xc0
* **/proc/<pid>/status 读的是 real_cred（0x830），不是 cred（0x838）**
  → 只换 task->cred 时 /proc 永远显示旧 uid，**不能据此判断 plant 失败**
  （同行的 V28 就是在这里误判的）
* SELinux：SID 在 blob+0x1c；selinux_cred_prepare @0xffffffc00868ef6c 把
  old blob 的 cred part（blob[0x18..0x30)）原样拷进新 blob → fork 后继承 sid=1；
  selinux_bprm_creds_for_exec @0xffffffc00868b040 只按 4 字节粒度读 blob，
  blob[0x20]==0 会走 security_transition_sid 重算 SID → **blob 必须写满 64 字节**
* 永远不要写 selinux_state 的 0（会把 initialized 清掉 → zygote 崩 → 整机重启）

## 5. 写原语的精确语义（最关键的一条约束）

rb_erase @0xffffffc0090b5000，反汇编确认原语是：

    *(node->rb_left) = node->parent_color

即 payload 里 node+0x00 = **要写的值**，node+0x10 = **目标地址**。
两个后果：

1. 目标地址任意，可以是任何内核地址。
2. **要写的值只能是 0..3 或者一个可读的有效内核指针**：
   - V&~3 == 0 时内核走"无父"分支（安全，但会把目标写进 victim 的 timer 树根）；
   - 否则内核会读 *(V+0x10)，V 必须是能读的内核地址。
   → **像"满 capability 0x1ffffffffff"这种非指针值根本写不进去**，
     这就是为什么能力集只能靠"spray 出来的 fake cred"带，不能靠写。
3. 副作用：rb_erase 还会把目标地址写到 node+0x20（在 fake cred 模式下就是
   fake+8），随后 posix_cpu_timers_exit 把 node+0x20 清零 → 那块内存最终是 0。
   写 uid/euid 时正好利用这一点（gid/suid 被清零）。
4. 绝对不要 kill 被 park 的父进程：它一死内核就 panic → 平板重启。

## 6. 失败史（省得重走）

* v32 之前：worker 用 system()，musl 的 system() exec 的是 /bin/sh，Android 没有
  /bin/sh → 脚本一次都没跑过。已改 fork+execve("/system/bin/sh")。
* v33/v34：报告先发、换 cred 后不碰文件系统、pty 非阻塞抽水、waitid 打
  si_code、子进程死了换新的 —— 都做了。
* v33 实测：plant 成功打印了 fake cred A 和目标地址，但**子进程在唤醒后
  一行日志都没有，exit(0)**；父进程读到报告管道 EOF（n=0）。
  日志里 code=1 是 **CLD_EXITED**（自己退出），2 才是 CLD_KILLED，
  v33/v34 的文案写反了（已在 v35 修正）。
* v35 实测：conf 里 task_size=0x1110 是错的（那是另一个 build 的值），
  扫描器一条都没匹配上；但它把现场打印出来了 → 本机 task_struct 是 **0x1500**，
  调用点 0xffffffd8aa0ada88 与静态地址+slide 完全对上。
* 同行（YuKongA/CVE-2026-98260 timer/timer.c）到 v30 仍没成功，其产物在
  本仓库 p7a/ 目录的 ipa2453 子目录；值得读他们的 V26/V27/V28 文档
  （V26 点名"换 cred 后 child_note 的 open/readlink/fsync 要过 SELinux"，
   V27 判定子进程与父进程同刻停是内核 panic，V28 结论是"假 cred 写偏 0x838
  字节 → 污染内核内存 → kswapd panic"）。

## 7. 当前唯一阻塞点

plant 之后，子进程在"收到唤醒 → 发报告"之间静默 exit(0)：

    [+] cred writes landed, waking child
    [!] child report missing (n=0)
    [!] child is gone: code=1 status=0

排查过并排除的：
commit_creds 的 BUG_ON（没重启）、SELinux blob 布局（已写满 64 字节）、
/proc 读 real_cred 造成的误判、report 管道/顺序问题。

**还没排除的**：写进 task->cred 的那个 fake cred 指针指向的页是否有效、
fake cred 的内容（usage=3 / uid=0 / 满 caps / security blob 指针）、
子进程被 vivo 的 anti-root 模块干掉（但那会是 SIGKILL=code 2）。

## 8. 下一步建议（按性价比排序）

1. **跑一次 v36**（conf 用 timer36.conf，task_size=0x1500）。失败时它会自动把
   /data/local/tmp/timer_last.log 的尾部 40 行打到终端。子进程有断点日志：
   "[child] woke, reading uid" 和 "[child] uid=%d euid=%d"。
   - 有第一行没第二行 → 死在 getuid()，即 fake cred 的地址/内容有问题，
     重点查 spray 页是否被 pin（g_fake_pinned 逻辑）、c[0]=3/uid=0 是否写对。
   - 两行都有且 uid=0 → plant 生效，问题在报告/握手段（重点看父进程读到的
     字节数 n 和子进程 fd 4 是否被关掉）。
2. **把 task->real_cred 也写成同一个 fake cred**（两次 plant，偏移 0x830 与 0x838）：
   好处是 cred==real_cred → 子进程可以安全 setuid(0) → 内核按 root 规则给满
   capability，SELinux blob 也按 fork 语义继承（sid=1 仍是 kernel 域），
   而且 /proc/<pid>/status 会直接显示 Uid: 0（终于有验证通道）。
   风险：第二次 plant 会重新 spray 同一页（代码里已有 copy_back 机制把 fake
   cred 拷回去），而且 rb_next 可能走进 fake cred 改掉 uid 字。
   **做这一步务必一次只改一处，出问题立刻能定位。**
3. **确认目标脚本还在不在设备上**（见第 9 节）。如果已经不在，root 的意义要重新评估。
4. 备选：把 fake cred 换成"直接改子进程自己那份真实 cred"（即 task->cred 和
   task->real_cred 都指向 R，然后写 R+4=0 / R+0x14=0 / R+0x28..0x48=满caps）。
   注意：写进去的**值**只能是 0..3 或有效指针，cap 掩码写不进去 → 这条路只能
   改 uid/euid，满 caps 仍然只能靠 fake cred 那一套。别在这上面浪费时间。

## 9. 命令

跑（每次跑之前先 adb reboot 清残留）：

    adb reboot && sleep 45
    adb shell svc power stayon true
    adb push timer_vivo36 /data/local/tmp/timer_vivo36
    adb push timer36.conf /data/local/tmp/timer.conf
    adb shell chmod 755 /data/local/tmp/timer_vivo36
    adb shell /data/local/tmp/timer_vivo36 --conf /data/local/tmp/timer.conf fake 2>&1 | tee ~/v36.log

取证（要**日志文件**，不是终端）：

    adb shell cat /data/local/tmp/timer_last.log | tail -80
    adb shell cat /data/local/tmp/timer_last.log | grep -E '^\[task\]|\[child\]|child report|logtail'
    adb shell cat /data/local/tmp/task.log | tail -40

目标脚本在哪：

    adb shell 'ls -la /sdcard/ | head -20'
    adb shell 'ls -la /data/media/0/ | head -20'
    adb shell 'find /data/media/0 -name "zhuyehei-start.sh" 2>/dev/null'

## 10. 陷阱清单

* **不要升级 16.2.12.1**，只有这一台平板，升级了 profile 全废。
* **不要 kill 被 park 的父进程**（它持着 fake cred 页），回收它会内核 panic → 重启。
* jsDelivr **按路径缓存**：改内容必须换新文件名发布，并让用户核对 md5。
* 沙箱里：/tmp 和 /opt 会被清理，zig 必须用
  /workspace/pylibs13/ziglang/zig + ZIG_LIB_DIR=/workspace/pylibs13/ziglang/lib，
  缓存放 /workspace/zigcache、/workspace/ziglocal；
  raw.githubusercontent 直连不通，jsDelivr 在**用户设备上**可用；
  capstone 在 /workspace/pylibs（PYTHONPATH=/workspace/pylibs）；
  沙箱没有 qemu-aarch64，编译产物没法本地自检。
* 上传用 Contents API：/workspace/tools/up2.sh <文件> <仓库路径>，
  回验用 Accept: application/vnd.github.raw 下载后比对 md5。
* GITHUB_PAT 只从 secret env 引用，不要写进任何文件。

## 11. 工具备忘

    反汇编: PYTHONPATH=/workspace/pylibs python3 /workspace/tools/kdis.py <符号>
    区间反汇编: PYTHONPATH=/workspace/pylibs python3 /workspace/tools/dis_tail.py <地址> <长度>
    BTF: python3 /workspace/tools/audit_btf.py / audit_btf2.py
    编译: ZIG_LIB_DIR=/workspace/pylibs13/ziglang/lib ZIG_GLOBAL_CACHE_DIR=/workspace/zigcache
          ZIG_LOCAL_CACHE_DIR=/workspace/ziglocal /workspace/pylibs13/ziglang/zig cc
          -target aarch64-linux-musl -static -O2 -pthread timer_vivo36.c -o timer_vivo36

工作区：/workspace/output/dpd2345/（源码、conf、各版本二进制、文档）
         /workspace/peer/（同行 YuKongA 的 V12..V29 文档与 timer_vivo29.c）
         /workspace/tools/（反汇编、审计、上传脚本）
