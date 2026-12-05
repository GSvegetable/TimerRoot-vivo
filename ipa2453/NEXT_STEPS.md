# 第一次真机运行的复盘与下一步

> **当前状态（2026-12-06 第二次运行后）：先取证，别再跑利用。**
> v4 的日志已经把范围缩到只剩两个未知量，而这两个未知量用一条**只读**命令就能拿到，
> 不需要再重启一次机器。下面是完整的复盘。

## 一、v4 这次运行，链路的每一段都通了

日志（`/data/local/tmp/timer_fullshell.log`）：

```
[+] plant1 write mode=zero target=0xfffffff8923b045a8     <- fake_uid 归零
[+] stage fake_euid attempt=1/3
[+] plant1 write mode=zero target=0xfffffff8923b045b8     <- fake_euid 归零
[+] cred writes landed, waking child
[!] child report missing (n=0)
[+] child exited with code 0
[+] success condition met: all exploit plants were reclaimed
[!] root child did not reach uid 0; skipping KernelSU handoff ...
```

| 事实 | 依据 |
| --- | --- |
| 写原语正常 | 三次 plant 全部报告成功；两次归零 plant 的目标相差 0x10，正是 uid@0x8 / euid@0x18 的间距 |
| cred 偏移已换成 vivo 族 | 内置 profile 现在是 uid@0x8、caps 0x2c..0x4c、securebits@0x28；BTF 读不到时用的就是它 |
| **这次不需要重启** | 日志明写 `all exploit plants were reclaimed` —— 内核里没有 stale node。上一次重启完全是 `run_root.sh` 无条件重启造成的，**已修** |
| 子进程没留下任何痕迹 | 管道报告读不到，`child_report.bin` 和 `child_status.txt` **两个文件都不存在** |
| BTF 读不到 | `/sys/kernel/btf/vmlinux unreadable - the compiled profile is used` |

## 二、还剩两个未知量，都必须拿原始文件

上一张截图是 `tail -25`，**恰好把最关键的几行切掉了**：

* `[child] woke uid=… euid=…` —— 子进程醒来时看到的身份；
* `[child] Uid: / CapEff: / CapBnd: …` —— 它到底有没有 capability；
* `[childdiag] write_report=… errno=…` —— 报告到底写没写进去；
* `[+] SELinux permissive set; getenforce=…` —— permissive 那一步有没有生效；
* `[btf] …` / `[profile] …` —— 实际用的到底是哪套偏移。

**BTF 读不到**也要分清是「内核里没有」还是「shell 域没权限读」——两种情况的下一步完全不同。
（顺带一提：`/proc/kallsyms` 里本来就有 `struct cred` 的偏移信息可以交叉验证。）

## 三、下一步：只读取证，不跑利用

```bash
sh /data/local/tmp/collect.sh        # 平板 Termux 里或 adb shell 都行
adb pull /data/local/tmp/collect.txt
```

`run_root.sh` 在判定为 miss 时会自动跑一遍 `collect.sh`，并把关键行直接打在终端上。

`collect.sh` **只读**：它把完整 exploit 日志、`child_report.bin`、`child_status.txt`、
`preflight.log`、BTF 可读性探测、slabinfo、getenforce 全收进一个
`/data/local/tmp/collect.txt`，不会写任何内核对象，不会重启。

拿到这个文件之前，**不要再跑一次利用** —— 每次跑都要重启，收益远小于成本。

## 四、第一次真机运行的复盘（v3 → v4 的根因）

### 这三次尝试其实非常成功

| 环节 | 日志证据 | 结论 |
| --- | --- | --- |
| 分配调用点找对了 | `recs=4096`、`slide=0x1128c00000` | ✅ 4096 个 timer 分配被捕获 |
| UAF 竞态命中 | `free_seen=1 burst hit=1 after 7ms` | ✅ |
| PCP 页面回收 | `pcp reclaim go (slab 9110 -> 5108)` | ✅ order-1 slab 页回到了分配器 |
| 写原语生效 | `plant1 write mode=zero target=0xfffffff8873ee373c` | ✅ 8 字节写原语把目标清零成功 |
| 假 cred 写入 | `cred writes landed` | ✅ task->cred 被指到我们构造的页 |
| **子进程回报 uid=0** | `child report missing (n=0)` | ❌ **唯一断点** |

### 根因：profile 的 cred 偏移抄错了家族

我们用的 cred 偏移来自社区档案里的 **Pixel 6.1.172-android14-11** 档（uid@0x4、caps@0x28）。
把社区全部 34 份 profile 按内核家族排开后规律很干净：

| 内核家族 | cred_uid_off | cred_cap_off | sizeof(cred) |
| --- | --- | --- | --- |
| 6.1.x-android14-11（Pixel） | 0x4 | 0x28 | **0xb0** |
| 6.6 / 6.12 / 6.18 | 0x8 | 0x30 | **0xb8** |
| **我们这台（真机实测）** | ? | ? | **0xb8** |

真机 trace 实测 `sizeof(struct cred) = 0xb8`；而已验证可用的 **vivo PD2571（6.1.145-android14-11，
同厂同家族）** 用的正是 `uid=0x8`、`securebits=0x28`、`caps=0x2c/0x34/0x3c/0x44/0x4c`。

差的这 4 字节会把 FULLCAP 直接写到 **securebits** 上 → 置上 `SECBIT_NOROOT` →
子进程「uid 是 0，但一个 capability 都没有」，而且 securebits 被 NOROOT_LOCKED 锁死，
后面的 setuid/setresgid 再也修不回来。

### v4 为此做的改动

1. **运行时 BTF 解析**：所有偏移以运行中的内核为准（`/sys/kernel/btf/vmlinux`）；
2. **内置 profile 本身也改成 vivo 族**，BTF 读不到时按实测 `sizeof(cred)=0xb8` 选族；
3. **securebits 单独归零**；
4. **布局合理性闸门**：`uid < euid < securebits < cap_inheritable` 且五个 cap 词严格递增，
   否则拒绝跑；
5. `struct k_itimer` 的 rb_node 成员名修正为 `it`（不是 `node`）；
6. 子进程诊断：报告落文件、Uid/Cap 落文件、父进程区分「正常退出」与「被信号杀死」；
7. `run_root.sh`：**内核干净时不再重启**（v4 那次本来就不用重启）。

离线自检 26 项断言全绿；同源 x86 构建在沙箱真实 BTF 上回归通过。
