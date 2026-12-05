# 第一次真机运行的复盘与下一步

## 一、这三次尝试其实非常成功

日志（`/data/local/tmp/timer_fullshell.log`）证明链路的**每一段都通了**，只有最后一步断了：

| 环节 | 日志证据 | 结论 |
| --- | --- | --- |
| 分配调用点找对了 | `recs=4096`、`slide=0x1128c00000` | ✅ 4096 个 timer 分配被捕获，slide 运行时测出来 |
| UAF 竞态命中 | `free_seen=1 burst hit=1 after 7ms` | ✅ 第一次尝试 15 秒没命中，第二次 7ms 命中 |
| PCP 页面回收 | `pcp reclaim go (slab 9110 -> 5108)` | ✅ order-1 slab 页真的回到了分配器 |
| 写原语生效 | `plant1 write mode=zero target=0xfffffff8873ee373c` | ✅ 8 字节写原语把目标清零成功 |
| 假 cred 写入 | `cred writes landed` | ✅ task->cred 被指到我们构造的页 |
| **子进程回报 uid=0** | `child report missing (n=0)` | ❌ **唯一断点** |

所以问题不在利用链、不在内核原语，在**假 cred 的内容**。

## 二、根因：profile 的 cred 偏移抄错了家族

我们用的 cred 偏移来自社区档案里的 **Pixel 6.1-android14-11** 档（uid@0x4、caps@0x28、
user@0x80）。把社区全部 34 份 profile 按内核家族排开后规律很干净：

| 内核家族 | cred_uid_off | cred_cap_off | cred_user_off | sizeof(cred) |
| --- | --- | --- | --- | --- |
| 6.1.x-android14-11（Pixel） | 0x4 | 0x28 | 0x80 | **0xb0** |
| 6.6 / 6.12 / 6.18 | 0x8 | 0x30 | 0x88 | **0xb8** |
| **我们这台（真机实测）** | ? | ? | ? | **0xb8** |

**真机实测的 `sizeof(struct cred) = 0xb8`**：cred 泄漏那一步成功捕获了 cred 分配，
kmem trace 里 requestsize 就是 0xb8。而同 release 字符串的 Pixel 是 0xb0。

**大小都对不上 → 偏移表整个是另一套，抄 Pixel 的必然错。**

而已验证可用的 **vivo PD2571（6.1.145-android14-11，同厂同家族）** 用的正是：

```
uid = 0x08   euid = 0x18   egid = 0x1c   fsuid = 0x20   fsgid = 0x24
securebits = 0x28
cap_inheritable = 0x2c   cap_permitted = 0x34   cap_effective = 0x3c
cap_bset      = 0x44   cap_ambient  = 0x4c
security = 0x78   user = 0x80   user_ns = 0x88   ucounts = 0x90   group = 0x98
sizeof(cred) = 0xb8
```

和我们抄来的那份逐项都差 4 字节（uid 0x4→0x8、caps 0x28..→0x2c..）。

### 为什么会表现成「子进程不回话」

我们把 FULLCAP（`0x1ffffffffff`）按抄来的偏移写到 `cred+0x28`，而真机上
`cred+0x28` 是 **securebits**，不是 cap_inheritable。于是：

1. securebits 被写成 `0xffffffff` → 置上了 **SECBIT_NOROOT**（以及 NOROOT_LOCKED /
   KEEP_CAPS / NO_SETUID_FIXUP）；
2. 子进程 uid 看着是 0，但**effective capability 被清空**——一个「什么也干不了的 root」；
3. securebits 被 NOROOT_LOCKED 锁死，后面的 setuid/setresgid 再也修不回来；
4. execve 走 `cap_bprm_set_creds()` 时按 NOROOT 规则把 effective 清空，ksud/sh
   的行为就不对了 → 子进程最终 `exit status=0`，但管道里一个字节都没回来。

这一条同时解释了「uid 是 0」和「什么都干不了」两个现象。

## 三、这轮改了什么

### 1. 内置运行时 BTF 解析器（主要修复）

内核自带类型信息 `/sys/kernel/btf/vmlinux`。新加的解析器直接读出
`struct cred` / `struct task_struct` / `struct k_itimer` 的真实成员偏移，
二进制**直接采用内核自己报的值**，profile 再抄错也不会错。

新增 `timer_ipa2453 btf` 模式：打印 BTF 布局、profile 布局，并指出两者是否一致。

### 2. 内置 profile 本身也改正了

内置的兜底偏移从 Pixel 族（uid@0x4/caps@0x28）换成 vivo 已验证族
（uid@0x8/caps@0x2c），与本机实测的 `sizeof(cred)=0xb8` 一致。
BTF 读不到时用的就是这份。

### 3. securebits 单独归零

capability 全部按 BTF 偏移写；securebits 现在被显式写 0，
不再可能把 FULLCAP 落到它头上。

### 4. 布局合理性闸门

`uid < euid < securebits < cap_inheritable` 且五个 capability 词严格递增，
否则直接拒绝继续（宁可不跑，也不要写坏一个 cred 把机器弄挂）。

### 5. k_itimer 成员名修正

6.x 内核里 `struct k_itimer` 的 rb_node 成员叫 **`it`**（不是 `node`），
偏移 0x78。解析器现在两个名字都试。

### 6. 子进程诊断（下次失败也能拿到证据）

* 子进程把自己的 uid / euid / CapInh / CapPrm / CapEff 打进日志；
* 同时写一份 `/data/local/tmp/child_report.bin` 和 `/data/local/tmp/child_status.txt`，
  **即使管道断了也能拿到**；
* 父进程区分「正常退出」和「被信号杀死」——上一次只看到 `exit status=0`，
  现在会明确告诉你是 `killed by signal N` 还是 `exited with code N`。

## 四、明天怎么跑（不需要电脑）

1. 把新包放进平板（zip 附件，或 `termux_get.sh` 走 GitHub）；
2. **先只读自检**：

```bash
cd ~/ipa2453
bash preflight.sh
cat preflight.log
```

3. 自检里关键看这两行：

```
[PASS] cred layout shape                   uid < euid < securebits < cap_inheritable
[PASS] the compiled profile matches BTF          # 最好
[PASS] the compiled profile differs from BTF - the binary uses the BTF values
```

第二行也没关系 —— 二进制会自动切到 BTF 的值。

4. 确认 BTF 本身能读：

```bash
./timer_ipa2453 btf
```

要看到 `[btf] uid=0x8 ... cap=0x2c/0x34/0x3c/0x44/0x4c` 和
`[btf] timer_node_off=0x78`。如果 `/sys/kernel/btf/vmlinux` 读不到，preflight 会明说，
那就退回按 `sizeof(cred)=0xb8` 选族（同样是 vivo 已验证族）。

5. 再提权：

```bash
bash run_root.sh
```

## 五、如果还是失败，把这些发回来

```bash
adb shell cat /data/local/tmp/timer_fullshell.log > ~/exploit.log
adb shell cat /data/local/tmp/child_report.bin | xxd | head
adb shell cat /data/local/tmp/child_status.txt
adb shell cat /data/local/tmp/preflight.log
```

新的日志里会有 `[child] woke uid=... euid=...` 和 `[child] Cap...` 两行，
加上 `child_status.txt`，直接告诉我们假 cred 到底长什么样。
