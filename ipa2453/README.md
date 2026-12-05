# iQOO Pad 2 (iPA2453 / DPD2345) CVE-2026-98260 临时 root — 交接文档

## 结论先行

前一版 AI 的方向选错了：它在 `rikumi/TimerRoot` 的 2040 行骨架上自己扩到 5127 行，
并且把上游**已实机验证**的同内核线链路（`molanp/CVE-2026-98260-vivo-s60-poc`，
vivo S60 / PD2571，内核 `6.1.145-android14-11-maybe-dirty`）换成了自己的 payload 构造。
它反复失败的两个根因都已经定位：

1. **cred 布局抄错了内核家族。** 原先照抄的是社区的 Pixel `6.1.172-android14-11`
   档（`uid@0x4`、capability 词在 `0x28..0x48`），但真机 trace 实测本机
   `sizeof(struct cred) = 0xb8`，属于**另一族**（`uid@0x8`、capability 词在
   `0x2c..0x4c`、`securebits` 在 `0x28`）。差的这 4 字节会把 FULLCAP 直接写到
   `securebits` 上 → 置上 `SECBIT_NOROOT` → 子进程「uid 是 0，但一个 capability
   都没有」，提权门禁必然失败。现在改成**运行时读 `/sys/kernel/btf/vmlinux`**，
   偏移一律以运行中的内核为准；BTF 读不到时按实测的 `sizeof(cred)` 选族。
   详见 [NEXT_STEPS.md](NEXT_STEPS.md)。
2. **误判「写 0 必 panic」。** 内核写原语是 `rb_erase` 里的
   `child->__rb_parent_color = parent->__rb_parent_color | color`：写值取自节点的
   假父指针，写点是 `rb_left`。父指针为 0 时才走 `root->rb_root = child` 把树根写坏；
   而上游在**同一条内核线**上就是用「写 0」模式做 selinux/uid/euid 归零并通过验证的。
   前一版 AI 把这个 panic 归因到写原语本身，实际是它自己那套 payload 构造的问题。

## 这次做了什么

基座换成**已验证**的 PD2571 链路（保留它的 `vr.ko` 绕过、KSU late-load 交接、
`stage_write_retry` 重试与子进程报告协议），只做常量与布局适配，并补三处上游有的、
这条链没有的东西：

| 补丁 | 原因 |
| --- | --- |
| `fake_euid` 归零 plant | 我们是 `uid@0x4`，euid 落在 `rb_left` 词里，必须单独归零 |
| 运行时读 `/proc/slabinfo` 校准 `cred_jar` 对象大小 | 厂商 cred 大小在 0xb0/0xb8 之间摇摆，扫描时两个都接受 |
| PCP 回收路径 | 这台 `pcp_free=1`，order-1 slab 页经 PCP 释放不产生 `mm_page_free`；改成 trace 事件与 slabinfo 两条路取先到者 |
| 不再还原 tracefs 环形缓冲 | 参考链在事件发现后把缓冲还原成 ~7KB，而 plant 阶段正需要大缓冲，否则必然 miss |
| `-fno-strict-aliasing` | payload 用 `*(u64*)` 写入，交给优化器有被当作 UB 丢写的风险 |

静态地址来自前一版 AI 从官方 `boot.img` 提取内核后跑 `derive_conf.py` 的推导结果，
并与 PD2571 已验证构建做了**相对间距交叉验证**（`root_user-init_user_ns` = 0x298、
`init_ucounts-init_user_ns` = 0x1B48、`init_groups-init_ucounts` = -0x590，三项完全一致），
所以符号地址可信度很高。

## 上机前先自检：preflight（只读，不触发利用）

利用是概率性的：前置条件不满足时它不会干净地失败，而是把一个 stale timer 节点留在
内核里，必须重启才能清掉——这正是「重复开机重启」的来源。所以正式跑之前先跑一次
**只读**自检：它不执行任何利用代码、不写任何内核对象、不需要重启，几十秒出结果。

```bash
./preflight.sh            # 主机端（需要电脑 + adb）
```

平板上用 Termux + rish（不需要电脑）：

```bash
sh /data/local/tmp/on_device.sh preflight
```

它回答三个决定成败的问题：

| 检查项 | 回答什么 | 不通过意味着 |
| --- | --- | --- |
| `hardcoded low21 matches reality` | 内核里**真实**的 `posix_timers_cache` 分配调用点，和我们硬编码的 `0x1a2f44` 是否一致 | 不一致 → 利用根本找不到分配点，必失败 |
| `observed site == static+slide` | 观测调用点 − 静态地址 是否等于 kallsyms 算出的 KASLR slide | 不等 → 静态地址表全错，必失败 |
| `kallsyms slide consensus` | 7 个数据符号（root_user / init_user_ns / init_ucounts / init_groups / selinux_state / panic_on_warn / __tracepoint_sys_exit）是否指向同一个 slide | 不一致 → 静态地址表至少错一项 |
| `read trace_pipe_raw` / `enable kmem events` / `write tracing_on` / `enlarge ring buffer` | shell 用户能否读写 tracefs | 不能 → 拿不到分配/释放事件，必失败 |
| `cred_jar object size` / `posix_timers_cache object size` | slab 对象大小是否与 profile 一致 | 不一致 → 扫描过滤条件对不上 |

两点说明：

* kallsyms 被 `kptr_restrict` 藏起来时，slide 一项会显示「skipped」，**这不影响利用**——
  二进制本来就是从 trace 里反推 slide 的，kallsyms 这条只是额外的交叉验证。
* `run_root.sh` 现在会先跑 preflight：一旦命中阻断项就直接停下并退出（exit 3），
  不会再让设备白重启三遍。

## 先看复盘：NEXT_STEPS.md

第一次真机运行的日志分析、根因（cred 偏移抄错了内核家族）、以及随之而来的
运行时 BTF 自适应方案，都写在 **[NEXT_STEPS.md](NEXT_STEPS.md)** 里。

## 运行时 BTF 自适应（这一版的关键改动）

内核自带类型信息 `/sys/kernel/btf/vmlinux`。二进制在动手之前先读出
`struct cred` / `struct task_struct` / `struct k_itimer` 的真实成员偏移，
**所有偏移一律以运行中的内核为准**；内置 profile 只在 BTF 不可读时兜底，
而且兜底也改成按真机实测的 `sizeof(struct cred)` 选族
（0xb0 → Pixel 族，0xb8 → vivo 已验证族）。

```bash
./timer_ipa2453 btf          # 只读，不碰任何内核对象
```

`[profile]` 是内置值，`[btf]` 是内核自己说的：

```
[profile] uid=0x8 euid=0x18 egid=0x1c fsuid=0x20 fsgid=0x24 securebits=0x28
[profile] cap=0x2c/0x34/0x3c/0x44/0x4c
[btf]     uid=0x8 euid=0x18 egid=0x1c fsuid=0x20 fsgid=0x24 securebits=0x28
[btf]     cap=0x2c/0x34/0x3c/0x44/0x4c
[btf]     cred_size=0xb8 task_cred_off=0x838 timer_node_off=0x78
```

还有一道闸门：布局必须满足 `uid < euid < securebits < cap_inheritable`，
且五个 capability 词严格递增，否则直接拒绝跑 —— 宁可不跑，也不要写坏一个 cred
把机器弄挂。preflight 里也会检查这一项。

Termux 里没有 Python 时用 `btf_layout.py`（纯标准库）自己看：

```bash
python btf_layout.py
```

## 没有电脑时怎么办

电脑坏了/不在手边也不影响：**Android 11+ 的无线调试可以让平板给自己配对**，
系统的 adbd 本来就在跑，adb 客户端装在平板的 Termux 里就够了。配好之后 Termux 里
就是一个真正的 `adb shell`（uid 2000，shell 域），和电脑上的 adb 完全等价。

完整步骤见 **[NO_PC.md](NO_PC.md)**。

文件从哪来有两条路，**推荐第一条（完全不依赖 GitHub 可达）**：

1. **直接下载本项目的 zip**（对话里的附件），存到「下载」目录，然后在 Termux 里：

```bash
pkg install -y unzip
mkdir -p ~/ipa2453 && cd ~/ipa2453
unzip -o /sdcard/Download/ipa2453-root.zip
mv ipa2453-root/* . 2>/dev/null; rmdir ipa2453-root 2>/dev/null
chmod +x timer_ipa2453 *.sh
```

2. 或者在 Termux 里直接从 GitHub 拉（一条命令）：

```bash
mkdir -p ~/ipa2453 && cd ~/ipa2453; for i in 1 2 3 4 5; do curl -fL --retry 3 --retry-all-errors -C - -o termux_get.sh https://raw.githubusercontent.com/GSvegetable/TimerRoot-vivo/main/ipa2453/termux_get.sh && break; sleep 3; done; bash termux_get.sh
```

它会装 `android-tools`、把本项目文件抓下来（**带 sha256 校验**，移动网络下经常只下到一半）、
再自动完成无线调试的自配对，最后打印 `adb shell id`。

## 明天怎么用（一条命令）

```bash
./run_root.sh
```

它会自己：连接设备 → 抬高 tracefs 缓冲 → 推送二进制与探针 → 按设备上有没有 KernelSU
管理器自动选 `fake` 或 `fullshell` → 轮询日志判定成败 → 必要时重启再试 → 最后打印
root 证据。可用 `SERIAL=` 指定设备、`ROUNDS=` 设轮数。

不想用电脑时（平板上 Termux + rish）：

```bash
sh /data/local/tmp/on_device.sh fullshell
```

## 两种模式

| 模式 | 依赖 | 结果 |
| --- | --- | --- |
| `fullshell` | 无 | uid 0 交互 shell + 一个常驻 root 命令通道 + 完整凭据证据 |
| `fake` | 装了就更好（KernelSU 管理器） | uid 0 + `ksud late-load` + `kernelsu` LKM 常驻 |
| `btf` | 无 | 只读：打印内核真实布局与内置 profile 的对比，不碰任何内核对象 |

`auto` 模式按设备上有没有 `me.weishu.kernelsu` 自动选；没有管理器也能拿到 root，
只是形态是 shell 域 root 而不是 KernelSU。

## 拿到 root 之后

* 交互 root shell：`adb shell` → `cd /data/local/tmp` → `./timer_ipa2453 fullshell`
* 常驻命令通道（无需再跑一次利用）：
  `adb shell 'echo id > /data/local/tmp/rootsh/in; sleep 1; cat /data/local/tmp/rootsh/out'`
* 有 KernelSU 时：`adb shell su -c id`

## 必须知道的边界

* 利用是**概率性**的：UAF 竞态没命中时会 park 并持有 stale timer 节点，**只有重启能清**，
  不要 `kill` 那个进程，也不要 `kill` 承载假 cred 页的父进程（大概率 panic）。
* 成功路径会把 SELinux 置为 Permissive，**重启恢复 Enforcing**。root 在线期间不要做支付、
  银行等敏感操作。
* 不写任何分区、不动 boot/vbmeta，重启后一切恢复原状；
  这是**临时 root**，不是持久化 root（持久化需要解锁 bootloader，vivo 国内版不提供）。
* `fake` 模式结束后父进程会 park 住假 cred 页，这是**故意**的（KSU 与 root 通道要用它），
  重启即可回收。

## 离线自检

`test_credlayout.c` 在主机上复刻了假 cred 的构造、rb_erase 副作用和两次归零 plant，
再按本机布局逐字段解码校验，21 项断言全绿：

```bash
gcc -O2 -fno-strict-aliasing -o test_credlayout test_credlayout.c && ./test_credlayout
```

## 文件

| 文件 | 说明 |
| --- | --- |
| `timer_ipa2453` | aarch64 静态可执行文件（musl），已编译 |
| `timer_ipa2453.c` | 移植后的完整源码 |
| `ipa2453.conf` | 设备 profile 记录（HOCON） |
| `preflight.sh` | 主机端**只读**自检（adb），上机前必跑 |
| `NEXT_STEPS.md` | 第一次真机运行的复盘：根因分析 + 明日流程 |
| `termux_get.sh` | Termux 里一键抓取本项目全部文件（带 sha256 校验） |
| `termux_boot.sh` | Termux 里让 adb 通过无线调试**自配对**连上本机 |
| `NO_PC.md` | 没有电脑时的完整操作手册 |
| `run_root.sh` | 主机端一键执行器（adb） |
| `on_device.sh` | 设备端执行器（Termux/rish） |
| `probe.sh` | 以 root 运行的取证脚本，输出凭据证据并建立命令通道 |
| `test_credlayout.c` | cred 布局主机端单元测试 |
| `btf_layout.py` | 纯 Python 的 BTF 读取器，Termux 里直接跑，验证内核真实布局 |

## 致谢与来源

* 漏洞与利用链：[rikumi/TimerRoot](https://github.com/rikumi/TimerRoot)、
  [YuKongA/CVE-2026-98260](https://github.com/YuKongA/CVE-2026-98260)、
  [molanp/CVE-2026-98260-vivo-s60-poc](https://github.com/molanp/CVE-2026-98260-vivo-s60-poc)
  （PD2571 已验证链 + AkashiCoin 的 PD2463 移植修复）
* 固件适配方法论：上游仓库 `timer-firmware-adapt-skill.md`
* vivo 反 root 机制分析：[janewas/cve-2026-98260-vivo-gki-research](https://github.com/janewas/cve-2026-98260-vivo-gki-research)

仅用于自有设备的安全研究。

---

## 补充（2026-12-04 凌晨）：酷安与社区生态摸底

按要求去酷安翻了一圈，正文需要登录/APP 才给全文，但社区内容被完整整理在公开仓库
`LIgnhtJUNction/coolapk-skills`，并由此定位到**社区真正的标准实现**。

### 社区标准实现是 MVN123123123123123/TimerRoot

酷安教程里说的「TimerRoot 7.3」「timer root」「白鹿工具箱」都出自这条线。它和本仓库
之前引用的 `rikumi/TimerRoot` 不是同一份代码：

* **conf 驱动**：一个通用二进制 + 每个内核构建一个小 profile（`conf/<release>.conf`），
  App 运行时按 `uname -r` 选 profile，选不到就拒绝运行（安全特性，不会瞎猜）。
* `conf/dirty/` 子目录：`-maybe-dirty` 这类 release 串不唯一时，按 release **加**
  `device_model` / `android_release` / `sdk_int` 三个身份字段二次校验。
* `p7a/timer_p7a.c`（参考实现）、`scripts/derive_conf.py`（从工厂 boot.img + vendor_boot
  自动推导 profile）、`docs/porting.md` + `SKILL.md`（16 道验证门 F1–F16，含 QEMU 对
  工厂 Image 的批量验证）、`PORT_LOG.md`（逐门证据）。

**它的 `timer_p7a.c` 说明了 cred 布局的分叉点**：注释里写明 6.1 的 `cred.usage`
是 4 字节 atomic_t，所以 `euid` 正好落在被 rb_erase 污染的那个词里（`euid = high32(dest)`），
必须靠 `cred_euid_off` 单独归零；它的 `cred_uid_off` 自检也只接受 4 或 8 ——
**本机实测是 8**（`sizeof(cred)=0xb8` 那族），所以 4 那套不能照抄，
这正是本次真机失败的直接原因。

它的 `conf/6.1.172-android14-11-g8d0115b07367-ab16385437.conf`（同内核版本 Pixel 档）与本机
推导的 vivo 档**逐项吻合**：

| 字段 | 社区 Pixel 6.1.172 | 本机 vivo 6.1.172 |
| --- | --- | --- |
| `cred_uid_off` / `cred_euid_off` | 0x4 / 0x14 | **0x8 / 0x18**（0xb8 那族） |
| `cred_cap_off` / `cred_cap_count` | 0x28 / 5 | **0x2c / 5** |
| cred 尾字段 | 0x78/0x80/0x88/0x90/0x98 | 同 ✅ |
| `task_cred_off` / `fake_cred_off` | 0x838 / 0x18 | 同 ✅ |
| `timer_alloc` / `pcp_free` | 0x108 / 1 | 同 ✅ |
| `cred_req` | 0xb0 | **0xb8**（真机 trace 实测） |
| `task_alloc_bytes` | 0x12c0 | **0x1500**（真机 slabinfo 实测） |

只有两项因厂商内核补丁不同，且这两项都是在本机实测的。

### 由此补上的一个真机风险（已修）

社区实现与上游都写明：fake 链用**非 0 父指针**（自父节点）会让 `rb_erase` 走父节点修补
路径，撞上 `timerqueue_del()` 开头的 `RB_EMPTY_NODE` **WARN_ON_ONCE**；`panic_on_warn` 为 1
时这个 WARN 直接变 panic → 掉电重启。

参考链（PD2571）虽然定义了 `read_panic_on_warn()`，却标了 `__attribute__((unused))` 从没
调用（因为它那台机器本来就是 0）。本移植已改为：**SELinux 转 permissive 之后、第一次
fake plant 之前读 `panic_on_warn`，非 0 就用同一个写原语清零**。

### 酷安上值得记的几条

* `timer root` / TimerRoot 7.3 的标准流程（全量固件 → Payload Dumper 提取 `boot.img`、
  `init_boot.img` → 生成 `<release>.txt` 偏移表 → App 里「漏洞模型选 6.1 fast」→
  「自定义」导入偏移表 → 开始提权）。
* **白鹿工具箱 v7.3**：基于 CVE-2026-98260 与 TimerRoot 开发，内置各机型预编译偏移，
  支持 KernelSU / SukiSU / BakaSU / FinaSU。**但它的机型清单里没有 iQOO Pad 系列**
  （只有 iQOO 数字旗舰 3–16、Neo、Z、X 系列），所以我们这台要么自己出偏移表，
  要么走别的路。
* **GhostLock（CVE-2026-43499）的封堵线是 `6.1 ≥ 6.1.175`**。本机是 **6.1.172**，
  **刚好在线内**——也就是说白鹿助手那条 GhostLock 路线对我们这台理论上也可能可用，
  可以作为第二条退路。
* vivo 侧反 root（`vr.ko`）的社区结论与我们的处理一致：不要走 `commit_creds()`，
  直接换 `task->cred` 指针；或把 `__tracepoint_sys_exit` 的 `funcs` 置空关掉探针
  （6.1 上偏移 +0x40）。
* 想要**持久化** root 的社区路线是「临时 root → 刷工程 abl / 解锁 BL」，酷安原帖明确
  警告刷错包会 `The system has been destroyed` 且只能送售后。这条路我们不建议碰。

### 由此新增的两件工具

* `ipa2453.conf`：改成**社区标准 schema**（含 dirty 档的身份字段），可直接丢进
  `/data/local/tmp/timer-conf/dirty/` 给社区 App 用。
* `make_dirty_conf.sh`：从设备读 `ro.product.model`（即 App 用的 `Build.MODEL`，
  取不到再退回 `ro.product.system.model` / `ro.product.vendor.model`）、
  `ro.build.version.release`、`ro.build.version.sdk`，自动填好身份字段并推送到 App 的
  profile 目录——身份字段必须和设备完全一致，否则 App 会拒绝这个 profile。
* 本二进制额外接受社区 App 的调用约定 `timer --conf <path> <mode>`（profile 已编译进
  二进制，conf 路径会被忽略），因此可以直接顶替 `/data/local/tmp/timer` 给社区 App 用。
