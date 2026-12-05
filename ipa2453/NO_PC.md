# 没有电脑时，怎么在平板上自己拿到 root

结论先说：**不需要电脑**。Android 11+ 的「无线调试」可以让设备给自己配对，
系统的 adbd 本来就在跑，adb 客户端装在平板的 Termux 里就够了。
配好之后 Termux 里就是一个真正的 `adb shell`（uid 2000，shell 域），
和电脑上的 adb 完全等价 —— `preflight.sh` / `run_root.sh` 原样能跑。

全程不需要电脑、不需要 OTG 线、不需要第二台设备。

---

## 第 0 步：装 Termux

浏览器打开 <https://github.com/termux/termux-app/releases>，下载 APK 安装。
（F-Droid 也有。装完打开一次，让它初始化完。）

---

## 第 1 步：打开无线调试（一次，2 分钟）

1. 设置 → 关于平板 → 连点「版本号」7 次 → 打开开发者选项
2. 设置 → 开发者选项 → 无线调试 → 打开
3. 点「使用配对码配对设备」→ 弹出窗口，记下 **IP 地址和端口** 和 **6 位配对码**
   （这个窗口先别关，脚本要靠它广播出来的端口配对）

---

## 第 2 步：把文件弄进 Termux（两条路，选一条）

### 路线 A（推荐，不依赖 GitHub 可达性）

本项目的 zip 就在我们对话的附件里。**用平板浏览器直接下载这个 zip**（存到「下载」目录），
然后在 Termux 里执行：

```bash
pkg install -y unzip
mkdir -p ~/ipa2453 && cd ~/ipa2453
unzip -o /sdcard/Download/ipa2453-root.zip
mv ipa2453-root/* . 2>/dev/null; rmdir ipa2453-root 2>/dev/null
chmod +x timer_ipa2453 *.sh
sha256sum timer_ipa2453    # 必须是 eb9d39d36c989bb4c6c75b8e34dc6e0bc27537750f7e1aeba10c5bd26f1ea726
```

（zip 文件名可能带 `ipa2453-root (1).zip` 之类，按实际名字改；
`unzip -o /sdcard/Download/*.zip` 也行。）

### 路线 B（在 Termux 里直接从 GitHub 拉）

打开 Termux，把下面这一整行粘进去回车：

```bash
mkdir -p ~/ipa2453 && cd ~/ipa2453; for i in 1 2 3 4 5; do curl -fL --retry 3 --retry-all-errors -C - -o termux_get.sh https://raw.githubusercontent.com/GSvegetable/TimerRoot-vivo/main/ipa2453/termux_get.sh && break; sleep 3; done; bash termux_get.sh
```

这一行做三件事：装 `android-tools`（adb 客户端）、把本项目全部文件抓下来（带 sha256 校验）、
再用 mDNS 发现并完成无线调试的**自配对**，最后打印 `adb shell id`。

看到 `uid=2000(shell)` 就成了。

> 如果 curl 一直失败（移动网络下 GitHub raw 经常抽风甚至完全不通），
> 回头走**路线 A**（下载 zip），那条路完全不需要 GitHub 可达。

---

## 第 3 步：自检，然后提权

```bash
cd ~/ipa2453
bash preflight.sh      # 只读自检，30 秒，不碰内核、不需要重启
bash run_root.sh       # 正式提权（fullshell 或自动选 fake）
```

> `run_root.sh` 判定失败时会自动跑一遍**只读**的 `collect.sh`，把设备上留下的原始日志、
> 子进程报告、preflight 日志、BTF 可读性探测全收进 `/data/local/tmp/collect.txt`，
> 并把关键行直接打印出来。内核干净时它也**不再重启**。

想单独取证（不跑利用）：

```bash
adb push ~/ipa2453/collect.sh /data/local/tmp/collect.sh
adb shell sh /data/local/tmp/collect.sh
adb pull /data/local/tmp/collect.txt
```

自检里有一项叫 **cred layout shape**，它过不了就别提权 —— 那是 cred 偏移不对，
写进去的假 cred 会让子进程变成「uid 是 0 但一个 capability 都没有」。

想先看一眼内核自己说的布局（只读，随时可跑）：

```bash
adb shell /data/local/tmp/timer_ipa2453 btf
```

或者在 Termux 里用纯 Python 的读取器，不碰 adb：

```bash
python3 btf_layout.py
```

`preflight.sh` 全 PASS → 直接 `run_root.sh`；有 FAIL → 把 `~/ipa2453/preflight.log`
发我，日志里已经包含我修正 profile 所需的全部信息（真实调用点、slide、权限矩阵）。

---

## 备选：Shizuku + rish（无线调试自配对被拦时）

如果 `termux_boot.sh` 配对失败（少数 ROM 会拦「设备给自己配对」），换这条路：

1. 装 Shizuku（<https://github.com/RikkaApps/Shizuku>）
2. Shizuku → 「使用无线调试启动」→ 输入系统对话框里的配对码 → 等待显示已启动
3. Termux 里 `pkg install rish`
4. `rish` 就能进 shell 域；本项目的文件用管道推进去：

```bash
cat ~/ipa2453/timer_ipa2453 | rish -c 'cat > /data/local/tmp/timer_ipa2453'
rish -c 'chmod 755 /data/local/tmp/timer_ipa2453'
rish -c '/data/local/tmp/timer_ipa2453 preflight'
```

---

## 故障速查

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| `pkg: command not found` | 不在 Termux 里跑 | 换到 Termux |
| `adb pair failed` | 配对码过期 / 窗口关了 | 重新点「使用配对码配对设备」拿新码，立刻重跑 |
| `adb: no devices/emulators found` | mDNS 没广播出来 | 确认无线调试开着、别锁屏、换 Wi-Fi 频段试试 |
| `adb shell` 报 `closed` | 配对成功但连接端口变了 | 重跑 `termux_boot.sh`，它会重新发现 connect 服务 |
| `curl` 下到一半 | 移动网络抖动 | 脚本会断点续传 + sha256 校验；仍失败就换下载源 |
| `preflight` 报 `read trace_pipe_raw -> Permission denied` | shell 域没拿到 tracefs | 说明配对出来的不是 shell 域，回第 2 步 |

---

## 安全边界

* 预检是纯只读，不写内核对象，不需要重启。
* 正式利用是**概率性**的：没命中时内核会留一个 stale timer 节点，**只能重启清理**，
  所以别去 `kill` 那个进程。
* 成功路径会把 SELinux 置为 Permissive，**重启恢复 Enforcing**；root 在线期间不要做支付/银行操作。
* 不写任何分区、不动 boot/vbmeta，重启后一切恢复原状 —— 这是**临时 root**。
