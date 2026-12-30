# IPv4 IPID 分配机制调研与实验：macOS 15.6 与 Linux 4.15

调研日期：2026-10-30；本机实验执行日期：2026-12-01；Linux 正面实验执行日期：2026-12-08
适用范围：macOS/XNU 与 Linux 4.15 的 IPv4 Identification（IPID）分配与侧信道行为；不讨论 IPv6 Fragment Header 的 32 位 Identification。
交付物对应：本文件为成员 C 的机制分析与实验章节，macOS 数据与脚本见 `outputs/IPID_C_本机成果_20261201/`，Linux 交接数据见 `outputs/IPID_C工作包/handoff/`。

> 2026-12-08 交接续做：在 Ubuntu 18.04 / Linux 4.15.0-20 上补齐了第 5.8 节的 TCP 连接存在性检测正面实验；同时修正了交接脚本在真实 Linux 上的问题（第 8.1 节）。

## 1. 结论摘要

当前 macOS 并不采用全局递增 IPID 计数器。对普通套接字产生的本地 IPv4 报文，XNU 首先依据 RFC 6864 判断报文是否为"原子报文"：

1. 当 `net.inet.ip.rfc6864=1` 且报文满足 DF=1、MF=0、Fragment Offset=0 时，IPID 直接置为 0。
2. 对允许分片或已经分片的非原子报文，XNU 调用 `ip_randomid()`，从内核随机源取得 16 位随机值，再与报文相关的盐异或；实现会排除最终结果 0。
3. 转发报文和原始 IP 输出不进入上述普通本地输出分配分支，不能直接套用此结论。

本机 macOS 15.6（XNU 11417.140.69）的五组实验与源码一致：

| 实验 | 关键结果 |
|---|---|
| 原子/非原子分流 | 1000 个 DF=1 报文 IPID 全为 0；4096 个 DF=0 报文全部非零 |
| 大样本随机性 | 4096 个 DF=0 报文中 3949 个唯一值、153 对重复，接近纯随机期望 128.0 |
| TCP 存在性负对照 | 40 轮、120 个完整测量轮次的观察者 IPID 差分全部为 0 |
| 跨流隔离 | 60 轮对照中，全局计数器预测命中 0 次；两组差值分布无显著差异（KS p=0.594） |
| 受控分片重组 | 同 IPID 正序/倒序各 5 组全部重组成功，错配 IPID 的 5 组全部失败 |

由此可以判定：本机普通输出既不是全局计数器，也不是旧版 macOS"最近 4096 个 IPID 不重复"的保留队列，而是纯随机选择。依赖共享递增状态或近期值队列的探测攻击（经典 Idle Scan、针对旧版队列的隐蔽信道）在本机上不成立。

2026-12-08 又在独立的 Linux 4.15.0-20 虚拟机上补做了连接存在性检测的正面实验：40 组 present/absent 试验中 TP=20、TN=20、FP=FN=0、unknown=0，准确率 1.0（Wilson 95% 下限 0.912），观察者差分在 present 时为 1、absent 时为 5（第 5.8 节）。这补齐了 macOS 负对照之外的另一侧证据。

需要强调三点边界：其一，纯随机只是把问题从"可预测性"换成"生日碰撞"，不能消除分片重组层面的碰撞风险；其二，macOS 的 TCP 响应虽然对"连接是否存在"给出不同的 TCP 标志（challenge ACK 与 RST），但两类响应的 IPID 同为 0，因此不构成 off-path 可观测的判定器；其三，macOS 实验都在 `lo0` 上完成，Linux 正面实验也只在单 VM 的隔离 netns/QEMU 环境中完成，两者都不是真实链路，不能直接外推为公网攻击成功率，详见 5.8 与第 7 节。

## 2. 标准与 XNU 源码机制

### 2.1 RFC 6864 的语义

[RFC 6864](https://www.rfc-editor.org/rfc/rfc6864.html) 将 IPv4 报文区分为：

- 原子报文：尚未分片，且后续分片被禁止，即 DF=1、MF=0、Fragment Offset=0。此时 IPID 不用于重组，其值没有必须唯一的语义。
- 非原子报文：已经分片，或后续仍可能被分片。此时 IPID 需要帮助接收端区分属于不同原始数据报的分片。

因此，把原子报文的 IPID 统一设为 0，既符合 RFC 6864，也避免为不需要分片重组的流量维护可观测状态。

### 2.2 当前 XNU 的分配路径

本机内核版本为 `xnu-11417.140.69~1`。Apple 对应版本的 [`bsd/netinet/ip_output.c`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11417.140.69/bsd/netinet/ip_output.c#L3155-L3170) 显示，普通本地输出的核心逻辑可概括为：

```text
普通本地 IPv4 输出
├─ RFC 6864 开启，且报文为原子报文 → IPID = 0
└─ 其他情况                         → IPID = ip_randomid(packet_salt)
```

该逻辑只位于非 `IP_FORWARDING`、非 `IP_RAWOUTPUT` 的分支中。也就是说，路由转发、原始套接字自行构造 IP 头、某些隧道或安全组件可能保留或采用其他 IPID 值，实验报告中应明确区分。

系统变量在同一源码中默认初始化为 `rfc6864 = 1`，并暴露为 `net.inet.ip.rfc6864`。本机读取结果也是 1。

### 2.3 `ip_randomid()` 的细节

Apple 的 [`bsd/netinet/ip_id.c`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11417.140.69/bsd/netinet/ip_id.c) 表明：

1. 函数接收一个 64 位盐；当前调用点传入的是承载报文的内核缓冲区地址。
2. 地址先通过 `VM_KERNEL_ADDRPERM` 加入每次启动的随机扰动，避免把内核地址直接泄露到 IPID。
3. 折叠后的盐保存为 16 位变量；当前源码最终以 `0xFF` 掩码，因此实际异或盐只占低 8 位。
4. 函数调用内核 `read_random()` 取得 16 位随机数，再与盐异或。
5. 若随机数恰好等于盐则重取，因此最终返回的 IPID 不会为 0。

这一实现没有单独的全局 IPID 计数器、目的地址计数器、哈希桶计数器或"近期值不可重复"队列。论文将其归类为 pure PRNG（纯伪随机）选择。异或盐不会破坏均匀随机输入的边缘分布，但本机有限样本只能验证统计一致性，不能证明内核随机源的密码学安全性。

## 3. 历史演变与文献梳理

### 3.1 旧版 macOS：带 4096 项保留队列的随机机制

Amit Klein 在 NDSS 2022 论文 [Subverting Stateful Firewalls with Protocol States](https://www.ndss-symposium.org/wp-content/uploads/2022-37-paper.pdf) 中分析的旧版 macOS/XNU，对 UDP、ICMPv4 等无连接协议维护最近使用过的 4096 个 IPID：新值从其余空间随机选取，并将旧值出队、新值入队。因此任意连续 4096 个输出保证不重复。

这种方案虽然降低了短时间内的分片碰撞，却引入了一个全局、可被不同通信流共同影响的队列状态。论文利用"前后两批探测结果是否重叠"判断两批探测之间是否有额外报文产生，从而构造跨防火墙隐蔽信道、主机别名识别和 de-NAT 等测量。

### 3.2 新版 macOS：移除队列，采用纯随机

Daymude 等人的综述论文 [A Taxonomy and Comparative Analysis of IPv4 ID Selection Correctness, Security, and Performance](https://arxiv.org/abs/2406.06483) 根据 XNU 源码指出：

- XNU 8019.61.5 移除了可搜索的近期值队列，不再为防重复而保留一批 IPID。
- XNU 8792.41.9 修复了避免返回 IPID 0 的一个小问题。
- 当前非原子报文使用带报文盐的纯随机选择，原子报文使用 0。

这解释了旧论文与当前源码看似矛盾的原因：二者描述的是不同版本。旧队列攻击不能原样套用到当前 macOS，但纯随机方案也不保证短窗口内不重复。

### 3.3 博客与综述观点

APNIC Blog 的文章 [Is IP fragmentation still considered vulnerable?](https://blog.apnic.net/2025/09/16/is-ip-fragmentation-still-considered-vulnerable/) 将 macOS 列为纯随机 IPID 的代表。其总结是：纯随机方案对基于前后探测比较的侧信道具有较好的安全性，空间开销小、并发扩展性好；弱点是生日悖论导致的碰撞，在高流量且可能发生分片的场景中重组正确性较差。

需要注意，这篇博客是上述综述论文的通俗解读，核心机制判断仍应以 RFC、XNU 源码和同行评审论文为主。

## 4. 实验环境与方法

### 4.1 环境

| 项目 | 本机值 |
|---|---|
| 操作系统 | macOS 15.6（24G84） |
| Darwin / XNU | 24.6.0 / 11417.140.69~1 |
| 架构 | arm64，Apple M4 |
| RFC 6864 开关 | `net.inet.ip.rfc6864: 1` |
| 抓包接口 | `lo0`，ifconfig 报告 MTU 16384 |
| 抓包方式 | `tcpdump -i lo0 -s 0`，DLT_NULL |
| 报文注入 | `libpcap` 的 `pcap_inject`（需 root），补齐 IP/TCP 校验和 |
| 脚本 | `scripts/macos_local_suite.py`（采集）、`scripts/analyze_local.py`（复算） |

全部实验限定在 `127.0.0.1` 回环，脚本不接受外部 IP、外部接口或任意报文输入；端口固定为 TCP 43200–43299、UDP 43300–43399，`LocalInjector` 只允许 `43201` 与 `43210–43289` 作为伪造源端口。因此这是一组**机制验证与负对照**实验，不是对真实 off-path 攻击的复现。

### 4.2 五组实验的设计

| 套件 | 目的 | 关键设计 |
|---|---|---|
| `mechanism` | 原子/非原子分流与随机性 | 4096 个 DF=0 + 1000 个 DF=1 的 64B UDP；另含 1000 个"不同目的地址"与两组 32KB 大报文子批 |
| `tcp` | 连接存在性的 IPID 负对照 | 20 组"存在连接"+20 组"不存在连接"，真值随机打乱；每轮 3 次测量 |
| `crossflow` | 跨流是否共享计数器 | 观察流 A 先发 1 包，目标流 B 发 0 或 16 包，A 再发 1 包；30/30 随机排布，共 60 轮 |
| `reassembly` | IPID 是否为重组键 | 手工注入同 IPID 的两片，正序、倒序、故意错配三组各 5 次 |
| `fragmentation` | 大报文是否触发分片 | 32KB UDP，DF=0 与 DF=1 各 5 个 |

`tcp` 套件的探测结构：观察者以固定端口 43201 向服务器 43200 注入两个 SYN+ACK（序号记为 nonce 与 nonce+1），读取服务器返回的两个 RST 的 IPID；两次探测之间，再以"客户端端口"为源注入 4 个 SYN+ACK。若服务器的无连接响应消耗共享计数器，则前后差值应随这 4 个报文变化；若不消耗，则差值恒为 0。这正是 PoPETs 2019 论文"桶增量"反馈的最小化模型。

### 4.3 数据处理

`analyze_local.py` 自行解析 DLT_NULL pcap，不依赖 scapy；按源/目的地址、协议、端口与 DF 分组后统计零值比例、唯一值数、碰撞对数、相邻 `+1` 次数、16 组频数卡方与一阶自相关，输出 `derived/packets_*.csv`、`derived/*_trials.csv`、`derived/summary.json` 与三张图。本文所有数字均可在 `derived/summary.json` 中逐项查到。

## 5. 实验结果

### 5.1 原子/非原子分流

| 流量 | 样本数 | IPID=0 占比 | 唯一值数 | 相邻 `+1` 次数 | 判定 |
|---|---:|---:|---:|---:|---|
| UDP，DF=1 | 1000 | 100% | 1 | 0 | 原子报文固定为 0 |
| UDP，DF=0 | 4096 | 0% | 3949 | 0 | 非零、非顺序值 |

DF=1 组的 1000 个报文全部为 0，与第 2.2 节的原子报文分支完全一致；DF=0 组没有出现任何 0 值，与 `ip_randomid()` 排除 0 的实现一致。

### 5.2 4096 个 DF=0 报文的随机性

| 指标 | 观测值 | 纯随机（非零均匀）参考 |
|---|---:|---:|
| 样本数 | 4096 | — |
| 唯一 IPID | 3949 | 3971（实测约 −2σ） |
| 相等值配对数 | 153 | 128.0（实测 +2.2σ，单侧 p≈0.015） |
| 单值最大出现次数 | 4（另有 3 个值出现 3 次） | 至少一个值出现 4 次的概率约 4.9% |
| IPID=0 | 0 | 0（实现排除） |
| 相邻 `+1` 次数 | 0 | 0.06 |
| 一阶自相关系数 | 0.0063 | 0 |
| 16 组频数卡方 | 9.83（df=15，p=0.83） | 不能拒绝均匀假设 |
| 高 8 位卡方 | 274.25（df=255，p=0.195） | 不能拒绝均匀假设 |
| 低 8 位卡方 | 259.75（df=255，p=0.406） | 不能拒绝均匀假设 |

**旧队列假设被直接排除**：旧版 macOS 的 4096 项保留队列保证连续 4096 个 IPID 互不相同，而本机在同一窗口内出现 153 对重复值。只要出现一次重复，就足以否定"最近 4096 个值不重复"的队列机制，因此这一结论不受后面讨论的统计波动影响。

**但随机性只在"够不够纯"这一层得到部分支持**。153 对碰撞比纯随机期望 128.0 高 2.2 个标准差，唯一值数比期望 3971 低约 2 个标准差。用 1500 次蒙特卡洛模拟（n=4096、值域 1–65535）估计，碰撞对数落在 [106,150] 区间之外，单侧概率约 0.015。

频数分布也偏向"聚集"一侧：3807 个值只出现 1 次、138 个出现 2 次、3 个出现 3 次、1 个出现 4 次；纯随机下期望约有 2.5 个值出现 3 次以上，且"至少一个值出现 4 次"的概率约 4.9%。

这些数字不足以推断"内核随机源有偏"。同一批数据的字节级检验没有给出偏差证据：高 8 位卡方 p=0.195、低 8 位 p=0.406；16 位中每一位取 1 的次数都在 2048±53 以内（标准差约 32）。碰撞偏高与一次 4 重重复同时出现，更可能是单次运行的波动——两项都是百分之几量级的事件，重复采样几次即可证伪。更合理的表述是：本机数据与纯随机不矛盾，但也没有证明它完全均匀；若要把"均匀性"写成结论，需要在不同日期、不同负载下重复采样。

需要区分的是，"有没有队列"和"随机得准不准"是两个问题：前者已被 153 对重复值直接否定，后者只是尚未被这组数据充分检验。

同时也要看到，153 对碰撞说明"随机"并不等于"不重复"：如果这些报文真的发生分片且旧分片仍在重组窗口内，同源同目的同协议下的重复 IPID 会造成错误重组。这正是第 3.3 节所说的生日悖论代价。

### 5.3 TCP 连接存在性负对照（40 轮）

| 指标 | 结果 |
|---|---|
| 有效试验 | 40/40（present 20、absent 20） |
| 每试验观察者 RST 数 | 6（3 轮 × 2 次探测），共 240 |
| 观察者 RST 的 IPID | 240/240 为 0 |
| 服务器报文 IPID | 819/819 为 0 |
| 完整测量轮次 | 120 |
| 前后差分 Δ | **120/120 为 0** |
| 服务器响应类型（present） | challenge ACK 200、RST 0 |
| 服务器响应类型（absent） | challenge ACK 0、RST 240 |
| 注入后原连接存活 | 20/20 |

这组结果包含两个层次，必须分开表述：

1. **TCP 层确实泄露连接状态**。服务器对伪造 SYN+ACK 的响应类型随真值稳定变化：连接存在时回 challenge ACK，不存在时回 RST，20 组无一例外。
2. **IPID 层不泄露任何信息**。无论响应是 challenge ACK 还是 RST，IPID 都是 0；观察者前后两次探测的差值在 120 个轮次中恒为 0。

也就是说，PoPETs 2019 攻击所依赖的"共享桶被消耗 → 观察者看到增量缺失"这一反馈，在 macOS 上根本不存在：不是增量被噪声淹没，而是增量的载体（非零 IPID）本身就不出现。攻击者若在路径之外，只能看到自己两次探测的 IPID 都为 0，无法区分两种状态。反过来，如果攻击者能直接看到 TCP 标志（在路径上或能嗅探），那已经不需要 IPID 侧信道了。

### 5.4 跨流隔离（60 轮）

| 指标 | 结果 |
|---|---|
| 完整对照轮次 | 60/60（目标流 0 包 30 轮、16 包 30 轮） |
| 全局计数器预测（Δ=burst+1）命中 | **0/60** |
| 观察者差值中位数（0 包组 / 16 包组） | 34799 / 30862 |
| 两组差值分布 KS 检验 | D=0.20，p=0.594 |

若 macOS 使用全局计数器，目标流发 16 个包必然使观察流的前后差值增加 17。实测 60 轮无一命中，且两组差值分布不可区分（p=0.594），说明报文在各流之间不共享可观测的递增状态。这与"每报文独立取随机值"的机制一致。

补充一点方法论：单看某一轮的差值没有意义，因为随机值本身可以凑巧等于任何预测；必须看整组分布。这也是为什么本实验用 60 轮而不是 6 轮。

### 5.5 受控分片重组（15 组）

| 条件 | 组数 | 重组成功 | 载荷逐字节一致 |
|---|---:|---:|---:|
| 同 IPID，正序 | 5 | 5 | 5 |
| 同 IPID，倒序 | 5 | 5 | 5 |
| 两片 IPID 不同 | 5 | **0** | 0 |

这组实验的作用是确认"IPID 是重组键"这一前提本身成立：同 ID 的两片无论顺序如何都能重组，ID 不同则一律丢弃。它证明的是协议语义，不是 macOS 的分配行为——分片由脚本手工构造，IPID 由脚本指定，不经过内核分配器。

### 5.6 大报文与分片：实验未达成

| 子实验 | 发送 | 结果 |
|---|---:|---|
| 32KB UDP，DF=0 | 5/5 | 全部送达，接收长度 32000 |
| 32KB UDP，DF=1 | 0/5 | 5 次 `sendto` 全部 EMSGSIZE（errno 40） |

DF=1 的失败符合预期：禁止分片且超过 MTU 时内核只能拒绝。但 DF=0 的抓包结果推翻了这组实验的原定用途：

```text
5 个报文全部为单个 32028 字节 IP 报文，MF=0、Fragment Offset=0
该抓包中带分片标志的报文数：0
```

也就是说，在 `lo0` 上这条路径**没有真正发生分片**，尽管 ifconfig 报告 MTU 为 16384、报文长度为 32028。因此这 5 个报文不能用来观察"同一数据报的多个分片是否共享 IPID"，本组数据只能作为"大报文可送达"的记录，不能作为分片路径的证据。

另需记录一处不一致：`mechanism` 套件中的同名子批（DF=0、32000B）5 次全部 EMSGSIZE、一个报文都没发出，而独立的 `fragmentation` 套件同样参数却全部成功。两次运行的发送路径存在未解释的差异，说明该子实验的稳定性不足，应在虚拟机网卡上重做，而不是继续在 `lo0` 上调试。

### 5.7 未取得数据的子实验

`mechanism` 套件中"不同目的地址"子批（目的地址 127.0.0.2、1000 个 DF=0 报文）在绑定阶段即失败：`[Errno 49] Can't assign requested address`。原因是 macOS 的 `lo0` 默认只配置 127.0.0.1，`127.0.0.2` 不是本地地址（这一点与 Linux 把整个 127/8 视为本地不同）。因此"不同目的地址是否仍同分布"这一对照**没有数据**，不能写入结论。

### 5.8 Linux 4.15 哈希桶连接存在性检测（正面实验）

5.3 节在 macOS 上得到的是负对照：连接状态改变了服务器的 TCP 响应类型，但两类响应的 IPID 都是 0。本节在存在缺陷的 Linux 4.15 上补做正面实验，验证 PoPETs 2019 所依赖的"共享哈希桶被消耗 → 观察者看到增量缺失"这一反馈确实存在。实验执行日期为 2026-12-08。

#### 5.8.1 环境

| 项目 | 值 |
|---|---|
| 操作系统 | Ubuntu 18.04.6 LTS |
| 内核 | 4.15.0-20-generic（2018-04，bionic main） |
| 架构 | x86_64 |
| 虚拟化 | QEMU 6.2/KVM guest，嵌套运行在 Windows 11 + WSL2 宿主中 |
| 拓扑 | 单 VM 内 `ipc-br` bridge + 三个 netns（`ipc-s` / `ipc-c` / `ipc-m`），10.77.0.0/16，无默认路由与上行链路 |
| 地址 | S=10.77.0.1，C=10.77.0.2，观察者 M=10.77.33.93 |
| 工具 | Python 3.6.9、scapy 2.4.5、tcpdump 4.9.3、iproute2、libpcap |
| 校准 | `fast_calibrate.py --limit 8192 --q 4`，候选 4445 命中；baseline 10/10、burst 10/10、valid=True |

这里有一个关键的版本细节：同一 Ubuntu 18.04 的后期内核 4.15.0-212 对无连接 RST 返回 IPID=0，观察者前后差分恒为 0，校准必然失败；4.15.0-20 发布于 2018 年 4 月，早于 4.18 的 IPID 分配改动，因此仍保留哈希桶行为。**"4.15"这个主版本号本身不足以判断漏洞是否存在，补丁级别同样重要**；这与第 3.2 节 macOS 版本演变的教训一致。

#### 5.8.2 方法

实验沿用交接包中的判定模型，但把观察者放在 `ipc-m`，服务器和客户端分别放在 `ipc-s` 与 `ipc-c`：

1. 观察者 M 向 S:41000 发送 SYN+ACK；S 没有对应连接，返回 RST。该 RST 的 IPID 来自 `(S, M, TCP)` 的哈希桶。
2. 伪造客户端 C:41001 → S:41000 的 SYN+ACK。若连接不存在，S 返回 RST，消耗 `(S, C, TCP)` 的哈希桶；若连接存在，S 按 RFC 5961 返回 challenge ACK，使用每连接状态，不消耗该桶。
3. 校准阶段在 10.77.16.1 起的 8192 个候选地址中寻找与 C 同桶的 M；命中后，`before query → q=4 个测试帧 → after query` 的两次观察者 RST 差值应为 1（present）或 q+1=5（absent）。
4. 正式试验 40 组，20 present / 20 absent 随机排布；每组 5 次测量，按 5 次中的多数判定；同时用 `tcpdump -i ipc-br` 抓取全过程。

实现上有两处修正（详见 8.1）：客户端关闭固定源端口 41001 时使用 `SO_LINGER(1,0)` 发 RST，避免下一次 present 试验在 `connect()` 上等待约 1 秒而被提前探测；校准使用批量加地址、单抓包 socket 的 `fast_calibrate.py`，把 8192 个候选的扫描时间从约 2 小时降到约 15 分钟。

#### 5.8.3 结果

| 指标 | 结果 |
|---|---:|
| 有效试验 | 40/40（present 20、absent 20） |
| TP / TN / FP / FN | 20 / 20 / 0 / 0 |
| unknown | 0（coverage 1.0） |
| 准确率（resolved / all） | 1.0 / 1.0 |
| 准确率 Wilson 95% | [0.912, 1.0] |
| recall / FPR | 1.0 / 0.0 |
| 时延中位数 / p95 | 613.958 ms / 621.962 ms |
| 探测包 | 30/组，共 1200 |
| 观察者 delta 分布 | present：18×[1,1,1,1,1]，1×[1,1,1,1,2]，1×[1,1,1,2,7]；absent：20×[5,5,5,5,5] |
| pcap | 2176 帧、808 个 RST、约 150 KB |

两组分布完全分开：absent 的 20 组全部是 5 个 5，present 的 18 组全部是 5 个 1；另外 2 组 present 出现 2 和 7 的离群测量，但 5 次中仍有 3 次为 1，多数判定仍为 present。这正说明为什么单次测量不够、需要多数规则；离群值可能来自客户端/观察者内核在测量间隙的附带桶活动或重传，本次没有进一步隔离到单一原因。

抓包给出了同一机制的直接证据。图 5 的第一个 absent 试验中，观察者查询的 RST 与 4 个客户端测试帧触发的 RST 落在同一递增序列上：每组 6 个 RST（查询、4 个测试帧、查询）内部 IPID 逐包 +1，两次查询相差 5。组与组之间有更大的跳变，可能来自测量间隙内其他桶活动或计数器状态变化；由于判定只比较同一组内的前后查询，这些跳变不影响 delta。图 4 则把 40 组的 5 次测量画成散点，present 集中在 1、absent 集中在 5。

#### 5.8.4 边界

这组结果证明的是 Linux 4.15 的机制和判定器方向，不是公网攻击成功率：

- 全部流量在单 VM 的 netns 内，没有真实网卡、NAT、防火墙、丢包或背景流量；QEMU/KVM 也是嵌套虚拟化。
- 只测了一个内核构建（4.15.0-20）、一次校准和 40 组试验；准确率 1.0 的 Wilson 95% 下限为 0.912，不能表述为"100% 成功"。
- 校准在 8192 个候选中第 4445 个命中，命中率依赖桶数与每次启动的哈希秘密；校准失败只能说明候选池/环境不满足，不是"连接不存在"的证据。
- 与 5.3 的 macOS 负对照合起来，才能得到"macOS 不泄露、Linux 4.15 泄露"的两侧结论；不能把 Linux 的结果写成 macOS 的漏洞。

数据与复算见第 8 节；原始 CSV、summary 与 pcap 在 `outputs/IPID_C工作包/handoff/`。

## 6. 对侧信道攻击的含义

### 6.1 Idle Scan

经典 Idle Scan 依赖僵尸主机使用共享、可预测的全局递增 IPID：攻击者比较两次探测之间增加 1 还是增加 2。当前 macOS 的普通原子报文始终为 0，非原子报文又是随机的非零值，因此不存在可直接读取的全局增量。将当前 macOS 作为经典 Idle Scan 僵尸主机不可行——第 5.1 节与第 5.4 节分别是这条判断的静态与动态证据。

### 6.2 TCP 连接存在性检测

PoPETs 2019 论文针对的是 Linux 的哈希桶 IPID 机制：攻击者寻找与目标流映射到同一桶的探测流，再观察桶计数变化。第 5.3 节的 40 轮负对照给出了 macOS 上该反馈不存在的直接证据：连接状态确实改变了服务器的响应类型（challenge ACK 与 RST），但两类响应的 IPID 恒为 0，前后差分恒为 0。

因此有两条结论：

- **macOS 不能作为该攻击的泄露端**。它没有非零的、跨连接共享的 IPID 计数器，攻击者拿不到可比较的信号。
- **macOS 可以作为该攻击的客户端**。实验拓扑若为"macOS 客户端 + Linux 服务器 + 第三台攻击机"，连接信息仍可能由存在缺陷的 Linux 服务器泄露。此时漏洞主体是服务器，报告必须写清"谁产生 IPID、谁共享状态、攻击者观察谁"。

2026-12-08 的 4.15 正面实验补上了这一环：在 4.15.0-20 上，连接存在时观察者 delta=1，连接不存在时 delta=5，40 组全部判对（第 5.8 节）。至此 C 分工的两侧证据都已具备——macOS 15.6 负对照 + Linux 4.15 正面对照；仍未做的是 4.17/4.18+ 的版本边界对比和真实链路验证。

### 6.3 TCP 连接劫持

当前 macOS 自身的 IPID 序列不提供传统全局计数器或哈希桶信号，因此通过本机 IPID 逐步猜测端口、序列号的难度较高。第 5.3 节还给出一个附带结论：40 组"存在连接"的试验中，注入的伪造报文没有一次中断真实连接（20/20 存活），说明 macOS 的 challenge ACK 与序列号校验在该模型下工作正常。

但端到端安全仍取决于整个路径：远端主机的协议栈、防火墙、NAT、负载均衡器或隧道终点若维护可探测的共享 IPID 状态，仍可能泄露连接信息。IPID 随机化也不替代 RFC 5961 challenge ACK、严格的 ICMP 校验、TCP 认证或加密传输。

### 6.4 剩余风险与权衡

- 纯随机机制的安全优势是没有可供前后探测比较的 IPID 专用共享状态。
- 缺点是生日碰撞。4096 次随机选择的理论碰撞配对数约为 128，实测 153；若这些报文实际发生分片且相同源/目的/协议的旧分片仍在重组窗口中，重复 IPID 可能造成错误重组或扩大分片注入风险。
- 将原子报文置 0 大幅减少了随机 IPID 的使用范围，因此实际风险主要集中在 DF=0、已分片、被迫降级或特殊输出路径。

## 7. 实验局限与后续工作

本次实验是机制验证、负对照与一次 Linux 正面复现，不是对 macOS 或 Linux 所有网络路径的穷举测试。按影响排序：

1. **Linux 正面实验已完成，但只在隔离环境中。** 4.15.0-20 上的 40 组试验给出 TP=20、TN=20、FP=FN=0 的判定结果（第 5.8 节），但全部流量在单 VM 的 netns/QEMU 内，没有真实链路、NAT、防火墙或背景流量；不能把实验室准确率外推为公网成功率。
2. **macOS 实验在 `lo0`，Linux 实验在 netns bridge，两者都没有真实链路。** 未经 Wi-Fi/Ethernet 驱动、路由器、NAT、VPN 或中间设备，也未验证源地址伪造能否穿越真实网络。第 5.3 节的"三方"其实是同一台 VM 上的三个 netns，不具备 off-path 的物理前提。
3. **分片实验未真正产生分片（第 5.6 节）。** 结论只能表述为"大报文在 `lo0` 上未被分片"，不能表述为"允许分片时完整送达"；Linux 侧也未重做。
4. **不同目的地址的对照失败（第 5.7 节）。** 需要先给 `lo0` 配置别名地址，或改用两台虚拟机的不同地址；Linux 侧未补做。
5. **样本量与版本单一。** macOS 4096 个样本足以排除旧队列并检验明显偏差，但不足以证明密码学随机性；Linux 只测了 4.15.0-20、一次校准和 40 组试验，且 4.15.0-212 因回移补丁返回 IPID 0，说明补丁级别比主版本号更关键。
6. **未覆盖特殊输出路径。** 原始套接字、IP 转发、IPsec/VPN、虚拟化网卡、热点共享均未测试。

后续按优先级：

```text
① 同一隔离拓扑换 4.17 与 4.18+（含 4.15.0-212 一类回移补丁）各跑一遍
   —— 得到"补丁前后"的版本边界结论
② 在 MTU 1500 的真实网卡或跨 VM 链路上重做连接检测与分片
   —— 验证 netns 之外的背景流量、NAT 与丢包影响
③ 给 lo0 加别名地址或改用两台 VM 的不同地址，补"不同目的地址"对照
④ 评估 challenge ACK 限速、源地址验证和背景流量对判定阈值的影响
```

## 8. 数据与脚本对应表

| 报告中的表 | 数据来源 |
|---|---|
| 5.1、5.2 | `derived/summary.json` 的 `udp_df0`、`udp_df1` |
| 5.3 | `summary.json` 的 `tcp`；逐轮明细见 `derived/tcp_rounds.csv`、`derived/tcp_trials.csv` |
| 5.4 | `summary.json` 的 `crossflow`；逐轮明细见 `derived/crossflow_trials.csv` |
| 5.5 | `summary.json` 的 `reassembly`；原始事件见 `data/reassembly/events.json` |
| 5.6 | `summary.json` 的 `fragmentation`；抓包见 `data/fragmentation/capture.pcap` |
| 5.8 | `outputs/IPID_C工作包/handoff/trials_linux.csv`、`trials_linux_summary.json`、`environment.csv` 的 Linux 行；抓包 `outputs/IPID_C工作包/handoff/pcap/linux-4.15.0-20-generic-20261208-0830.pcap`，RST 明细 `outputs/IPID_C工作包/handoff/pcap/linux_rst.csv` |
| 图 1–3 | `figures/udp_ipid.png`、`figures/crossflow_delta.png`、`figures/tcp_responses.png` |
| 图 4–5 | `outputs/IPID_C_本机成果_20261201/figures/linux_trials.png`、`linux_rst_sequence.png` |

### 8.1 交接脚本在真实 Linux 上的修正

交接包里的 Linux 脚本此前只做过语法检查和失败路径测试，2026-12-08 首次在真实 4.15 上执行时发现并修正了三处问题：

1. **`run_lab.sh` 的 `make_truths()` 在 `set -u` 下报 `n: unbound variable`。** `local n=$1 half=$(( n / 2 )) k` 会在 `local` 赋值前展开 `$(( n / 2 ))`；拆成三条 `local` 后正常。否则 TRUTHS 数组为空，脚本会跳过试验并卡在等待 tcpdump。
2. **`lab_tcp_peer.py` 的固定源端口复用。** 客户端正常 FIN 关闭后，下一次 `connect()` 在同一 4 元组上要等约 1 秒（SYN 重传）；而 `run_lab.sh` 只等 0.4 秒就开始探测，present 轮会假阴性。给客户端加 `SO_LINGER(1,0)`，用 RST 关闭，后续 `connect()` 恢复到 0.1 ms 级。
3. **校准太慢。** 原 `find_collision.py` 为每个候选单独加地址、建 sniffer，8192 个候选约需 2 小时。新增 `fast_calibrate.py`：一次 `ip -batch` 加完候选地址，整个扫描复用一个 sniffer/L2 socket，输出与原脚本相同的 calibration JSON；8192 个候选在约 15 分钟内完成（本次第 4445 个命中）。

另外，4.15.0-212 会把无连接 RST 的 IPID 置 0，校准必然失败；需使用 4.15.0-20 或其它未回移该补丁的 4.15/4.16/4.17 构建。这不是脚本问题，而是实验前置条件。

本次 40 组数据由分步命令（拓扑 → `fast_calibrate.py` → 逐组 `connection_probe.py` → `analyze.py`）产生；`run_lab.sh` 已同步修正 `make_truths`、客户端 `SO_LINGER`、校准器切换（`fast_calibrate.py`）与服务器 hold，但未在真实 Linux 上重新端到端执行。

复算命令：

```bash
# 1. 从 pcap 重算全部统计与图（卡方与 KS 检验需 scipy，其余无依赖）
PYTHONPATH=<scipy 所在目录> python3 outputs/IPID_C_本机成果_20261201/scripts/analyze_local.py

# 2. 碰撞数的蒙特卡洛显著性检验（固定种子，无依赖）
python3 outputs/IPID_C工作包/scripts/collision_significance.py

# 3. 按 templates 表头导出组内交接数据
python3 outputs/IPID_C工作包/scripts/export_handoff.py

# 4. Linux 4.15 正面实验（在 guest 内；先按 README 建拓扑、起静默对端）
cd outputs/IPID_C工作包/scripts
sudo ip netns exec ipc-m python3 fast_calibrate.py --limit 8192 --q 4 --out /tmp/cal.json
# 之后逐组调用 connection_probe.py trial，或使用修正后的 run_lab.sh
python3 analyze.py trials ../handoff/trials_linux.csv --out ../handoff/trials_linux_summary.json
```

`analyze_local.py` 自行解析 pcap，仅卡方与 KS 检验需要 scipy；缺少 scipy 时这几项不会写出，其余统计照常生成。组内交接数据在 `outputs/IPID_C工作包/handoff/`，列约定与已知限制见其中的 `说明.md`。

## 9. 主要参考资料

1. J. Touch, [RFC 6864: Updated Specification of the IPv4 ID Field](https://www.rfc-editor.org/rfc/rfc6864.html), 2013.
2. Apple, [XNU 11417.140.69: `bsd/netinet/ip_output.c`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11417.140.69/bsd/netinet/ip_output.c), 与本机内核版本对应。
3. Apple, [XNU 11417.140.69: `bsd/netinet/ip_id.c`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11417.140.69/bsd/netinet/ip_id.c), `ip_randomid()` 实现。
4. J. J. Daymude et al., [A Taxonomy and Comparative Analysis of IPv4 ID Selection Correctness, Security, and Performance](https://arxiv.org/abs/2406.06483), 2024.
5. A. Klein, [Subverting Stateful Firewalls with Protocol States](https://www.ndss-symposium.org/wp-content/uploads/2022-37-paper.pdf), NDSS 2022.
6. H. Bergen, [Is IP fragmentation still considered vulnerable?](https://blog.apnic.net/2025/09/16/is-ip-fragmentation-still-considered-vulnerable/), APNIC Blog, 2025.
7. X. Feng et al., [Detecting TCP/IP Connections via IPID Hash Collisions](https://petsymposium.org/popets/2019/popets-2019-0071.php), PoPETs 2019.
8. X. Feng et al., [Off-Path TCP Exploits of the Mixed IPID Assignment](https://arxiv.org/abs/2008.12981), CCS 2020.
9. Linux 4.15, [`net/ipv4/ip_id.c`](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/ipv4/ip_id.c?h=v4.15), 哈希桶分配实现。
10. Linux 4.15, [`net/ipv4/tcp_input.c`](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/net/ipv4/tcp_input.c?h=v4.15), RFC 5961 challenge ACK 路径。
