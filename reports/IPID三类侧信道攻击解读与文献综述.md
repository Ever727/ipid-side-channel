# IPID 三类侧信道攻击解读与相关文献综述

整理日期：2026-11-02  
覆盖内容：Idle Scan、TCP 连接存在性检测、TCP 连接劫持，以及其他 IPID 侧信道研究方向。

## 1. 总体认识：IPID 为什么能成为侧信道

IPID 原本用于 IPv4 分片重组，但许多系统在分配 IPID 时使用了跨报文、跨连接或跨目的地址共享的状态，例如全局计数器、按目的地址计数器或有限数量的哈希桶计数器。攻击者虽然看不到目标连接中的报文，却可以通过自己能够接收的探测响应观察这些共享状态。

三类攻击可以抽象成同一个信息流：

```text
攻击者先读取可观察的 IPID 状态
        ↓
发送伪造或特制探测包，使目标根据“隐藏状态”走不同处理路径
        ↓
不同路径产生不同数量或类型的响应，并以不同方式消耗 IPID 状态
        ↓
攻击者再次读取 IPID，比较前后差值
        ↓
推断端口、连接四元组、序列号或确认号
```

关键点不是“IPID 数字能否直接解密”，而是隐藏状态会不会改变一个攻击者可以观察的共享计数器。只要“连接存在”和“连接不存在”导致不同的 IPID 增量，IPID 就形成了一个一位判定器；重复查询这一判定器，就可以逐步恢复更多信息。

## 2. 三类攻击的总体对比

| 攻击方式 | 主要目标 | 被利用的共享状态 | 主要观察信号 | 典型结果 | 代表实现 |
|---|---|---|---|---|---|
| Idle Scan | 判断目标端口是否开放 | 僵尸主机的全局递增 IPID | 两次探测间增加 1 还是 2 | 隐蔽端口扫描 | 采用全局 IPID 计数器的旧系统或嵌入式设备 |
| TCP 连接存在性检测 | 判断指定客户端与服务器之间是否存在连接，并恢复源端口 | Linux 服务器的 IPID 哈希桶与 TCP 每连接计数器 | 伪造 SYN/ACK 后，共享桶是否被 RST 消耗 | 获得 TCP 四元组或连接存在性 | 论文重点分析 Linux 4.0–4.17 |
| TCP 连接劫持 | 终止连接或注入伪造数据 | 被降级后的 Linux 哈希桶 IPID 与 challenge ACK 行为 | 猜测值是否触发 challenge ACK，从而造成桶增量 | 恢复端口、SEQ、ACK 后发送 RST 或数据 | CCS 2020 对 Linux 混合 IPID 分配的攻击 |

三者的能力逐级增强：

```text
端口开放性
   ↓
特定连接是否存在、连接四元组是什么
   ↓
连接当前可接受的 SEQ/ACK 是什么
   ↓
连接重置或数据注入
```

## 3. 攻击一：Idle Scan

### 3.1 攻击目标

攻击者希望判断目标主机 T 的某个 TCP 端口是否开放，但不希望使用自己的真实地址直接扫描。攻击者借用一台 IPID 全局递增且流量很少的主机 Z 作为“僵尸主机”。目标日志看到的扫描来源是 Z，而不是攻击者 A。

### 3.2 必要条件

1. 僵尸主机使用全局递增 IPID，即每发送一个 IPv4 报文，计数器大致加 1。
2. 僵尸主机足够空闲，否则其他流量也会增加 IPID，形成噪声。
3. 攻击者能够伪造源地址为 Z 的 TCP SYN。
4. 攻击者能向 Z 发送探测包，并从 Z 的响应中读取 IPID。
5. 目标和僵尸之间的 TCP 行为符合常见规则：目标开放端口返回 SYN/ACK，僵尸收到未请求的 SYN/ACK 后返回 RST。

### 3.3 攻击流程

以目标端口开放为例：

```text
A → Z：探测 Z
Z → A：响应，IPID = x

A → T：伪造 SYN，源地址写成 Z
T → Z：目标端口开放，因此发送 SYN/ACK
Z → T：Z 没有发起连接，因此返回 RST，IPID 计数器额外加 1

A → Z：再次探测
Z → A：响应，IPID ≈ x + 2
```

若目标端口关闭，T 通常向 Z 返回 RST；Z 会忽略未请求的 RST，不再产生额外响应。攻击者自己的第二次探测只造成正常的一次增量，因此看到的结果约为 `x+1`。过滤状态与关闭状态通常难以区分，所以 Nmap 常报告为 `closed|filtered`。

### 3.4 侧信道本质

隐藏状态是“目标端口是否开放”；泄露载体是 Z 是否额外发送一个 RST；可观察量是 Z 的全局 IPID 增量。攻击者并未读取 T 的连接表，只是利用 T 的端口状态改变 Z 的发包数量。

### 3.5 局限与误差

- 僵尸的背景流量会造成假阳性。
- 按目的地址计数、按连接计数、纯随机 IPID 或原子报文 IPID=0 都会破坏经典算法。
- 严格源地址验证会阻止伪造 SYN。
- NAT、防火墙和负载均衡器可能改写或隐藏 IPID。
- 扫描结果的来源归因会指向僵尸，因此具有明显的伦理和授权问题。

Nmap 的 [TCP Idle Scan 官方说明](https://nmap.org/book/idlescan.html) 还描述了分组扫描、二分缩小端口集合和重复验证等抗噪方法。

### 3.6 对当前 macOS 的适用性

本项目此前对 macOS 15.6 的源码和本机实验表明：普通 TCP 原子报文的 IPID 为 0，允许分片的普通报文采用非零随机值。它既没有可读的全局增量，也不满足“僵尸 IPID 每发一包加 1”的条件。因此，当前 macOS 通常不能充当经典 Idle Scan 僵尸。

## 4. 攻击二：TCP 连接存在性检测

本节以 Alexander、Espinoza 和 Crandall 的 PoPETs 2019 论文 [Detecting TCP/IP Connections via IPID Hash Collisions](https://petsymposium.org/popets/2019/popets-2019-0071.php) 为代表。

### 4.1 攻击目标

攻击者位于通信路径之外，希望判断：客户端 C 是否与 Linux 服务器 S 建立了特定 TCP 连接。进一步扫描客户端临时端口后，可以恢复连接四元组：

```text
客户端 IP、客户端端口、服务器 IP、服务器端口
```

这对匿名通信尤其敏感。例如，攻击者可能尝试判断某个客户端是否连接某个 Tor 节点，而不必监听客户端与节点之间的线路。

### 4.2 Linux IPID 机制背景

论文分析的 Linux 版本会在两种计数器之间选择：

- 已建立 TCP 连接产生的报文可使用每连接计数器。
- 没有对应连接的 RST 等报文从有限数量的全局 IPID 哈希桶中选择计数器。

哈希输入包含源/目的地址、协议和启动时随机秘密。虽然攻击者不知道秘密，但桶数量有限，因此攻击者控制多个地址时，可以通过试探找到一个与客户端 C 在服务器 S 上映射到同一 IPID 桶的地址 M。这称为 IPID 哈希碰撞。

### 4.3 第一阶段：寻找碰撞地址

攻击者先探测 S，记录发往 M 的响应 IPID；随后伪造若干源地址为 C 的报文，使 S 向 C 发送 RST；最后再次探测 S。

- 如果 M 与 C 不共享桶，发往 C 的报文不会改变 M 所观察的计数器。
- 如果 M 与 C 共享桶，发往 C 的每个 RST 都会使 M 后续观察到的 IPID 相应增加。

由此，攻击者无需知道哈希密钥，也能找到一个可观察 C 相关桶状态的地址。

### 4.4 第二阶段：判断连接是否存在

攻击者连续观察共享桶，同时伪造源地址为 C、源端口为猜测值的 SYN/ACK 发给 S：

```text
猜测的四元组不存在：
S 认为 SYN/ACK 未对应任何连接 → 返回 RST
RST 使用哈希桶 IPID          → 共享桶产生增量

猜测的四元组存在：
S 认为 SYN/ACK 命中现有连接 → 返回 challenge ACK
challenge ACK 使用每连接 IPID → 共享桶不产生对应增量
```

因此，攻击者看到“预期的桶增量缺失”时，就把该端口标记为可能存在连接。论文实现中会对每个端口发送多次探测并设置阈值，以降低背景流量和丢包造成的误判。

### 4.5 实验结果和版本边界

论文报告其模拟攻击中，对存在连接的四元组检测准确率约为 84%，对持续时间较长的 Tor 连接重复验证后可进一步提高。论文指出该具体路径适用于其研究的 Linux 4.0 及以上版本，但 Linux 4.18 将无连接 RST 的 IPID 改为 0，从而修复了这一代基于 RST 哈希桶增量的检测方式。

“4.18 修复”不等于所有 IPID 侧信道消失。后续 CCS 2020 研究正是从 4.18 以后的混合分配机制中找到了新的降级和反馈路径。

### 4.6 侧信道本质

隐藏状态是“该四元组是否对应现有 TCP 连接”；不同状态决定服务器发送 RST 还是 challenge ACK；两类响应使用不同 IPID 状态。哈希碰撞让攻击者获得观察目标客户端桶状态的窗口。

### 4.7 对 macOS 实验的含义

该漏洞的泄露端是 Linux 服务器，而不是客户端。实验中完全可以让 macOS 作为客户端、Linux 虚拟机作为服务器，再由第三台攻击机观察 Linux 的 IPID 哈希桶。此时实验得到的是“从 Linux 服务器侧信道判断它是否与 macOS 建立连接”，不能写成“macOS IPID 哈希桶泄露连接”。

## 5. 攻击三：TCP 连接劫持

本节以 Feng 等人在 CCS 2020 发表的 [Off-Path TCP Exploits of the Mixed IPID Assignment](https://arxiv.org/abs/2008.12981) 为代表。该研究对应的漏洞后来被跟踪为 CVE-2020-36516。

### 5.1 攻击目标

连接检测只回答“连接是否存在”。真正劫持还需要知道：

1. 客户端临时端口；
2. 服务器当前接收窗口中的序列号 SEQ；
3. 可被服务器接受的确认号 ACK。

获得这些信息后，攻击者可以伪造来自客户端的 TCP 段：

- 发送合法窗口内的 RST，终止 SSH、BGP 等长连接；
- 向未加密 TCP 流注入伪造数据；
- 通过应用层可预测内容实施流量污染。

### 5.2 第一步：把安全路径降级为共享哈希桶

Linux 混合 IPID 机制原本试图让 DF=1 的 TCP 报文使用更安全的每套接字计数器，而 DF=0 的报文使用共享哈希桶。攻击者伪造 ICMP “Fragmentation Needed” 报文，诱使服务器降低到客户端方向的路径 MTU并清除 DF，使后续 TCP 报文改用共享哈希桶。

之后，攻击者通过多个自有 IP 地址寻找一个与目标客户端共享服务器 IPID 哈希桶的地址。自此，服务器向客户端发送的某些 TCP 响应会反映为攻击者可观察的桶增量。

### 5.3 第二步：确定客户端和连接端口

Linux 4.18 以后，无连接 RST 的 IPID 被直接设置为 0；challenge ACK 则会消耗被降级后的共享桶。攻击者伪造源地址为客户端的 SYN/ACK，并改变猜测的客户端端口：

- 端口猜错：服务器发送 IPID=0 的 RST，共享桶不增加。
- 端口命中连接：服务器发送 challenge ACK，共享桶增加。

攻击者持续用 ICMP Echo Reply 等可获得的响应采样该桶，即可判断哪一组端口包含真实端口，再通过分组或类似二分搜索缩小范围。论文实验报告可在约 40 秒内完成连接检测。

### 5.4 第三步：推断可接受序列号

攻击者伪造源地址为客户端的 RST，并改变 SEQ：

- SEQ 不在服务器接收窗口内：服务器静默丢弃，共享桶不增加。
- SEQ 落入接收窗口：依据 RFC 5961，服务器发送 challenge ACK，共享桶增加。

攻击者将 32 位序列号空间按接收窗口大小划分并探测，就能先找到一个窗口内序列号，再逐步逼近窗口下边界 `RCV.NXT`。

### 5.5 第四步：推断确认号

在已有可接受 SEQ 后，攻击者改变伪造 ACK 的确认号。不同 ACK 区间会导致服务器：

- 直接接受；
- 发送 challenge ACK；
- 静默丢弃。

challenge ACK 是否出现继续通过共享 IPID 桶增量表现出来。攻击者先定位较大的 challenge ACK 区间，再寻找边界，从而推断服务器发送窗口附近的可接受 ACK。

### 5.6 第五步：连接重置或数据注入

- 若目标只是拒绝服务，获得四元组和精确 SEQ 后即可构造可接受的 RST，通常不需要完整 ACK。
- 若要注入数据，需要同时满足服务器的 SEQ 与 ACK 检查，并处理原连接后续报文可能产生的竞争和重传。
- TLS、SSH 加密和应用层认证可阻止攻击者构造有效应用数据，但不能必然阻止伪造 RST 造成连接中断。

论文展示了 SSH 连接重置、Web 流量操纵和 BGP 路由污染案例，并报告完整攻击在其实验条件下可在数分钟内完成。但这些结果依赖内核版本、补丁状态、源地址伪造能力、网络噪声、ICMP 处理和 challenge ACK 行为，不能脱离条件直接外推到任意服务器。

### 5.7 连接检测与连接劫持的区别

| 项目 | 连接存在性检测 | 连接劫持 |
|---|---|---|
| 得到的信息 | 连接是否存在、可能的四元组 | 四元组、SEQ、ACK 或其中足够的一部分 |
| 主要危害 | 隐私泄露、匿名关系识别 | 连接重置、数据注入、协议状态破坏 |
| 探测次数 | 主要扫描端口 | 还要搜索 32 位序列和确认号空间 |
| 对反馈质量要求 | 能区分两类响应即可 | 需要稳定、可重复的多轮判定器 |
| 防御强度 | 消除连接状态对共享计数器的影响 | 还需要加固 ICMP、challenge ACK、序列号检查和应用层加密 |

## 6. 三种攻击的共同条件与防御

### 6.1 共同前提

- 攻击者能够发送源地址伪造报文，或拥有等效的受控中间节点。
- 目标网络允许相应探测包和响应通过。
- 某种 IPID 状态在无关流之间共享，并且攻击者能采样该状态。
- 隐藏状态会导致不同的响应类型、数量或限速行为。
- 攻击期间噪声、丢包和报文重排不足以完全淹没信号。

### 6.2 协议栈层防御

1. 原子报文按 RFC 6864 使用 IPID=0，避免无必要的共享状态。
2. TCP 报文采用每连接状态，或使用不暴露可探测桶状态的分配方式。
3. 不应仅依据 DF 标志选择安全或不安全的 IPID 策略；应结合报文协议和真实套接字来源。
4. 修复混合 IPID 分配漏洞，并确保下游发行版、云镜像和设备固件获得补丁。
5. 对 ICMP 错误进行更严格的上下文验证，避免伪造 PMTUD 信息改变 TCP 输出路径。
6. challenge ACK 等限速器应避免形成全局、确定性的可观察状态。

### 6.3 网络层与应用层防御

- 部署入口和出口源地址验证，阻止源地址伪造。
- 监测异常 ICMP Fragmentation Needed、批量伪造 SYN/ACK/RST 和高频 IPID探测。
- 使用 TLS、SSH、IPsec、TCP-AO 等认证或加密机制，降低成功注入后的应用层危害。
- 对 BGP、控制连接和长期管理会话使用认证，并设置异常重连告警。
- 不把 NAT 或防火墙视作充分的端到端认证机制；中间设备本身也可能生成或改写 IPID。

纯随机 IPID 可以弱化探测比较攻击，但会增加可分片高流量中的生日碰撞。因此防御不能简单概括为“全部随机化”，而应在分片正确性、侧信道安全性和性能之间权衡。

## 7. 其他值得阅读的相关论文

### 7.1 IPID 测量、隐私和设备识别

1. **Bellovin, 2002 — [A Technique for Counting NATted Hosts](https://www.cs.columbia.edu/~smb/papers/fnat.pdf)**  
   利用不同内部主机各自递增的 IPID 序列，把同一 NAT 公网地址后的流量重新聚类并估计主机数量。它展示了 IPID 从端口扫描侧信道扩展到网络测量和隐私分析的早期思路。

2. **Knockel and Crandall, 2014 — [Counting Packets Sent Between Arbitrary Internet Hosts](https://www.usenix.org/conference/foci14/workshop-program/presentation/knockel)**  
   利用 Linux 每目的地址 IPID 行为推断两台远程主机之间是否通信，不再要求目标空闲，是 2019 年连接存在性检测的重要前序工作。

3. **Klein and Pinkas, 2019 — [From IP ID to Device ID and KASLR Bypass](https://www.usenix.org/conference/usenixsecurity19/presentation/klein)**  
   分析 Windows、Linux 和 Android 的 IPID 生成算法，说明算法秘密可以用于跨浏览器、跨网络设备识别，并在部分 Linux/Android 情况下泄露与内核地址相关的信息。

4. **Schulmann and Zhao, 2024 — [ZPredict: ML-Based IPID Side-channel Measurements](https://doi.org/10.1145/3672560)**  
   使用机器学习预测有噪 IPID 序列，将侧信道应用于 Idle Scan、审查测量和源地址验证推断。它说明背景流量并不会自动消灭 IPID 侧信道，统计模型可以从噪声中恢复信号。

### 7.2 分片注入和 TCP 污染

5. **Gilad and Herzberg, 2011 — [Fragmentation Considered Vulnerable](https://www.usenix.org/events/woot11/tech/final_files/Gilad.pdf)**  
   预测 IPID 后注入伪造分片，造成丢包、截获或修改。它不只是“观察”IPID，而是把预测值用于分片重组攻击。

6. **Feng et al., 2022 — [PMTUD is not Panacea: Revisiting IP Fragmentation Attacks against TCP](https://www.ndss-symposium.org/ndss-paper/auto-draft-185/)**  
   说明 TCP 即使默认使用 PMTUD，也可能被诱导发生分片；攻击者结合 IPID 预测和校验和处理，能够向 HTTP、BGP 等 TCP 流注入恶意分片。

### 7.3 防火墙、NAT 和跨边界隐蔽信道

7. **Qian and Mao, 2012 — [Off-Path TCP Sequence Number Inference Attack: How Firewall Middleboxes Reduce Security](https://www.ieee-security.org/TC/SP2012/papers/4681a347.pdf)**  
   研究状态防火墙如何把序列号检查结果转化为可探测反馈。它并非只研究 IPID，但对理解“不同协议处理路径如何形成远程判定器”非常重要。

8. **Klein, 2022 — [Subverting Stateful Firewalls with Protocol States](https://www.ndss-symposium.org/ndss-paper/auto-draft-186/)**  
   利用 Windows、macOS/XNU、OpenBSD 等协议栈中的全局状态构造防火墙穿透隐蔽信道、主机别名识别、de-NAT 和容器共驻检测。其针对旧版 macOS 的 4096 项 IPID 保留队列分析，与本项目的 macOS 版本演变直接相关。

9. **Feng, Chen, and Wang, 2023 — [An Internet-wide Penetration Study on NAT Boxes via TCP/IP Side Channel](https://arxiv.org/abs/2311.17392)**  
   使用共享 IPID 侧信道进行大规模 NAT 设备安全测量，展示 IPID 侧信道在中间设备研究中的现实应用。该文是预印本，引用时应注明其发表状态。

### 7.4 漏洞修补和机制综述

10. **Wang et al., 2024 — [A Horizontal Study on the Mixed IPID Assignment Vulnerability in the Linux Ecosystem](https://yyxroy.github.io/publication/iwqos24_ipid_measurement/IWQoS24_IPID_Measurement.pdf)**  
    跟踪 CVE-2020-36516 在 Linux 内核、12 个发行版、云镜像、CDN 和网站中的补丁传播情况。其结论是不同生态环节的修补状态存在差异，因此只看上游内核版本不能代表真实部署已安全。

11. **Daymude et al., 2025 — [A Taxonomy and Comparative Analysis of IPv4 Identifier Selection Correctness, Security, and Performance](https://doi.org/10.1145/3776582)**  
    对 25 年 IPID 攻击与分配算法进行系统分类，并从正确性、安全性和性能三个角度比较全局计数、每连接、每目的地址、哈希桶和随机算法。适合作为本项目的总综述和论文框架来源。

## 8. 建议的阅读顺序

若时间有限，可按以下顺序阅读：

1. Nmap Idle Scan：理解最直观的“前后 IPID 差值”思想。
2. PoPETs 2019：理解哈希碰撞如何让攻击者观察本不属于自己的 IPID 桶。
3. CCS 2020：理解如何把一位连接判定器扩展成端口、SEQ 和 ACK 推断，最终完成劫持。
4. NDSS 2022 Stateful Firewalls：理解随机算法若维护共享保留队列，仍可能泄露状态。
5. ACM CSUR 2025 综述：统一比较不同操作系统机制和防御权衡。

## 9. 对本课程项目的实验建议

为保证实验可控且不误伤外部网络，建议只在隔离虚拟网络内复现：

```text
攻击机 Linux A ──┐
                  ├── Linux 服务器 S
macOS 客户端 C ──┘
```

- Idle Scan 可另设一台采用可控全局 IPID 计数器的实验僵尸 Z，或使用教学用协议栈模拟计数器，不使用公网第三方设备。
- 连接检测实验明确记录服务器内核版本；复现 2019 论文时需要匹配相应旧版本行为。
- 劫持实验只针对自建、无敏感数据的明文 TCP 服务，并在报告中把“漏洞原理验证”和“完整数据注入”分开。
- macOS 负责正常建立客户端连接和抓包验证；IPID 侧信道的泄露点位于特定 Linux 服务器实现，不能把实验结果误写成 macOS 本身存在哈希桶漏洞。
- 每轮至少记录探测前后 IPID、DF、TCP 标志、四元组、是否触发 challenge ACK、背景流量和判断结果，并用多次重复计算准确率、假阳性率和假阴性率。

## 10. 总结

Idle Scan、连接存在性检测和连接劫持不是三个互不相关的技巧，而是对同一侧信道思想的逐步强化：攻击者制造一个依赖隐藏网络状态的协议响应，再通过共享 IPID 状态观察该响应是否发生。防御的核心是维持不同连接、不同目的地址和不同协议处理路径之间的状态隔离，同时阻止源地址伪造和伪造 ICMP 改变协议栈路径。

对本项目而言，最重要的实验结论应表述为：当前 macOS 自身普通输出不提供经典全局计数器或 Linux 哈希桶侧信道；但 macOS 可以作为客户端参与实验，而连接信息由存在缺陷的 Linux 服务器或中间设备泄露。明确“谁产生 IPID、谁共享状态、攻击者观察谁”是避免报告概念混乱的关键。
