# IPv4 IPID 分配机制与侧信道安全研究

课程项目 **《IPID 侧信道漏洞威胁分析》** 的材料归档：macOS 15.6 的 IPID 分配机制调研与五组本机实验、Linux 4.15 的连接存在性侧信道验证（40 组）、统计分析与抓包证据，以及报告、汇报 PPT 和完整小组汇报材料。

> 所有实验都在本机回环或隔离的 QEMU/netns 环境中完成，不涉及公网目标，也不包含真实网络攻击复现。

## 核心结论

| 对象 | 实验/版本 | 结论 |
|---|---|---|
| macOS 15.6（XNU 11417.140.69） | 机制调研 + 五组本机实验 | 原子报文 IPID = 0，非原子报文由 `ip_randomid(packet_salt)` 随机生成；旧版 4096 项保留队列已在 XNU 8019.61.5 移除 → **没有全局计数器，不构成泄露端** |
| macOS 15.6 | TCP 连接存在性负对照（40 轮 / 120 个测量轮次） | 响应类型会在 challenge ACK 与 RST 之间变化，但响应 IPID 恒 0，Δ 120/120 = 0 → **不能作为 Idle Scan 僵尸，也测不出连接存在性** |
| Linux 4.15.0-20 | 同桶观察者 + 40 组 present/absent | **连接存在性侧信道存在**：TP=20、TN=20、FP=FN=0，准确率 1.0，Wilson 95% [0.912, 1.0] |
| 版本边界 | 同一 Ubuntu 18.04，4.15.0-212 vs 4.15.0-20 | 4.15.0-212 无连接 RST IPID=0，校准失败；4.15.0-20 保留哈希桶 → **补丁级别比主版本号更关键** |

### 关键数字

- **macOS mechanism**：4096 个 DF=0 报文全部非零，3949 个唯一值、153 对碰撞；1000 个 DF=1 报文全部为 0。
- **macOS tcp**：40 轮 present/absent，120 个完整测量轮次；240 个观察者 RST 与 819 个服务器响应 IPID 全为 0，Δ 全为 0。
- **macOS crossflow**：60 轮，全局计数器命中 0/60，KS p=0.594。
- **macOS reassembly / fragmentation**：重组正序 5/5、倒序 5/5、错配 0/5（仅语义校验）；32 KB 报文在 lo0 上未真正分片，DF=1 全 EMSGSIZE（只作限制，不作证据）。
- **Linux 校准**：8192 个候选地址，第 4445 个命中同桶观察者 `10.77.33.93`；baseline 10/10 Δ=1，burst 10/10 Δ=5。
- **Linux 40 组**：中位时延 613.958 ms，p95 621.962 ms；每组 30 个探测包，共 1200 个；pcap 2176 帧、808 个 RST。
- **未做/边界**：TCP 劫持需要 4.18+ 且未打 CVE-2020-36516 补丁的内核，本次未做；分片和不同目的地址实验无有效数据；结论限于隔离环境中的机制验证。

## 仓库结构

```
.
├── README.md
├── reports/                         # 主要报告与文档（便于直接阅读）
│   ├── IPID侧信道漏洞威胁分析_项目立项书.docx / .pdf
│   ├── IPID_C章节_20261208.docx / .pdf
│   ├── macOS_IPID机制调研与本机分析.md
│   └── IPID三类侧信道攻击解读与文献综述.md
├── presentations/                   # 汇报 PPT
│   ├── IPID_C工作汇报_4页_20261228.pptx   # 本人汇报部分（4 页）
│   └── group3_IPID_v5_final.pptx          # 完整小组汇报（22 页）
├── handoff/                         # 完整交接包（原始数据、脚本、模板、校验）
│   ├── README_WINDOWS.md
│   ├── 迁移清单.md
│   ├── SHA256SUMS.txt
│   ├── outputs/
│   │   ├── IPID_C工作包/            # 报告、Linux 脚本、交接数据、测试
│   │   ├── IPID_C_本机成果_20261201/ # macOS 五组实验原始 pcap / CSV / 图表
│   │   └── IPID_IdleScan_20261208/  # Idle Scan 教学僵尸扩展备份
│   └── tmp/                         # 立项书生成脚本、早期数据和 XNU 源码快照
└── archive/
    └── ipid_handoff_20261208_updated.zip   # 交接包压缩归档
```

## 文档

- [项目立项书（Word）](reports/IPID侧信道漏洞威胁分析_项目立项书.docx) / [PDF](reports/IPID侧信道漏洞威胁分析_项目立项书.pdf)
- [C 章节报告（Word）](reports/IPID_C章节_20261208.docx) / [PDF 预览](reports/IPID_C章节_20261208.pdf)
- [macOS IPID 机制调研与本机分析](reports/macOS_IPID机制调研与本机分析.md)
- [IPID 三类侧信道攻击解读与文献综述](reports/IPID三类侧信道攻击解读与文献综述.md)
- 详细运行说明见 [handoff/README_WINDOWS.md](handoff/README_WINDOWS.md)，产物索引见 [handoff/迁移清单.md](handoff/迁移清单.md)。

## 汇报 PPT

- [IPID_C工作汇报_4页_20261228.pptx](presentations/IPID_C工作汇报_4页_20261228.pptx)：本人在小组汇报中的 4 页部分（macOS 机制、五组实验、Linux 方法、40 组结果与结论）。
- [group3_IPID_v5_final.pptx](presentations/group3_IPID_v5_final.pptx)：完整小组汇报，包含 Windows Idle Scan、macOS/Linux、防御方案和分配优化四部分。

## 数据与复现

### 数据位置

- **macOS**：`handoff/outputs/IPID_C_本机成果_20261201/`
  - `data/*/capture.pcap`、`events.json`、`environment.json`：五组实验原始采集
  - `derived/packets_*.csv`、`summary.json`、`tcp_rounds.csv`、`tcp_trials.csv`：逐包/试验级派生数据
  - `figures/*.png`：实验图
  - `scripts/macos_local_suite.py`、`analyze_local.py`：采集与分析脚本
- **Linux**：`handoff/outputs/IPID_C工作包/handoff/`
  - `trials_linux.csv`、`trials_linux_summary.json`、`environment.csv`
  - `pcap/linux-4.15.0-20-generic-20261208-0830.pcap`、`pcap/linux_rst.csv`
- **Linux 脚本**：`handoff/outputs/IPID_C工作包/scripts/`
  - 拓扑：`lab_topology.sh`；静默对端：`lab_tcp_peer.py`
  - 校准：`find_collision.py` / `fast_calibrate.py`
  - 试验：`connection_probe.py`；统计：`analyze.py`
  - 一键运行：`run_lab.sh`
- **Idle Scan 扩展**：`handoff/outputs/IPID_IdleScan_20261208/`（受控教学僵尸，40/40；不进入汇报正文）

### 校验与测试

```bash
cd handoff
sha256sum -c SHA256SUMS.txt

# 离线单元测试
python3 -m unittest discover -s 'outputs/IPID_C工作包/tests' -v
```

### 重新运行 Linux 实验

实验需要真实的 Linux 4.15–4.17 内核（WSL2 宿主内核不适用；本次使用 QEMU/KVM 中 Ubuntu 18.04 + 4.15.0-20-generic），拓扑全部在单台虚拟机内的 network namespace 中隔离完成：

```bash
sudo bash handoff/outputs/IPID_C工作包/scripts/lab_topology.sh up
sudo bash handoff/outputs/IPID_C工作包/scripts/run_lab.sh
```

更详细的分步命令、参数和环境注意事项见 [handoff/README_WINDOWS.md](handoff/README_WINDOWS.md)。

## 说明与声明

- 本项目为课程作业与研究性实验，不提供任何攻击工具或真实网络攻击指导。
- 所有实验限定在本机回环（`lo0`，127.0.0.1）或单 VM 内部隔离的 `10.77.0.0/16` 网络，不访问公网目标。
- 实验结论是机制层面的验证，受隔离拓扑、单内核版本和 40 组样本量限制，不等同于公网攻击成功率；具体边界见报告第 7 节。
- 原始交接包保留了文件路径和校验清单，便于逐项复核数据与图表。
