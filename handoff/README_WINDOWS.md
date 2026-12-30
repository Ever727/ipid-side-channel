# IPID 侧信道项目 — 交接包

打包时间：2026-12-08
用途：把 macOS 侧已完成的成果与 Linux 实验脚本带到 Windows + Linux 虚拟机环境继续做。
来源工程：`/Users/ever727/.zcode/workspace/default/`（目录结构原样保留，报告里的相对路径仍然有效）。

## 一、包里有什么

| 路径 | 内容 |
|---|---|
| `迁移清单.md` | 全部产物的索引、已知缺口、复跑命令 |
| `outputs/IPID侧信道漏洞威胁分析_项目立项书.docx` | 一页 A4 立项书（定稿） |
| `outputs/IPID_C工作包/macos机制调研/` | macOS 机制调研与本机验证报告（含五组 macOS 实验 + 5.8 节 Linux 4.15 正面实验） |
| `outputs/IPID_C工作包/IPID_C章节_20261208.docx` | C 章节 Word 版（macOS + Linux，含 5 张图；目录域首次打开时在 Word 中更新）；同名 `.pdf` 为预览版 |
| `outputs/IPID_C工作包/IPID_C工作汇报_4页_20261228.pptx` | 4 页汇报版 PPT（沿用参考 PPT 的清华紫主题：紫顶栏 + 校徽 + 表格 + 示意图 + 浅紫提示框；聚焦 TCP 连接存在性检测；页面直接给出 macOS 负对照与 Linux 侧信道存在结论；带适中讲稿） |
| `outputs/IPID_C工作包/IPID三类侧信道攻击解读与文献综述.md` | 三类攻击解读 + 11 篇补充论文 |
| `outputs/IPID_C工作包/handoff/` | 按 templates 表头导出的交接数据（5 次 macOS 运行 / 7409 包 / 115 轮 + Linux 4.15 的 40 组试验、summary 与 pcap）+ `说明.md` |
| `outputs/IPID_C工作包/templates/` | 组内共用的三张表头 |
| `outputs/IPID_C工作包/scripts/` | **Linux 实验脚本**：环境自检、拓扑、静默对端、校准（`find_collision.py` 与 `fast_calibrate.py`）、试验、统计，以及一键驱动 `run_lab.sh` |
| `outputs/IPID_IdleScan_20261208/` | Idle Scan 教学僵尸实验：40 组 open/closed（40/40）、pcap、图、脚本与说明（扩展备份，不进入 C 汇报 PPT） |
| `outputs/IPID_C工作包/tests/` | 离线单测（4 项） |
| `outputs/IPID_C_本机成果_20261201/` | macOS 五组实验的原始 pcap、逐包 CSV、summary.json，以及五张图（macOS 三张 + Linux 两张） |
| `tmp/ipid_proposal/` | 立项书生成脚本、字体配置、定稿 PDF 与首页预览 |
| `tmp/ipid_member_c/` | 早期 4096 报文实测数据（已被正式数据集取代，留作对照） |
| `tmp/ipid_c_final/` | 与本机内核对应的 XNU `ip_id.c` 源码快照 |
| `SHA256SUMS.txt` | 传输后校验用 |

已排除：`__pycache__`、`.DS_Store`、`fontcache`，以及 211 MB 的 `deps/`（matplotlib/scipy，需要时重装）。

## 二、解压

Windows 资源管理器直接双击 zip 通常可以；如果中文目录名显示为乱码，改用 7-Zip，或者在 Linux 虚拟机里解 tar 包：

```bash
tar xzf ipid_handoff_20261208.tar.gz
```

校验完整性（可选）：

```bash
cd ipid_handoff_20261208 && sha256sum -c SHA256SUMS.txt
```

## 三、Windows 环境的三条注意事项

**1. 不要在 WSL2 的内核里直接跑实验。** WSL2 共用 Windows 的现代内核（本机 6.6），无连接 RST 的 IPID 早已改成 0，`find_collision.py` 的预检必然失败。必须用真正的 Linux 4.15–4.17 内核；可以用 WSL2 作宿主，在里面用 QEMU/KVM 跑一台 4.15 guest（2026-12-08 实测路径），但实验本身要在 guest 内核里执行。

**2. 虚拟机架构无所谓。** x86_64 的 Ubuntu 18.04 比 arm64 更好找镜像。IPID 分配代码与架构无关。

**3. 虚拟机的网络模式随便配，不需要桥接。** `lab_topology.sh` 是在**一台虚拟机内部**用 network namespace 搭的隔离拓扑（bridge + 三个 netns，10.77.0.0/16，无上行链路）。宿主怎么联网与实验无关，也不会碰你的局域网。

另外两点小事：

- 脚本使用 LF 换行。用编辑器改过之后别让 Windows 存成 CRLF，否则 `bash` 会报 `$'\r': command not found`。
- 不用 `chmod +x`，直接 `bash xxx.sh` 或 `python3 xxx.py` 调用即可。

## 四、在 Linux 虚拟机里跑起来

先做环境自检，它会逐条告诉你缺什么：

```bash
bash outputs/IPID_C工作包/scripts/check_lab_env.sh
```

自检通过后，一条命令跑完 40 组：

```bash
sudo bash outputs/IPID_C工作包/scripts/run_lab.sh
```

它依次完成：建拓扑 → 起静默 server → 抓包 → 校准（8192 个候选）→ 随机排布的 40 组 present/absent → 统计 → 清理。产物是 `handoff/trials_linux.csv`、`handoff/trials_linux_summary.json` 和 `handoff/pcap/`。

可调参数（环境变量）：`TRIALS`、`Q`、`LIMIT`、`COND`、`RUN_ID`、`OUT`、`CAL`、`PCAP`。

```bash
TRIALS=60 Q=8 sudo -E bash outputs/IPID_C工作包/scripts/run_lab.sh
```

`run_lab.sh` 此前只做了语法检查和失败路径测试；2026-12-08 已在真实 Linux 4.15 上按分步命令跑通整套实验，并同步修正了 `run_lab.sh` 的已知问题（见第四节实测记录），但 `run_lab.sh` 本身尚未重新端到端执行。如果它中途失败，按下面的分步命令逐段执行——每一步都是独立的，可以单独重跑。

### 分步执行

```bash
# 0) 依赖（Ubuntu 18.04 自带的 python3 是 3.6，scapy 需锁版本）
sudo apt update
sudo apt install -y python3 python3-pip libpcap0.8 tcpdump iproute2
pip3 install "scapy==2.4.5"

# 1) 建拓扑（需要 root；脚本会拒绝覆盖已存在的 ipc-* 资源）
sudo bash outputs/IPID_C工作包/scripts/lab_topology.sh up
# 输出：S=10.77.0.1  C=10.77.0.2  M=10.77.0.3，且没有默认路由

# 2) 起静默 TCP 对端（run_lab.sh 会自动做；手动执行时）
sudo ip netns exec ipc-s python3 outputs/IPID_C工作包/scripts/lab_tcp_peer.py server \
  --bind 10.77.0.1 --port 41000 --hold 3600 &
# 每组 present 试验前起 client，试验结束后 kill
sudo ip netns exec ipc-c python3 outputs/IPID_C工作包/scripts/lab_tcp_peer.py client \
  --bind 10.77.0.2 --port 41001 --peer 10.77.0.1 --peer-port 41000 --hold 8 &

# 3) 校准碰撞地址（必须在 ipc-m 里跑，且 cwd 为 scripts/）
cd outputs/IPID_C工作包/scripts
sudo ip netns exec ipc-m python3 find_collision.py --limit 8192 --out /tmp/calibration.json
cd -

# 4) 跑单轮试验
sudo ip netns exec ipc-m python3 outputs/IPID_C工作包/scripts/connection_probe.py trial \
  --iface eth0 --lab-cidr 10.77.0.0/16 \
  --server 10.77.0.1 --client 10.77.0.2 \
  --observer <calibration.json 里的 observer> --q 4 \
  --calibration /tmp/calibration.json \
  --truth present --condition quiet --run-id linux-4.15-01 \
  --out outputs/IPID_C工作包/handoff/trials_linux.csv

# 5) 记录环境（每个配置一行，写进共享的 environment.csv）
python3 outputs/IPID_C工作包/scripts/record_environment.py \
  --run-id linux-4.15-01 --observer <observer> \
  --pcap-file outputs/IPID_C工作包/handoff/pcap/run01.pcap

# 6) 统计
python3 outputs/IPID_C工作包/scripts/analyze.py trials \
  outputs/IPID_C工作包/handoff/trials_linux.csv --out /tmp/linux_trials_summary.json

# 7) 收尾
sudo bash outputs/IPID_C工作包/scripts/lab_topology.sh down
```

抓包放在宿主命名空间的 bridge 上，三个节点一个不漏：

```bash
sudo tcpdump -i ipc-br -n -w run01.pcap 'net 10.77.0.0/16'
```

### 2026-12-08 实测记录

在 Windows 11 + WSL2（Ubuntu 22.04 宿主）中用 QEMU 6.2/KVM 启动 Ubuntu 18.04.6 cloud image，guest 内核为 `4.15.0-20-generic`。40 组 present/absent 试验结果：TP=20、TN=20、FP=FN=0、unknown=0，准确率 1.0（Wilson 95% [0.912, 1.0]），中位时延 613.958 ms，每组 30 个探测包。数据在 `handoff/trials_linux.csv`、`trials_linux_summary.json` 与 `pcap/linux-4.15.0-20-generic-20261208-0830.pcap`。

实测中修复/注意：

1. **内核补丁级别**：Ubuntu 18.04 的 `4.15.0-212` 实测已表现为 4.18 之后的行为（无连接 RST IPID=0，可能是安全补丁回移），观察者差分恒为 0，校准失败；`4.15.0-20`（2018-04）仍保留哈希桶行为。不要只看主版本号。
2. **`run_lab.sh` 的 `make_truths()`**：`local n=$1 half=$(( n / 2 )) k` 在 `set -u` 下报 `n: unbound variable`，已拆成三条 `local`。否则 TRUTHS 为空，脚本会卡在等 tcpdump。
3. **`lab_tcp_peer.py` 的固定源端口**：客户端正常 FIN 关闭后，下次 `connect()` 在同一 4 元组上要等约 1 秒（SYN 重传），而 `run_lab.sh` 只等 0.4 秒，present 轮会假阴性。已加 `SO_LINGER(1,0)`，用 RST 关闭，后续连接恢复 0.1 ms 级。
4. **校准速度**：原 `find_collision.py` 8192 候选约需 2 小时；新增 `fast_calibrate.py`（批量加地址 + 单 sniffer）后约 15 分钟完成，输出格式兼容。
5. 本次数据由分步命令产生；`run_lab.sh` 已同步修正 `make_truths`、客户端 `SO_LINGER`、改用 `fast_calibrate.py` 并延长 server hold，但未在真实 Linux 上重新端到端执行。

### Idle Scan 教学僵尸（2026-12-08）

在同一个 4.15 guest 的 netns 拓扑上，用 **controlled teaching zombie**（scapy 全局 IPID 计数器）完成 40 组 open/closed 试验：TP=20、TN=20、FP=FN=0、unknown=0，准确率 1.0（Wilson 95% [0.912, 1.0]），中位 359.400 ms，每组 3 个攻击者报文（共 120），僵尸 RST 100 个；open delta=2，closed delta=1。数据、pcap、图与脚本在 `outputs/IPID_IdleScan_20261208/`，详见其中的 `说明.md`。

注意：这是教学僵尸，不是 4.15 原生 IPID。4.15 的无连接 IPID 按哈希桶递增，不能直接当经典 Idle Scan 僵尸；要用 4.15 原生 IPID 得先做哈希碰撞变种（未做）。

## 五、注意事项（按优先级）

1. **`find_collision.py` 的默认候选池 256 太小。** 桶数是内核源码里的固定常量（`net/ipv4/ip_id.c` 的 `IP_IDENTS`，量级 2×10³）。若桶数为 2048，256 个候选命中率只有约 12%，8192 个约 98%。`run_lab.sh` 默认已经用 8192；手动跑时记得 `--limit 8192`。8192 用原脚本约 2 小时，建议改用 `fast_calibrate.py`（输出格式相同，约 15 分钟）。
2. **重启或改地址后必须重新校准。** 哈希密钥每次启动都变，`calibration.json` 1 小时过期。
3. **对端必须完全静默。** `lab_tcp_peer.py` 已按此设计：accept 之后不读不发、不设 keepalive、不打印到网络。如果换成自己的实现，注意任何应用层心跳、日志上报、健康检查都会让桶计数器多加 1，直接把校准作废。
4. **分片实验需要在真实网卡上重做。** macOS 的 `lo0` 上 32 KB 报文没有真正分片（MF=0、单帧 32028 字节），报告第 5.6 节已如实标注为"实验未达成"。
5. **C 章节 Word 版已生成**：`outputs/IPID_C工作包/IPID_C章节_20261208.docx`；同名 `.pdf` 为 LibreOffice 渲染的预览版。目录是 Word 域，首次打开时右键“更新域”即可生成页码；正文页脚为 PAGE 域，也会随更新刷新。
6. **旧包重新解压后要应用本节的修正**（`make_truths`、客户端 `SO_LINGER`、`run_lab.sh` 改用 `fast_calibrate.py` 并延长 server hold）；本包已包含修正，见第四节实测记录。

## 六、这个包解决不了的事

- 连接存在性检测已在 4.15.0-20 上跑通；Idle Scan 已用受控教学僵尸完成 40/40（`outputs/IPID_IdleScan_20261208/`）；4.17/4.18+ 的版本边界、真实链路、TCP 劫持仍未做。
- 劫持实验需要另一个内核（4.18 之后引入混合分配、且未打 CVE-2020-36516 补丁），4.15 上做不出来。
- **Idle Scan 需要僵尸的 IPID 全局递增**；Linux 4.15 的无连接 IPID 是按哈希桶递增，不能直接当经典 Idle Scan 僵尸。本包已附带受控教学僵尸实验（40/40）；4.15 原生 IPID 的哈希碰撞变种未做。
- 所有实验只证明机制，不等于对真实网络的攻击复现。
