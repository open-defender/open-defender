# Open Defender

![coverage](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/fridalif/7fa26c09b8c489d79bbbaf8d53726345/raw/open-defender-coverage.json)
[![GitHub Stars](https://img.shields.io/github/stars/open-defender/open-defender?color=yellow&logo=github)](https://github.com/open-defender/open-defender/stargazers)
[![Release](https://img.shields.io/github/v/release/open-defender/open-defender)](https://github.com/open-defender/open-defender/releases/latest)
[![License](https://img.shields.io/github/license/open-defender/open-defender)](https://github.com/open-defender/open-defender/blob/main/LICENSE)
[![Downloads](https://img.shields.io/github/downloads/open-defender/open-defender/total)](https://github.com/open-defender/open-defender/releases)
![Linux](https://img.shields.io/badge/platform-Linux-blue?logo=linux)
![Architectures](https://img.shields.io/badge/arch-amd64%20%7C%20arm64%20%7C%20386%20%7C%20arm32-blue)
![eBPF](https://img.shields.io/badge/runtime-eBPF-orange)
![EDR](https://img.shields.io/badge/security-EDR-blue)
![Standalone](https://img.shields.io/badge/deployment-standalone-brightgreen)
[![IP-1000 blocker RAM](https://img.shields.io/badge/IP--1000%20blocker%20RAM-24.86%20MiB-brightgreen)](https://github.com/open-defender/open-defender-benchmarks/blob/main/docs/results/ip-1000/README.zh-CN.md)
[![IP-1000 blocker CPU](https://img.shields.io/badge/IP--1000%20blocker%20CPU-6.87%25%20of%20one%20core-brightgreen)](https://github.com/open-defender/open-defender-benchmarks/blob/main/docs/results/ip-1000/README.zh-CN.md)
[![Govulncheck](https://github.com/open-defender/open-defender/actions/workflows/govulncheck.yml/badge.svg?branch=main&event=push)](https://github.com/open-defender/open-defender/actions/workflows/govulncheck.yml)
[![Gosec](https://github.com/open-defender/open-defender/actions/workflows/gosec.yml/badge.svg?branch=main&event=push)](https://github.com/open-defender/open-defender/actions/workflows/gosec.yml)

<p align="center">
  <img src="./open-defender.webp" width="240" alt="Open Defender">
</p>

Open Defender 是一款面向 Linux 服务器的免费开源安全代理，可独立运行，集成了端点检测与响应（EDR）、基于 eBPF 的运行时监控和暴力破解防护。

代理可通过端到端加密的 WebSocket 连接，将多台服务器的事件发送到 [Light Defender Dashboard](https://light-defender.ru/zn/light-defender-dashboard/) 集中查看。可在 `config.yaml` 的 `exporter` 配置段中设置事件导出。即使面板无法访问，代理仍会在本地检测威胁并封禁 IP 地址。详情请参阅[事件导出协议](./CLIENT.zh-CN.md)和 [Open Defender 产品页面](https://light-defender.ru/zn/open-defender/)。

**Light Defender Dashboard 可免费使用。**

## 功能

- **服务管理** - 将代理安装为系统服务。
- **SSH 防护** - 检测并阻止暴力破解攻击。
- **网站防护** - 防范网络侦察和暴力破解攻击。
- **数据库防护** - 防范暴力破解攻击。
- **资源监控** - 在系统过载时识别资源占用较高的进程。
- **基于 eBPF 的运行时防护** - 检测网络侦察、监控命令执行，并可阻止指定用户执行命令。

## 资源使用效率

2026 年 12 月 22 日的 IP-1000 基准测试启用了 Open Defender 1.7.3 的全部监控模块，并使用 generic XDP。测试在配有 1 个 vCPU 的 Ubuntu 24.04 虚拟机上进行，每种模式在包含 1,000 个网络来源的固定负载下运行一次，测量时间为 15 分钟。

负载生成器按计划每秒产生 1,000 条合成日志、10 次 TCP 连接尝试和 10 次命令启动。每类事件中有 10% 被标记为模拟攻击或策略违规，包括 Web 侦察，针对 SSH、Web 应用和数据库的暴力破解，网络侦察，以及尝试启动测试策略禁止的命令。

| 模式 | 平均 CPU 占用率（单核百分比） | 平均内存占用（MiB） |
| --- | ---: | ---: |
| `logger` | 1.44 | 24.23 |
| `blocker` | 6.87 | 24.86 |

内存按服务所属的 cgroup 统计，包含缓存。实际资源占用取决于配置和工作负载。

与 12 月 19 日的测试相比，blocker 模式的内存占用下降了 51%。网络阻断延迟的中位数维持在约 25 毫秒，p95 从约 37 毫秒升至 98 毫秒。两次测试的宿主机和并行工作进程配置不同。

- [Open Defender 基准测试仓库](https://github.com/open-defender/open-defender-benchmarks)
- [IP-1000 报告及 CSV 数据](https://github.com/open-defender/open-defender-benchmarks/blob/main/docs/results/ip-1000/README.zh-CN.md)

## 开发计划

计划加入的安全功能如下。

- [ ] 容器逃逸检测
- [ ] 无文件恶意软件检测
- [ ] 持久化行为检测
- [ ] 反向命令行连接检测
- [ ] 出站防火墙
- [ ] 勒索软件检测
- [ ] 权限提升检测

## 安装

### 快速安装

将适合当前架构的最新版本下载至 `/usr/bin/open-defender`：

```sh
ARCH=$(uname -m)
case "$ARCH" in
  x86_64)        ARCH=amd64 ;;
  i386|i686)     ARCH=386 ;;
  aarch64|arm64) ARCH=arm64 ;;
  armv7l|armv6l) ARCH=arm32 ;;
  *) echo "未知架构：$ARCH"; exit 1 ;;
esac
sudo curl -L -o /usr/bin/open-defender \
  https://github.com/open-defender/open-defender/releases/latest/download/open-defender_$ARCH
sudo chmod +x /usr/bin/open-defender
```

然后将其安装为 systemd 服务并启动：

```sh
sudo open-defender -i
```

服务读取 `/etc/open-defender/config.yaml`；使用 `-t` 检查配置，使用 `-s` 查看已启用的监控器（见下方[使用方法](#使用方法)）。以后可通过 `sudo open-defender -u` 获取新版本。

## 使用方法

```
用法：open-defender [选项]

选项：
  -i, --install    将 open-defender 安装为 systemd 服务并启动
  -u, --update     从最新 GitHub 发行版更新已安装的二进制文件
  -t, --test       检查当前配置后退出
  -s, --status     输出已启用的监控器后退出
  -r, --restart    重启 open-defender 服务
  -h, --help       输出此消息
  -l, --language en|ru|zh      本次运行的消息语言（默认 en）
      --set-language en|ru|zh  保存注释语言并更新 YAML 注释
```

使用 `open-defender -s -l ru` 以俄语查看状态。运行 `sudo open-defender --set-language zh` 将现有配置的注释切换为中文。运行 `sudo open-defender -r` 重启代理，以便下次从控制面板更新配置时保留该语言。

`-t`、`-s` 和 `-h` 无需 root 权限，其他选项需要 root 权限。

### 已启用的监控器 (`-s`)

```sh
open-defender -s
```

```
/etc/open-defender/config.yaml

MONITOR           MODE     ENGINE   SOURCE                   TRIES
ssh_monitor       blocker  syslog   /var/log/auth.log        5 in 300s, ban 900s
database_monitor  logger   journal  postgresql               5 in 300s
resource_monitor  enabled  -        /var/log/open-defender/  cpu 60/90, ram 60/90

disabled: web_recon_monitor, web_brute_monitor
```

保留为 `mode: disabled` 的监控器不会启动，因此只会列在底部。`SOURCE` 是 `syslog` 引擎的日志文件，或 `journal` 与 `docker` 引擎的单元。资源监控器的阈值以 `warning/alert` 显示；值为零的阈值已禁用且不会显示。与 `-t` 一样，配置只会被读取，绝不会被重写。

### 检查配置 (`-t`)

读取 `/etc/open-defender/config.yaml`，一次报告发现的全部问题；若存在任何问题，则以非零状态退出。配置只会被读取，绝不会被重写，因此可安全地在正在运行的安装环境中执行：

```sh
open-defender -t
```

它会检测未知的 `mode` 或 `engine`、无法编译或不含 `(?P<ip>...)` 组的 `pattern`、无法读取的 `log_path`、缺失的 `unit_name`、值为零的 `tries`、`window_seconds` 或 `ban_seconds`、高于 `alert` 的 `warning` 阈值，以及 `ip_whitelist` 中不是地址的条目。保留为 `disabled` 的监控器会被跳过，因为它不会启动。

### 更新 (`-u`)

```sh
sudo open-defender -u
```

最新版本取自仓库中的 [version.txt](./version.txt)，架构则从正在运行的二进制文件获取（`amd64`、`386`、`arm64`、`arm32`）；两者均作为建议值提供：按空行接受建议，输入任何内容则覆盖建议。如果任一值无法确定，程序会直接询问。

随后将从 `https://github.com/open-defender/open-defender/releases/download/<version>/open-defender_<arch>` 获取发行版，停止服务，替换 `/usr/bin/open-defender` 的二进制文件，再重新启动服务。下载发生在停止服务之前；先前的二进制文件会被保留，若新版本无法启动则会恢复。

### 重启 (`-r`)

```sh
sudo open-defender -r
```

## 命令执行控制

`ebpf_monitors.user_command_controller` 通过 BPF LSM（`bprm_check_security`）检查执行尝试。需要启用 BTF 和 BPF LSM 的 Linux，代理必须以 root 身份在宿主机初始用户命名空间运行。控制器启动或更新失败时会记录错误并卸载控制器，其他监控器继续运行。

```yaml
ebpf_monitors:
  user_command_controller:
    mode: logger
    block_type: positive
    target_users_ids: ["1000"]
    target_commands: ["curl", "wget"]
```

- `mode` 可选 `disabled`、`logger` 或 `blocker`。省略该配置段会禁用控制器，重新加载配置时也一样。
- UID 相对于进程的用户命名空间。命令按可执行文件 basename 匹配，最多 63 字节；配置中的路径会转换为 basename。不产生独立 exec 的 shell 内置命令不受监控。
- 两个列表均非空时，用户和命令必须同时匹配。空列表不限制对应条件；两个列表都为空时不匹配任何尝试。
- `positive` 选择匹配列表的尝试；`negative` 选择其余尝试。因此两个列表都为空时，`negative` 选择所有尝试，但下述无条件例外仍然有效。
- `logger` 允许选中的尝试并产生 **严重（4）** 事件，不确认执行是否成功。`blocker` 以 `EPERM` 拒绝选中的尝试并产生 **高（3）** 事件。其他尝试不产生事件。

**Root 始终排除，且不产生事件：** 宿主机或容器用户命名空间中的 real UID 或 effective UID 为 0 时，无论配置如何都绕过策略。在列表中添加 UID 0 不会取消此例外。

未知的用户或挂载命名空间允许所有尝试，不产生事件。发现扫描在附加前运行，之后每 150 秒执行一次，扫描不会重叠。每个新发现的命名空间还会获得 150 秒的配置时间，包括代理启动时已存在的命名空间。每个 Docker 容器通过独立的挂载命名空间获得自己的等待期，即使它共享宿主机的用户命名空间。两个命名空间都就绪后才启用策略。在等待和策略生效期间持有命名空间描述符，防止编号被重复使用。不包含 UID 0 映射的非空 UID map 仍对其他用户应用策略；尚未初始化的空 UID map 在发现最终映射前保持不受限制。Root 始终排除。

在支持 BPF LSM 和用户命名空间的 Linux 测试主机上运行：

```sh
sudo go test -tags integration ./pkg/ebpfmonitors -run '^TestCommandControllerLSM$' -v
```

集成测试仅在其私有用户命名空间启用策略，验证未知命名空间、阻止、logger 事件及映射到非零宿主机 UID 的容器 root。仅通过编译不能证明 LSM 行为正确。

## 代理协议

代理与导出器端点通过 WebSocket 交换的消息、信封格式、加密方式及全部操作均记录在 [CLIENT.zh-CN.md](./CLIENT.zh-CN.md) 中。

## 构建

需要 Go 1.25+ 和 C 编译器（`gcc`），因为 SQLite 驱动程序是 cgo 包。

将二进制文件构建到 `build/open-defender`：

```sh
make build
```

### 测试

```sh
make test          # 运行全部测试
make test-verbose  # 同上，并输出每个测试的结果
make test-race     # 在竞态检测器下运行测试
make cover         # 运行测试并输出按函数统计的覆盖率报告
make cover-html    # 同上，然后在浏览器中打开覆盖率报告
make vet           # 运行 go vet
make check         # go vet + 测试
make sec-test      # 运行 govulncheck 和 gosec
make clean         # 删除构建产物并清除测试缓存
```

运行 `make sec-test` 前，请安装 `govulncheck` 和 `gosec`，并确保两者都在 `PATH` 中。

## Linux 安全工具对比

✓ 原生支持　× 无原生支持　~ 部分支持或需要额外组件

| 功能 | Open Defender | Fail2Ban | CrowdSec | Falco | Wazuh |
| --- | :---: | :---: | :---: | :---: | :---: |
| 安全日志分析 | ✓ | ✓ | ✓ | ~ | ✓ |
| 暴力破解防护 | ✓ | ✓ | ✓ | × | ✓ |
| 自动封禁 IP 地址 | ✓ | ✓ | ~ | ~ | ✓ |
| 基于 eBPF 的运行时监控 | ✓ | × | × | ✓ | × |
| 检测可疑系统活动 | ✓ | ~ | ~ | ✓ | ✓ |
| 按策略阻止命令执行 | ✓ | × | × | × | × |
| 自动响应 | ✓ | ✓ | ~ | ~ | ✓ |
| CPU 和内存使用率监控 | ✓ | × | × | × | ~ |
| 集中式管理面板 | ~ | ~ | ~ | ~ | ✓ |
| 基于社区情报的恶意 IP 封禁列表 | × | × | ✓ | × | × |
| 文件完整性监控（FIM） | × | × | × | × | ✓ |
| 核心功能可在没有管理服务器的情况下运行 | ✓ | ✓ | ✓ | ✓ | × |
| 单个代理即可检测并阻断威胁 | ✓ | ✓ | ~ | ~ | × |
| 主要用途 | 独立防护 Linux 服务器 | 防止网络服务遭到暴力破解 | 依托社区情报保护面向互联网的服务 | 基于规则检测运行时威胁 | 集中式 SIEM/XDR、安全审计和事件调查 |

Open Defender 将事件导出到独立的 Light Defender Dashboard。CrowdSec 通过 bouncer 组件执行 IP 封禁。Falco 可通过 Falco Talon 响应 Kubernetes 中的威胁。Wazuh 可通过配置系统命令来采集资源指标。

Open Defender 和 Fail2Ban 在主机上各以单个服务运行。上表比较的是部署架构和功能，未纳入性能测试数据。同一项功能在不同工具中的覆盖范围可能有所不同。

**项目文档** · [Open Defender](https://light-defender.ru/zn/open-defender/docs/) · [Fail2Ban](https://github.com/fail2ban/fail2ban) · [CrowdSec](https://docs.crowdsec.net/) · [Falco](https://falco.org/docs/) · [Wazuh](https://documentation.wazuh.com/)

## 许可证

Copyright (c) 2026 Fridalif

Open Defender 采用 [GNU 通用公共许可证第 3 版](LICENSE)（`GPL-3.0-only`）。
