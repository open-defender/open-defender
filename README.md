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
[![IP-1000 blocker RAM](https://img.shields.io/badge/IP--1000%20blocker%20RAM-24.86%20MiB-brightgreen)](https://github.com/open-defender/open-defender-benchmarks/blob/main/docs/results/ip-1000/README.md)
[![IP-1000 blocker CPU](https://img.shields.io/badge/IP--1000%20blocker%20CPU-6.87%25%20of%20one%20core-brightgreen)](https://github.com/open-defender/open-defender-benchmarks/blob/main/docs/results/ip-1000/README.md)
[![Govulncheck](https://github.com/open-defender/open-defender/actions/workflows/govulncheck.yml/badge.svg?branch=main&event=push)](https://github.com/open-defender/open-defender/actions/workflows/govulncheck.yml)
[![Gosec](https://github.com/open-defender/open-defender/actions/workflows/gosec.yml/badge.svg?branch=main&event=push)](https://github.com/open-defender/open-defender/actions/workflows/gosec.yml)

<p align="center">
  <img src="./open-defender.webp" width="240" alt="Open Defender">
</p>

Open Defender is a free, open-source, standalone security agent for Linux servers, combining endpoint detection and response (EDR), eBPF runtime monitoring, and brute-force prevention.

The agent can send events from multiple servers to [Light Defender Dashboard](https://light-defender.ru/en/light-defender-dashboard/) over an end-to-end encrypted WebSocket connection. Set up event export in the `exporter` section of `config.yaml`. The agent continues detecting threats and blocking IPs locally if the dashboard is unavailable. See the [export protocol](./CLIENT.md) and the [Open Defender product page](https://light-defender.ru/en/open-defender/).

**Light Defender Dashboard is free to use.**

## Features

- **Service Management** - system service installation.
- **SSH Protection** - brute-force attack detection and prevention.
- **Web Protection** - reconnaissance and brute-force protection.
- **Database Protection** - brute-force protection.
- **Resource Monitoring** - identification of resource-intensive processes during system overload.
- **eBPF Runtime Security** - network reconnaissance detection, command execution monitoring and user-specific command blocking.

## Resource Efficiency

The 22 December 2026 IP-1000 benchmark measured Open Defender 1.7.3 with all monitors enabled and generic XDP. Each mode ran once for 15 minutes under a fixed load with 1,000 network sources on an Ubuntu 24.04 VM with one vCPU.

The generator scheduled 1,000 synthetic log lines, 10 TCP connection attempts, and 10 command launches per second. It marked 10% of each stream to simulate attacks or policy violations. The workload included web reconnaissance, brute-force attempts against SSH, web applications and databases, network reconnaissance, and attempts to run commands prohibited by the test policy.

| Mode | Average CPU (% of one core) | Average memory (MiB) |
| --- | ---: | ---: |
| `logger` | 1.44 | 24.23 |
| `blocker` | 6.87 | 24.86 |

Memory is measured for the service cgroup and includes cache. Resource usage varies with configuration and workload.

Compared with the 19 December run, blocker memory fell by 51%. Median network blocking latency held near 25 ms and p95 rose from about 37 to 98 ms. The two runs used different host and worker configurations.

- [Open Defender Benchmarks](https://github.com/open-defender/open-defender-benchmarks)
- [IP-1000 report and CSV](https://github.com/open-defender/open-defender-benchmarks/blob/main/docs/results/ip-1000/README.md)

## Roadmap

Planned security capabilities:

- [ ] Container escape detection
- [ ] Fileless malware detection
- [ ] Persistence detection
- [ ] Reverse shell detection
- [ ] Outbound firewall
- [ ] Ransomware detection
- [ ] Privilege escalation detection

## Installation

### Quick install

Fetch the latest release for your architecture into `/usr/bin/open-defender`:

```sh
ARCH=$(uname -m)
case "$ARCH" in
  x86_64)        ARCH=amd64 ;;
  i386|i686)     ARCH=386 ;;
  aarch64|arm64) ARCH=arm64 ;;
  armv7l|armv6l) ARCH=arm32 ;;
  *) echo "Unknown architecture: $ARCH"; exit 1 ;;
esac
sudo curl -L -o /usr/bin/open-defender \
  https://github.com/open-defender/open-defender/releases/latest/download/open-defender_$ARCH
sudo chmod +x /usr/bin/open-defender
```

Then install it as a systemd service and start it:

```sh
sudo open-defender -i
```

The service reads `/etc/open-defender/config.yaml`; check it with `-t` and see the active monitors
with `-s` (see [Usage](#usage) below). Later releases are picked up with `sudo open-defender -u`.

## Usage

```
Usage: open-defender [options]

Options:
  -i, --install    install open-defender as a systemd service and start it
  -u, --update     update the installed binary from the latest github release
  -t, --test       check the current config and exit
  -s, --status     print the monitors that are turned on and exit
  -r, --restart    restart the open-defender service
  -h, --help       print this message
  -l, --language en|ru|zh      Message language for this run (default en)
      --set-language en|ru|zh  Save the language and refresh YAML comments
```

Use `open-defender -s -l ru` for status in Russian. Run `sudo open-defender --set-language zh` to switch comments in the existing configuration to Chinese. Restart the agent with `sudo open-defender -r` to keep that language when the dashboard next updates the configuration.

Neither `-t`, `-s` nor `-h` needs root, the rest do.

### The monitors that are turned on (`-s`)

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

A monitor left at `mode: disabled` is never started, so it is only named at the bottom. `SOURCE` is
the log file of the `syslog` engine or the unit of the `journal` and `docker` ones. The limits of the
resource monitor are printed as `warning/alert`, the ones left at zero are turned off and are left
out. Like `-t`, the config is only read, never rewritten.


### Checking the config (`-t`)

Reads `/etc/open-defender/config.yaml`, reports every problem it finds at once and exits with a
non-zero status when there is any. The config is only read, never rewritten, so it is safe to run
against a live installation:

```sh
open-defender -t
```

It catches an unknown `mode` or `engine`, a `pattern` that does not compile or that has no
`(?P<ip>...)` group, a `log_path` that cannot be read, a missing `unit_name`, a zero `tries`,
`window_seconds` or `ban_seconds`, a `warning` limit above its `alert`, and an address in
`ip_whitelist` that is not an address. A monitor left `disabled` is skipped, as it is never started.

### Updating (`-u`)

```sh
sudo open-defender -u
```

The latest version is taken from [version.txt](./version.txt) of the repository and the
architecture from the running binary (`amd64`, `386`, `arm64`, `arm32`); both are offered as a
suggestion that an empty line accepts and anything typed overrides. Should either of them fail to be
worked out, it is asked for outright.

The release is then fetched from
`https://github.com/open-defender/open-defender/releases/download/<version>/open-defender_<arch>`,
the service is stopped, the binary at `/usr/bin/open-defender` is swapped and the service is started
back. The download happens before the service is stopped, and the previous binary is kept aside and
put back should the new one fail to start.

### Restarting (`-r`)

```sh
sudo open-defender -r
```

## Command execution control

`ebpf_monitors.user_command_controller` checks execution attempts through BPF LSM (`bprm_check_security`). It requires Linux with BTF and active BPF LSM, and the agent must run as root in the initial host user namespace. Controller startup or update errors are logged and detach the controller; other monitors continue running.

```yaml
ebpf_monitors:
  user_command_controller:
    mode: logger
    block_type: positive
    target_users_ids: ["1000"]
    target_commands: ["curl", "wget"]
```

- `mode`: `disabled`, `logger`, or `blocker`. Omitting the section disables the controller, including on configuration reload.
- User IDs refer to the process user namespace. Commands match executable basenames, up to 63 bytes; configured paths are reduced to basenames. Shell builtins without a separate exec are not monitored.
- When both lists are set, both the user and command must match. An empty list imposes no condition on that criterion; two empty lists match nothing.
- `positive` selects list matches; `negative` selects everything except those matches. With two empty lists, `negative` selects all attempts except the unconditional exclusions below.
- `logger` permits selected attempts and reports **Critical (4)** events. These are execution attempts, without confirmation of successful execution. `blocker` denies selected attempts with `EPERM` and reports **High (3)** events. Other attempts are not reported.

**Root is always excluded and never reported:** real or effective UID 0 on the host or inside a container user namespace bypasses the policy regardless of configuration. Listing UID 0 does not override this exclusion.

Unknown user or mount namespaces permit all attempts without events. Discovery runs before attachment and then every 150 seconds, without overlapping scans. Each newly discovered namespace receives another 150 seconds for setup before policy is enabled, including namespaces present at agent startup. Each Docker container has a separate mount namespace, so it receives its own grace period even when sharing the host user namespace. Enforcement starts only when both namespaces are ready. Namespace descriptors remain pinned during the grace period and enforcement to prevent inode reuse. A nonempty UID map without UID 0 still receives policy for its other users; an uninitialized empty map remains unrestricted until discovery reads its final mapping. Root is always excluded.

On a test Linux host with BPF LSM and user namespace support, check unknown namespaces, blocking, logger events, and container root mapped to a nonzero host UID:

```sh
sudo go test -tags integration ./pkg/ebpfmonitors -run '^TestCommandControllerLSM$' -v
```

The integration tests activate policy only for their private user namespaces. Compilation alone does not verify kernel loading or LSM behavior.

## Agent protocol

The messages the agent exchanges with the exporter endpoint over WebSocket, the envelope format,
the encryption and every operation are documented in [CLIENT.md](./CLIENT.md).

## Building

Requires Go 1.25+ and a C compiler (`gcc`), since the SQLite driver is a cgo package.

Build the binary into `build/open-defender`:

```sh
make build
```

### Tests

```sh
make test          # run all tests
make test-verbose  # same, with per-test output
make test-race     # run tests under the race detector
make cover         # run tests and print a per-function coverage report
make cover-html    # same, then open the coverage report in a browser
make vet           # run go vet
make check         # go vet + tests
make sec-test      # run govulncheck and gosec
make clean         # remove build artifacts and drop the test cache
```

For `make sec-test`, install `govulncheck` and `gosec` and make sure both are on your `PATH`.

## Linux security tool comparison

✓ Standard support · × No built-in support · ~ Partial support or additional components required

| Capability | Open Defender | Fail2Ban | CrowdSec | Falco | Wazuh |
| --- | :---: | :---: | :---: | :---: | :---: |
| Security log analysis | ✓ | ✓ | ✓ | ~ | ✓ |
| Brute-force protection | ✓ | ✓ | ✓ | × | ✓ |
| Automatic IP blocking | ✓ | ✓ | ~ | ~ | ✓ |
| eBPF runtime monitoring | ✓ | × | × | ✓ | × |
| Detection of suspicious system activity | ✓ | ~ | ~ | ✓ | ✓ |
| Blocking command execution by policy | ✓ | × | × | × | × |
| Automated response | ✓ | ✓ | ~ | ~ | ✓ |
| CPU and memory usage monitoring | ✓ | × | × | × | ~ |
| Centralized dashboard | ~ | ~ | ~ | ~ | ✓ |
| Community-sourced malicious IP blocklist | × | × | ✓ | × | × |
| File integrity monitoring (FIM) | × | × | × | × | ✓ |
| Core features run without a management server | ✓ | ✓ | ✓ | ✓ | × |
| Detection and prevention in one agent | ✓ | ✓ | ~ | ~ | × |
| Primary use case | Standalone Linux server protection | Brute-force protection for network services | Collaborative protection for internet-facing services | Rule-based runtime threat detection | Centralized SIEM/XDR, auditing, and investigations |

Open Defender exports events to the optional Light Defender Dashboard. CrowdSec uses a bouncer to enforce IP blocks. Falco can trigger response actions in Kubernetes through Falco Talon. Wazuh can collect resource metrics through configured system commands.

Open Defender and Fail2Ban each run as a single service on the host. The comparison covers deployment architecture and supported features. Performance benchmarks are outside its scope, and tools that support the same feature may cover different use cases.

**Project documentation** · [Open Defender](https://light-defender.ru/en/open-defender/docs/) · [Fail2Ban](https://github.com/fail2ban/fail2ban) · [CrowdSec](https://docs.crowdsec.net/) · [Falco](https://falco.org/docs/) · [Wazuh](https://documentation.wazuh.com/)

## License

Copyright (c) 2026 Fridalif

Open Defender is licensed under the [GNU General Public License v3.0 only](LICENSE) (`GPL-3.0-only`).
