package config

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"net/url"
	"open-defender/pkg/translations"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	policy "open-defender/pkg/user-command-controller-policy"
)

const (
	modeDisabled = "disabled"
	modeBlocker  = "blocker"

	engineSyslog      = "syslog"
	defaultSSHLogPath = "/var/log/auth.log"

	ipGroup = "ip"
	maxPort = math.MaxUint16

	maxDurationSeconds = uint64(math.MaxInt64 / int64(time.Second))
)

func DurationFromSeconds(seconds uint64) (time.Duration, error) {
	if seconds > maxDurationSeconds {
		return 0, translations.Errorf("%w: %d seconds exceeds the maximum of %d", ErrInvalidValue, seconds, maxDurationSeconds)
	}
	return time.Duration(seconds) * time.Second, nil
}

var (
	validModes           = []string{modeDisabled, "logger", modeBlocker}
	validEngines         = []string{engineSyslog, "journal", "docker"}
	validFirewallEngines = []string{"iptables", "nftables", "firewalld", "xdp"}
	firewallChainName    = regexp.MustCompile("^[A-Za-z0-9_][A-Za-z0-9_./-]*$")
	journalUnitSelector  = regexp.MustCompile("^[A-Za-z0-9_.:@\\\\*?\\[\\]!^-]+$")
)

func ValidateFirewallChain(name string) error {
	if strings.TrimSpace(name) == "" {
		return ErrEmptyValue
	}
	if !firewallChainName.MatchString(name) {
		return translations.Errorf("%w: invalid firewall chain name %q", ErrInvalidValue, name)
	}
	return nil
}

func ValidateJournalUnit(unit string) error {
	if strings.TrimSpace(unit) == "" {
		return ErrEmptyValue
	}
	if !journalUnitSelector.MatchString(unit) {
		return translations.Errorf("%w: invalid journal unit selector %q", ErrInvalidValue, unit)
	}
	return nil
}

func (e ExporterConfig) PublicKey() (*rsa.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(e.EndpointRsaPublicKey)
	if err != nil {
		return nil, err
	}
	return x509.ParsePKCS1PublicKey(raw)
}

func (e ExporterConfig) Validate() []error {
	if !e.Enabled {
		return nil
	}

	var problems []error
	u, err := url.Parse(e.EndpointAddress)
	if err != nil || (u.Scheme != "wss" && u.Scheme != "ws") || u.Hostname() == "" || u.User != nil ||
		strings.ContainsAny(e.EndpointAddress, " #\t\r\n") {
		problems = append(problems, translations.Errorf("exporter.endpoint_address: %w, copy the full ws:// or wss:// URL from the dashboard", ErrInvalidValue))
	}
	for _, field := range []struct{ name, value string }{
		{"user_id", e.UserID},
		{"config_id", e.ConfigID},
	} {
		if field.value == "" || strings.ContainsAny(field.value, "<> \t\r\n") {
			problems = append(problems, translations.Errorf("exporter.%s: %w, copy the ID from the dashboard", field.name, ErrInvalidValue))
		}
	}
	if _, err := e.PublicKey(); err != nil {
		problems = append(problems, translations.Errorf("exporter.endpoint_rsa_public_key: %w, copy the public key from the dashboard", ErrInvalidValue))
	}
	return problems
}

func (c *Config) Validate() []error {
	return c.ValidateIn("en")
}
func (c *Config) ValidateIn(lang translations.Language) []error {
	return append(c.ValidateMonitoringIn(lang), c.Exporter.Validate()...)
}

func (c *Config) ValidateMonitoring() []error { return c.ValidateMonitoringIn("en") }
func (c *Config) ValidateMonitoringIn(lang translations.Language) []error {
	var problems []error

	if !translations.Language(c.Language).Valid() {
		problems = append(problems, translations.Errorf("language: %w: %q, expected en, ru or zh", ErrInvalidValue, c.Language))
	}
	if strings.TrimSpace(c.BlockedIPsDatabase) == "" {
		problems = append(problems, fmt.Errorf("blocked_ips_database: %w", ErrEmptyValue))
	}
	if !slices.Contains(validFirewallEngines, c.FirewallEngine) {
		problems = append(problems, translations.Errorf("firewall_engine: %w: %q, expected one of: %s", ErrInvalidValue, c.FirewallEngine, strings.Join(validFirewallEngines, ", ")))
	}
	if c.FirewallEngine != "xdp" && c.FirewallChains != nil && len(c.FirewallChains) == 0 {
		problems = append(problems, fmt.Errorf("firewall_chains: %w", ErrEmptyValue))
	}
	for _, chain := range c.FirewallChains {
		if err := ValidateFirewallChain(chain); err != nil {
			problems = append(problems, fmt.Errorf("firewall_chains: %w", err))
		}
	}

	for _, ip := range c.IPWhiteList {
		if net.ParseIP(ip) == nil {
			problems = append(problems, fmt.Errorf("ip_whitelist: %w: %q", ErrInvalidIP, ip))
		}
	}

	for _, monitor := range c.Monitors() {
		problems = append(problems, c.validateBase(lang, monitor.Name, monitor.Fields)...)
	}

	problems = append(problems, c.validateResource("resource_monitor", &c.ResourceMonitor)...)
	problems = append(problems, c.validateNetworkAntirecon("ebpf_monitors.network_antirecon", &c.EbpfMonitors.NetworkAntirecon)...)
	if err := c.EbpfMonitors.UserCommandController.Validate(); err != nil {
		problems = append(problems, err)
	}

	return problems
}

func (c *Config) validateBase(lang translations.Language, name string, bm *BaseFields) []error {
	if !slices.Contains(validModes, bm.Mode) {
		return []error{translations.Errorf("%s.mode: %w: %q, expected one of: %s", name, ErrInvalidValue, bm.Mode, strings.Join(validModes, ", "))}
	}

	if bm.Mode == modeDisabled {
		return nil
	}

	var problems []error

	switch {
	case !slices.Contains(validEngines, bm.Engine):
		problems = append(problems, translations.Errorf("%s.engine: %w: %q, expected one of: %s", name, ErrInvalidValue, bm.Engine, strings.Join(validEngines, ", ")))

	case bm.Engine == engineSyslog:
		if strings.TrimSpace(bm.LogPath) == "" {
			problems = append(problems, translations.Errorf("%s.log_path: %w: the syslog engine reads it", name, ErrEmptyValue))
			break
		}

		if err := validateLogPath(bm.LogPath); err != nil {
			if name == "ssh_monitor" && bm.LogPath == defaultSSHLogPath && errors.Is(err, os.ErrNotExist) {
				log.Printf(lang.Text("warning: %s is missing. SSH monitoring will wait for the file. If SSH logs go to journald, set ssh_monitor.engine to journal and unit_name to your SSH service."), defaultSSHLogPath)
				break
			}
			problems = append(problems, translations.Errorf("%s.log_path: %w: %v", name, ErrLogFileNotReadable, err))
		}

	case bm.Engine == "journal":
		if err := ValidateJournalUnit(bm.UnitName); err != nil {
			problems = append(problems, fmt.Errorf("%s.unit_name: %w", name, err))
		}
	default:
		if strings.TrimSpace(bm.UnitName) == "" {
			problems = append(problems, translations.Errorf("%s.unit_name: %w: the %s engine reads it", name, ErrEmptyValue, bm.Engine))
		}
	}

	problems = append(problems, c.validatePattern(name, bm.Pattern)...)

	if bm.Tries == 0 {
		problems = append(problems, translations.Errorf("%s.tries: %w: every address would be caught on its first hit", name, ErrZeroValue))
	}

	return append(problems, validateMonitorDurations(name, bm.Mode, bm.WindowSeconds, bm.BanSeconds)...)
}

func validateLogPath(path string) error {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer root.Close()

	info, err := root.Stat(filepath.Base(path))
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return translations.Errorf("%q is not a regular file", path)
	}
	return nil
}

func validateMonitorDurations(name, mode string, windowSeconds, banSeconds uint64) []error {
	var problems []error
	if windowSeconds == 0 {
		problems = append(problems, fmt.Errorf("%s.window_seconds: %w", name, ErrZeroValue))
	} else if _, err := DurationFromSeconds(windowSeconds); err != nil {
		problems = append(problems, fmt.Errorf("%s.window_seconds: %w", name, err))
	}

	if mode == modeBlocker {
		if banSeconds == 0 {
			problems = append(problems, translations.Errorf("%s.ban_seconds: %w: a ban of the blocker mode would be lifted at once", name, ErrZeroValue))
		} else if _, err := DurationFromSeconds(banSeconds); err != nil {
			problems = append(problems, fmt.Errorf("%s.ban_seconds: %w", name, err))
		}
	}

	return problems
}

func (c *Config) validatePattern(name string, pattern string) []error {
	if strings.TrimSpace(pattern) == "" {
		return []error{fmt.Errorf("%s.pattern: %w", name, ErrEmptyValue)}
	}

	re, err := regexp.Compile(pattern)
	if err != nil {
		return []error{fmt.Errorf("%s.pattern: %w: %v", name, ErrInvalidPattern, err)}
	}

	if !slices.Contains(re.SubexpNames(), ipGroup) {
		return []error{translations.Errorf("%s.pattern: %w: the address is taken from a (?P<%s>...) group", name, ErrMissingIPGroup, ipGroup)}
	}

	return nil
}

func (c *Config) validateResource(name string, rm *ResourceMonitorConfig) []error {
	if !rm.Enabled {
		return nil
	}

	var problems []error

	if strings.TrimSpace(rm.OutputTopSnapshotDir) == "" {
		problems = append(problems, translations.Errorf("%s.output_top_snaphot_dir: %w: the snapshots of an alert are written there", name, ErrEmptyValue))
	}

	limits := []struct {
		name   string
		fields ResourceFields
	}{
		{"cpu_usage_persentage", rm.CpuUsagePersentage},
		{"ram_usage_persentage", rm.RamUsagePersentage},
		{"traffic_usage_mbs", rm.TrafficUsageMBs},
		{"disk_usage_iops", rm.DiskUsageIOps},
	}

	set := false

	for _, limit := range limits {
		if limit.fields.Warning != 0 || limit.fields.Alert != 0 {
			set = true
		}

		if limit.fields.Warning != 0 && limit.fields.Alert != 0 && limit.fields.Warning > limit.fields.Alert {
			problems = append(problems, translations.Errorf("%s.%s: %w: warning is %d, alert is %d", name, limit.name, ErrWarningAboveAlert, limit.fields.Warning, limit.fields.Alert))
		}
	}

	if !set {
		problems = append(problems, translations.Errorf("%s: %w: it is enabled, yet every limit is zero", name, ErrNoLimitsSet))
	}

	return problems
}

func (c *Config) validateNetworkAntirecon(name string, nm *EbpfNetworkAntireconConfig) []error {
	if !slices.Contains(validModes, nm.Mode) {
		return []error{translations.Errorf("%s.mode: %w: %q, expected one of: %s", name, ErrInvalidValue, nm.Mode, strings.Join(validModes, ", "))}
	}

	if nm.Mode == modeDisabled {
		return nil
	}

	problems := validateMonitorDurations(name, nm.Mode, nm.WindowSeconds, nm.BanSeconds)

	for _, ports := range []struct {
		name  string
		ports []uint64
	}{
		{"whitelist_ports", nm.WhitelistPorts},
		{"blacklist_ports", nm.BlacklistPorts},
	} {
		for _, port := range ports.ports {
			if port > maxPort {
				problems = append(problems, translations.Errorf("%s.%s: %w: %d must be between 0 and %d", name, ports.name, ErrInvalidValue, port, maxPort))
			}
		}
	}

	return problems
}

func (c UserCommandExecutionController) Validate() error {
	if c.Mode == "" || c.Mode == "disabled" {
		return nil
	}
	if c.Mode != "logger" && c.Mode != "blocker" {
		return translations.Errorf("user_command_controller: invalid mode %q", c.Mode)
	}
	if c.BlockType != "positive" && c.BlockType != "negative" {
		return translations.Errorf("user_command_controller: invalid block_type %q", c.BlockType)
	}
	if _, err := policy.ParseUIDs(c.TargetUsersIDs); err != nil {
		return fmt.Errorf("user_command_controller: %w", err)
	}
	commands, err := policy.NormalizeCommands(c.TargetCommands)
	if err != nil {
		return fmt.Errorf("user_command_controller: %w", err)
	}
	if len(commands) > 4096 {
		return translations.Errorf("user_command_controller: too many commands (max 4096)")
	}
	return nil
}
