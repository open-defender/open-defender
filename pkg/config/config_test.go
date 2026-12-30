package config

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestParseArgs(t *testing.T) {
	tests := []struct {
		name string
		argv []string
		want RunConfig
	}{
		{"install short", []string{"open-defender", "-i"}, RunConfig{Install: true}},
		{"install long", []string{"open-defender", "--install"}, RunConfig{Install: true}},
		{"update short", []string{"open-defender", "-u"}, RunConfig{Update: true}},
		{"update long", []string{"open-defender", "--update"}, RunConfig{Update: true}},
		{"test short", []string{"open-defender", "-t"}, RunConfig{Test: true}},
		{"test long", []string{"open-defender", "--test"}, RunConfig{Test: true}},
		{"status short", []string{"open-defender", "-s"}, RunConfig{Status: true}},
		{"status long", []string{"open-defender", "--status"}, RunConfig{Status: true}},
		{"restart short", []string{"open-defender", "-r"}, RunConfig{Restart: true}},
		{"restart long", []string{"open-defender", "--restart"}, RunConfig{Restart: true}},
		{"help short", []string{"open-defender", "-h"}, RunConfig{Help: true}},
		{"help long", []string{"open-defender", "--help"}, RunConfig{Help: true}},
		{"none", []string{"open-defender"}, RunConfig{}},
		{"multiple", []string{"open-defender", "-i", "-r"}, RunConfig{Install: true, Restart: true}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseArgs(tt.argv)
			if err != nil {
				t.Fatalf("ParseArgs() error: %v", err)
			}
			if *got != tt.want {
				t.Errorf("ParseArgs() = %+v, want %+v", *got, tt.want)
			}
		})
	}
}

func TestParseArgsUnknown(t *testing.T) {
	if _, err := ParseArgs([]string{"open-defender", "--nope"}); !errors.Is(err, ErrUnknownArgument) {
		t.Fatalf("ParseArgs() error = %v, want ErrUnknownArgument", err)
	}
}

func disabledConfig() *Config {
	c := New()
	c.SSHMonitor.Mode = "disabled"
	c.WebReconMonitor.Mode = "disabled"
	c.WebBruteMonitor.Mode = "disabled"
	c.DatabaseMonitor.Mode = "disabled"
	c.ResourceMonitor.Enabled = false
	return c
}

func has(problems []error, target error) bool {
	for _, problem := range problems {
		if errors.Is(problem, target) {
			return true
		}
	}
	return false
}

func TestValidateValid(t *testing.T) {
	if problems := disabledConfig().Validate(); len(problems) != 0 {
		t.Fatalf("Validate() = %v, want none", problems)
	}
}

func TestDefaultSSHLogMayBeMissing(t *testing.T) {
	c := New()
	if err := validateLogPath(c.SSHMonitor.LogPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Skipf("default path not accessible: %v", err)
	}
	if problems := c.Validate(); len(problems) != 0 {
		t.Fatalf("default config should allow installation: %v", problems)
	}
	c.SSHMonitor.Tries = 0
	if !has(c.Validate(), ErrZeroValue) {
		t.Fatal("waiting for the log must not skip the remaining SSH checks")
	}
}

func TestExporterValidation(t *testing.T) {
	c := disabledConfig()
	c.Exporter.Enabled = true
	if got := c.Validate(); len(got) != 4 {
		t.Fatalf("expected all four unconfigured exporter fields, got %v", got)
	}
	if got := c.ValidateMonitoring(); len(got) != 0 {
		t.Fatalf("exporter errors must not stop local monitoring: %v", got)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	c.Exporter.UserID, c.Exporter.ConfigID = "user", "server"
	c.Exporter.EndpointRsaPublicKey = base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PublicKey(&key.PublicKey))
	for _, address := range []string{"wss://connector.light-defender.ru/", "ws://localhost:9000/test", "wss://[::1]:443"} {
		c.Exporter.EndpointAddress = address
		if got := c.Validate(); len(got) != 0 {
			t.Fatalf("rejected %q: %v", address, got)
		}
	}
	for _, address := range []string{"", "connector.light-defender.ru", "https://example.org", "wss://", "wss://:443", "wss://user@example.org", "wss://host/ (get this in dashboard.light-defender.ru)"} {
		c.Exporter.EndpointAddress = address
		if !has(c.Validate(), ErrInvalidValue) {
			t.Errorf("accepted %q", address)
		}
	}
	c.Exporter.EndpointAddress = "wss://connector.light-defender.ru/"
	c.Exporter.UserID, c.Exporter.ConfigID = "<USER_ID>", ""
	c.Exporter.EndpointRsaPublicKey = "YWJj"
	if got := c.Validate(); len(got) != 3 {
		t.Fatalf("expected placeholder, missing ID and invalid key errors, got %v", got)
	}
}

func TestXDPConfigRoundTripValidates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := disabledConfig().SaveConfig(path); err != nil {
		t.Fatal(err)
	}
	loaded := New()
	if err := loaded.LoadConfigReadOnly(path); err != nil {
		t.Fatal(err)
	}
	if problems := loaded.Validate(); len(problems) != 0 {
		t.Fatalf("Validate() after XDP config round trip = %v, want none", problems)
	}
}

func TestValidateProblems(t *testing.T) {
	existing := filepath.Join(t.TempDir(), "log")
	if err := os.WriteFile(existing, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mangle func(*Config)
		want   error
	}{
		{"empty database", func(c *Config) { c.BlockedIPsDatabase = "  " }, ErrEmptyValue},
		{"bad firewall engine", func(c *Config) { c.FirewallEngine = "unknown" }, ErrInvalidValue},
		{"empty firewall chains", func(c *Config) { c.FirewallEngine = "iptables"; c.FirewallChains = []string{} }, ErrEmptyValue},
		{"invalid firewall chain", func(c *Config) { c.FirewallChains = []string{"INPUT extra"} }, ErrInvalidValue},
		{"bad whitelist ip", func(c *Config) { c.IPWhiteList = []string{"nope"} }, ErrInvalidIP},
		{"bad mode", func(c *Config) { c.SSHMonitor.Mode = "banana" }, ErrInvalidValue},
		{"bad engine", func(c *Config) { c.SSHMonitor.Mode = "logger"; c.SSHMonitor.Engine = "smoke" }, ErrInvalidValue},
		{"syslog empty path", func(c *Config) {
			c.SSHMonitor.Mode = "logger"
			c.SSHMonitor.Engine = "syslog"
			c.SSHMonitor.LogPath = " "
		}, ErrEmptyValue},
		{"syslog missing file", func(c *Config) {
			c.SSHMonitor.Mode = "logger"
			c.SSHMonitor.Engine = "syslog"
			c.SSHMonitor.LogPath = "/no/such/log"
		}, ErrLogFileNotReadable},
		{"syslog directory", func(c *Config) {
			c.SSHMonitor.Mode = "logger"
			c.SSHMonitor.Engine = "syslog"
			c.SSHMonitor.LogPath = filepath.Dir(existing)
		}, ErrLogFileNotReadable},
		{"docker empty unit", func(c *Config) {
			c.SSHMonitor.Mode = "logger"
			c.SSHMonitor.Engine = "docker"
			c.SSHMonitor.UnitName = " "
		}, ErrEmptyValue},
		{"invalid journal selector", func(c *Config) {
			c.SSHMonitor.Mode = "logger"
			c.SSHMonitor.Engine = "journal"
			c.SSHMonitor.UnitName = "nginx.service other.service"
		}, ErrInvalidValue},
		{"empty pattern", func(c *Config) {
			c.SSHMonitor.Mode = "logger"
			c.SSHMonitor.Engine = "journal"
			c.SSHMonitor.UnitName = "u"
			c.SSHMonitor.Pattern = " "
		}, ErrEmptyValue},
		{"bad pattern", func(c *Config) {
			c.SSHMonitor.Mode = "logger"
			c.SSHMonitor.Engine = "journal"
			c.SSHMonitor.UnitName = "u"
			c.SSHMonitor.Pattern = "(["
		}, ErrInvalidPattern},
		{"no ip group", func(c *Config) {
			c.SSHMonitor.Mode = "logger"
			c.SSHMonitor.Engine = "syslog"
			c.SSHMonitor.LogPath = existing
			c.SSHMonitor.Pattern = `x`
		}, ErrMissingIPGroup},
		{"zero tries", func(c *Config) {
			c.SSHMonitor.Mode = "logger"
			c.SSHMonitor.Engine = "journal"
			c.SSHMonitor.UnitName = "u"
			c.SSHMonitor.Pattern = `(?P<ip>\S+)`
			c.SSHMonitor.Tries = 0
			c.SSHMonitor.WindowSeconds = 0
		}, ErrZeroValue},
		{"blocker no ban", func(c *Config) {
			c.SSHMonitor.Mode = "blocker"
			c.SSHMonitor.Engine = "journal"
			c.SSHMonitor.UnitName = "u"
			c.SSHMonitor.BanSeconds = 0
		}, ErrZeroValue},
		{"resource empty dir", func(c *Config) {
			c.ResourceMonitor.Enabled = true
			c.ResourceMonitor.OutputTopSnapshotDir = " "
			c.ResourceMonitor.CpuUsagePersentage = ResourceFields{Warning: 1, Alert: 2}
		}, ErrEmptyValue},
		{"resource warn above alert", func(c *Config) {
			c.ResourceMonitor.Enabled = true
			c.ResourceMonitor.CpuUsagePersentage = ResourceFields{Warning: 90, Alert: 10}
		}, ErrWarningAboveAlert},
		{"resource no limits", func(c *Config) {
			c.ResourceMonitor.Enabled = true
			c.ResourceMonitor.CpuUsagePersentage = ResourceFields{}
			c.ResourceMonitor.RamUsagePersentage = ResourceFields{}
			c.ResourceMonitor.TrafficUsageMBs = ResourceFields{}
			c.ResourceMonitor.DiskUsageIOps = ResourceFields{}
		}, ErrNoLimitsSet},
		{"network antirecon bad mode", func(c *Config) {
			c.EbpfMonitors.NetworkAntirecon.Mode = "banana"
		}, ErrInvalidValue},
		{"network antirecon zero window", func(c *Config) {
			c.EbpfMonitors.NetworkAntirecon.Mode = "logger"
			c.EbpfMonitors.NetworkAntirecon.WindowSeconds = 0
		}, ErrZeroValue},
		{"network antirecon blocker no ban", func(c *Config) {
			c.EbpfMonitors.NetworkAntirecon.Mode = "blocker"
			c.EbpfMonitors.NetworkAntirecon.BanSeconds = 0
		}, ErrZeroValue},
		{"network antirecon oversized whitelist port", func(c *Config) {
			c.EbpfMonitors.NetworkAntirecon.Mode = "logger"
			c.EbpfMonitors.NetworkAntirecon.WhitelistPorts = []uint64{65536}
		}, ErrInvalidValue},
		{"network antirecon oversized blacklist port", func(c *Config) {
			c.EbpfMonitors.NetworkAntirecon.Mode = "logger"
			c.EbpfMonitors.NetworkAntirecon.BlacklistPorts = []uint64{65536}
		}, ErrInvalidValue},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := disabledConfig()
			tt.mangle(c)
			if !has(c.Validate(), tt.want) {
				t.Fatalf("Validate() did not report %v", tt.want)
			}
		})
	}
}

func TestValidateJournalUnit(t *testing.T) {
	for _, unit := range []string{"sshd", "postgresql@16-main.service", "worker@[0-9]?.service", "*.socket", "-.mount", "dev-disk-by\\x2duuid.device"} {
		if err := ValidateJournalUnit(unit); err != nil {
			t.Errorf("ValidateJournalUnit(%q) error = %v", unit, err)
		}
	}
}

func TestMonitorDurationLimits(t *testing.T) {
	const maxSeconds = 9_223_372_036
	if got, err := DurationFromSeconds(maxSeconds); err != nil || got != maxSeconds*time.Second {
		t.Fatalf("DurationFromSeconds(%d) = %v, %v", maxSeconds, got, err)
	}

	cfg := disabledConfig()
	cfg.SSHMonitor.Mode = "blocker"
	cfg.SSHMonitor.Engine = "journal"
	cfg.SSHMonitor.WindowSeconds = maxSeconds
	cfg.SSHMonitor.BanSeconds = maxSeconds
	network := &cfg.EbpfMonitors.NetworkAntirecon
	network.Mode = "blocker"
	network.WindowSeconds = maxSeconds
	network.BanSeconds = maxSeconds
	if problems := cfg.Validate(); len(problems) != 0 {
		t.Fatalf("Validate() rejected maximum durations: %v", problems)
	}

	cfg.SSHMonitor.WindowSeconds++
	cfg.SSHMonitor.BanSeconds++
	network.WindowSeconds++
	network.BanSeconds++
	problems := cfg.Validate()
	if len(problems) != 4 {
		t.Fatalf("Validate() reported %d problems, want 4: %v", len(problems), problems)
	}
	for _, err := range problems {
		if !errors.Is(err, ErrInvalidValue) {
			t.Errorf("Validate() error = %v, want ErrInvalidValue", err)
		}
	}
}

func TestMonitorsAndFields(t *testing.T) {
	monitors := New().Monitors()
	if len(monitors) != 4 {
		t.Fatalf("Monitors() = %d entries, want 4", len(monitors))
	}
	for _, m := range monitors {
		if m.Fields == nil {
			t.Errorf("monitor %q has nil fields", m.Name)
		}
	}

	if (&BaseFields{Mode: "disabled"}).Enabled() {
		t.Error("disabled reported as enabled")
	}
	if !(&BaseFields{Mode: "logger"}).Enabled() {
		t.Error("logger reported as disabled")
	}

	if got := (&BaseFields{Engine: "syslog", LogPath: "/l", UnitName: "u"}).Source(); got != "/l" {
		t.Errorf("Source() = %q, want /l", got)
	}
	if got := (&BaseFields{Engine: "journal", LogPath: "/l", UnitName: "u"}).Source(); got != "u" {
		t.Errorf("Source() = %q, want u", got)
	}
}

func TestSetFirewallChains(t *testing.T) {
	tests := []struct {
		name   string
		engine string
		chains []string
		want   []string
	}{
		{"iptables defaults", "iptables", nil, []string{"INPUT", "DOCKER-USER"}},
		{"nftables defaults", "nftables", nil, []string{"open_defender", "open_defender_forward"}},
		{"firewalld defaults", "firewalld", nil, []string{"INPUT", "DOCKER-USER"}},
		{"manual chains preserved", "iptables", []string{"CUSTOM"}, []string{"CUSTOM"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := New()
			cfg.FirewallEngine = tt.engine
			cfg.FirewallChains = tt.chains
			cfg.setFirewallChains()
			if !reflect.DeepEqual(cfg.FirewallChains, tt.want) {
				t.Fatalf("FirewallChains = %v, want %v", cfg.FirewallChains, tt.want)
			}
		})
	}
}

func TestConfigLanguage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("firewall_engine: nftables\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := New()
	if cfg.Language != "en" {
		t.Fatalf("default language = %q", cfg.Language)
	}
	if err := cfg.LoadConfig(path); err != nil {
		t.Fatal(err)
	}
	loaded := New()
	loaded.Language = "zh"
	if err := loaded.LoadConfigReadOnly(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	if err := yaml.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved["language"] != "en" || loaded.Language != "en" {
		t.Fatal("missing default language after upgrade")
	}
	for _, lang := range []string{"en", "ru", "zh"} {
		cfg := disabledConfig()
		cfg.Language = lang
		if problems := cfg.Validate(); len(problems) != 0 {
			t.Fatal(problems)
		}
		if err := cfg.SaveConfig(path); err != nil {
			t.Fatal(err)
		}
		if err := loaded.LoadConfig(path); err != nil {
			t.Fatal(err)
		}
		if loaded.Language != lang {
			t.Fatalf("language = %q, want %q", loaded.Language, lang)
		}
	}
	cfg = disabledConfig()
	cfg.Language = "zn"
	if err := cfg.SaveConfig(path); err != nil {
		t.Fatal(err)
	}
	if err := loaded.LoadConfigReadOnly(path); err != nil {
		t.Fatal(err)
	}
	if !has(loaded.Validate(), ErrInvalidValue) {
		t.Fatal("accepted unsupported language in config check")
	}
	if err := SetLanguage(path, "zn"); !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("SetLanguage error = %v, want ErrInvalidValue", err)
	}
	if err := loaded.LoadConfig(path); err != nil {
		t.Fatal(err)
	}
	if loaded.Language != "en" || len(loaded.ValidateMonitoring()) != 0 {
		t.Fatalf("startup language = %q, problems = %v", loaded.Language, loaded.ValidateMonitoring())
	}
	if err := loaded.LoadConfigReadOnly(path); err != nil || loaded.Language != "en" {
		t.Fatalf("saved language = %q, load error = %v", loaded.Language, err)
	}
}

func TestLoadConfigAddsChainsForSelectedFirewallEngine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("firewall_engine: nftables\n"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := New()
	if err := cfg.LoadConfig(path); err != nil {
		t.Fatalf("LoadConfig() error: %v", err)
	}
	if want := []string{"open_defender", "open_defender_forward"}; !reflect.DeepEqual(cfg.FirewallChains, want) {
		t.Fatalf("FirewallChains = %v, want %v", cfg.FirewallChains, want)
	}
}

func TestLoadConfigReadOnlyAddsChainsForLegacyEmptyList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("firewall_engine: nftables\nfirewall_chains: []\n"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := New()
	if err := cfg.LoadConfigReadOnly(path); err != nil {
		t.Fatalf("LoadConfigReadOnly() error: %v", err)
	}
	if want := []string{"open_defender", "open_defender_forward"}; !reflect.DeepEqual(cfg.FirewallChains, want) {
		t.Fatalf("FirewallChains = %v, want %v", cfg.FirewallChains, want)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "config.yaml")

	original := New()
	original.BlockedIPsDatabase = "/tmp/rt.db"
	original.IPWhiteList = []string{"10.0.0.1"}
	if err := original.SaveConfig(path); err != nil {
		t.Fatalf("SaveConfig() error: %v", err)
	}

	loaded := &Config{}
	if err := loaded.LoadConfigReadOnly(path); err != nil {
		t.Fatalf("LoadConfigReadOnly() error: %v", err)
	}
	if loaded.BlockedIPsDatabase != "/tmp/rt.db" || len(loaded.IPWhiteList) != 1 {
		t.Errorf("round trip lost data: %+v", loaded)
	}
}

func TestLoadConfigReadOnlyErrors(t *testing.T) {
	if err := (&Config{}).LoadConfigReadOnly(filepath.Join(t.TempDir(), "absent.yaml")); !errors.Is(err, ErrConfigNotFound) {
		t.Fatalf("missing: error = %v, want ErrConfigNotFound", err)
	}

	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := (&Config{}).LoadConfigReadOnly(filepath.Join(blocker, "config.yaml")); !errors.Is(err, ErrStatConfig) {
		t.Fatalf("stat: error = %v, want ErrStatConfig", err)
	}

	dir := t.TempDir()
	if err := (&Config{}).LoadConfigReadOnly(dir); !errors.Is(err, ErrReadConfig) {
		t.Fatalf("read: error = %v, want ErrReadConfig", err)
	}

	bad := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(bad, []byte("- a\n- b"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := (&Config{}).LoadConfigReadOnly(bad); !errors.Is(err, ErrParseConfig) {
		t.Fatalf("parse: error = %v, want ErrParseConfig", err)
	}
}

func TestLoadConfigFirstRunAndReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "etc", "config.yaml")

	c := New()
	if err := c.LoadConfig(path); err != nil {
		t.Fatalf("LoadConfig() first run error: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("LoadConfig() did not create the file: %v", err)
	}
	if len(c.IPWhiteList) == 0 {
		t.Error("first run did not seed the whitelist")
	}

	if err := New().LoadConfig(path); err != nil {
		t.Fatalf("LoadConfig() reload error: %v", err)
	}
}

func TestLoadConfigErrors(t *testing.T) {
	t.Run("get local ips fails", func(t *testing.T) {
		stubInterfaceAddrs(t, func() ([]net.Addr, error) { return nil, errors.New("boom") })
		if err := New().LoadConfig(filepath.Join(t.TempDir(), "config.yaml")); !errors.Is(err, ErrGettingNetworkInterfaces) {
			t.Fatalf("error = %v, want ErrGettingNetworkInterfaces", err)
		}
	})

	t.Run("first run save fails", func(t *testing.T) {
		stubMarshalYAML(t, func(any) ([]byte, error) { return nil, errors.New("boom") })
		if err := New().LoadConfig(filepath.Join(t.TempDir(), "config.yaml")); !errors.Is(err, ErrMarshalConfig) {
			t.Fatalf("error = %v, want ErrMarshalConfig", err)
		}
	})

	t.Run("stat fails", func(t *testing.T) {
		blocker := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(blocker, []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := New().LoadConfig(filepath.Join(blocker, "config.yaml")); !errors.Is(err, ErrStatConfig) {
			t.Fatalf("error = %v, want ErrStatConfig", err)
		}
	})

	t.Run("read fails", func(t *testing.T) {
		if err := New().LoadConfig(t.TempDir()); !errors.Is(err, ErrReadConfig) {
			t.Fatalf("error = %v, want ErrReadConfig", err)
		}
	})

	t.Run("parse fails", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "bad.yaml")
		if err := os.WriteFile(bad, []byte("- a\n- b"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := New().LoadConfig(bad); !errors.Is(err, ErrParseConfig) {
			t.Fatalf("error = %v, want ErrParseConfig", err)
		}
	})

	t.Run("final save fails", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := New().SaveConfig(path); err != nil {
			t.Fatal(err)
		}
		stubMarshalYAML(t, func(any) ([]byte, error) { return nil, errors.New("boom") })
		if err := New().LoadConfig(path); !errors.Is(err, ErrMarshalConfig) {
			t.Fatalf("error = %v, want ErrMarshalConfig", err)
		}
	})
}

func TestSaveConfigReplacesExistingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	original, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	old, statErr := original.Stat()
	if err := errors.Join(statErr, original.Close()); err != nil {
		t.Fatal(err)
	}
	if err := New().SaveConfig(path); err != nil {
		t.Fatal(err)
	}
	current, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(old, current) {
		t.Fatal("SaveConfig() reused the original file")
	}
	if runtime.GOOS != "windows" && current.Mode().Perm() != 0600 {
		t.Errorf("config mode = %04o, want 0600", current.Mode().Perm())
	}
	if err := New().LoadConfigReadOnly(path); err != nil {
		t.Fatalf("replacement config cannot be loaded: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("config directory contains %d files, want 1", len(entries))
	}
}

func TestLoadConfigRejectsSymlinkOutsideDirectory(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "config.yaml")
	if err := New().SaveConfig(outside); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.Symlink(outside, path); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks are unavailable: %v", err)
		}
		t.Fatal(err)
	}
	if err := New().LoadConfigReadOnly(path); !errors.Is(err, ErrStatConfig) {
		t.Fatalf("LoadConfigReadOnly() error = %v, want ErrStatConfig", err)
	}
}

func TestSaveConfigErrors(t *testing.T) {
	t.Run("mkdir fails", func(t *testing.T) {
		blocker := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(blocker, []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := New().SaveConfig(filepath.Join(blocker, "sub", "config.yaml")); !errors.Is(err, ErrCreateConfigDir) {
			t.Fatalf("error = %v, want ErrCreateConfigDir", err)
		}
	})

	t.Run("encode fails", func(t *testing.T) {
		stubEncodeNode(t, func(*yaml.Node, any) error { return errors.New("boom") })
		if err := New().SaveConfig(filepath.Join(t.TempDir(), "config.yaml")); !errors.Is(err, ErrMarshalConfig) {
			t.Fatalf("error = %v, want ErrMarshalConfig", err)
		}
	})

	t.Run("marshal fails", func(t *testing.T) {
		stubMarshalYAML(t, func(any) ([]byte, error) { return nil, errors.New("boom") })
		if err := New().SaveConfig(filepath.Join(t.TempDir(), "config.yaml")); !errors.Is(err, ErrMarshalConfig) {
			t.Fatalf("error = %v, want ErrMarshalConfig", err)
		}
	})

	t.Run("write fails", func(t *testing.T) {
		if err := New().SaveConfig(t.TempDir()); !errors.Is(err, ErrWriteConfig) {
			t.Fatalf("error = %v, want ErrWriteConfig", err)
		}
	})
}

func TestGetLocalIps(t *testing.T) {
	t.Run("error", func(t *testing.T) {
		stubInterfaceAddrs(t, func() ([]net.Addr, error) { return nil, errors.New("boom") })
		if _, err := New().GetLocalIps(); !errors.Is(err, ErrGettingNetworkInterfaces) {
			t.Fatalf("error = %v, want ErrGettingNetworkInterfaces", err)
		}
	})

	t.Run("mixed addr types", func(t *testing.T) {
		stubInterfaceAddrs(t, func() ([]net.Addr, error) {
			return []net.Addr{
				&net.IPNet{IP: net.IPv4(1, 2, 3, 4)},
				&net.IPAddr{IP: net.IPv4(5, 6, 7, 8)},
				&net.UnixAddr{Name: "x", Net: "unix"},
			}, nil
		})
		ips, err := New().GetLocalIps()
		if err != nil {
			t.Fatal(err)
		}
		if len(ips) != 2 {
			t.Fatalf("GetLocalIps() = %v, want two ip addresses", ips)
		}
	})
}

func TestApplyCommentsHelpers(t *testing.T) {
	c := New()

	c.applyComments(&yaml.Node{Kind: yaml.ScalarNode}, reflect.TypeOf(*c))

	type inner struct {
		X string `yaml:"x"`
	}
	type sample struct {
		Bare    string
		Skip    string `yaml:"-"`
		Missing string `yaml:"missing"`
		Present string `yaml:"present" comment:"hi"`
		Inner   inner  `yaml:",inline"`
	}

	node := &yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{
		{Kind: yaml.ScalarNode, Value: "present"},
		{Kind: yaml.ScalarNode, Value: "v"},
	}}

	c.applyComments(node, reflect.TypeOf(sample{}))

	if node.Content[0].HeadComment != "hi" {
		t.Errorf("comment = %q, want hi", node.Content[0].HeadComment)
	}
}

func stubInterfaceAddrs(t *testing.T, fn func() ([]net.Addr, error)) {
	t.Helper()
	original := interfaceAddrs
	interfaceAddrs = fn
	t.Cleanup(func() { interfaceAddrs = original })
}

func stubEncodeNode(t *testing.T, fn func(*yaml.Node, any) error) {
	t.Helper()
	original := encodeNode
	encodeNode = fn
	t.Cleanup(func() { encodeNode = original })
}

func stubMarshalYAML(t *testing.T, fn func(any) ([]byte, error)) {
	t.Helper()
	original := marshalYAML
	marshalYAML = fn
	t.Cleanup(func() { marshalYAML = original })
}

func TestUserCommandControllerValidation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cfg   UserCommandExecutionController
		valid bool
	}{
		{"legacy absent", UserCommandExecutionController{}, true},
		{"disabled", UserCommandExecutionController{Mode: "disabled"}, true},
		{"negative empty", UserCommandExecutionController{Mode: "blocker", BlockType: "negative"}, true},
		{"root in targets", UserCommandExecutionController{Mode: "logger", BlockType: "positive", TargetUsersIDs: []string{"0", "1000"}}, true},
		{"bad mode", UserCommandExecutionController{Mode: "invalid"}, false},
		{"bad block type", UserCommandExecutionController{Mode: "logger", BlockType: "invalid"}, false},
		{"bad UID", UserCommandExecutionController{Mode: "logger", BlockType: "positive", TargetUsersIDs: []string{"-1"}}, false},
		{"bad command", UserCommandExecutionController{Mode: "logger", BlockType: "positive", TargetCommands: []string{""}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); (err == nil) != tc.valid {
				t.Fatalf("Validate() = %v, valid=%v", err, tc.valid)
			}
		})
	}
}

func TestRemovedUserCommandControllerDisablesOnReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	c := New()
	if err := os.WriteFile(path, []byte("ebpf_monitors:\n  user_command_controller:\n    mode: blocker\n    block_type: negative\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.LoadConfigReadOnly(path); err != nil {
		t.Fatal(err)
	}
	if c.EbpfMonitors.UserCommandController.Mode != "blocker" {
		t.Fatal("controller not enabled")
	}
	if err := os.WriteFile(path, []byte("ebpf_monitors: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.LoadConfigReadOnly(path); err != nil {
		t.Fatal(err)
	}
	if c.EbpfMonitors.UserCommandController.Mode != "disabled" {
		t.Fatal("removed controller remained active")
	}
}

func TestLanguageFlags(t *testing.T) {
	for _, args := range [][]string{{"-l", "ru", "--set-language", "zh"}, {"--set-language=zh", "--language=ru"}} {
		got, err := ParseArgs(append([]string{"agent"}, args...))
		if err != nil || got.Language != "ru" || got.SetLanguage != "zh" {
			t.Fatalf("%v: %+v %v", args, got, err)
		}
	}
	for _, args := range [][]string{{"-l"}, {"--language", "zn"}, {"--set-language", "-h"}, {"--set-language=de"}, {"--set-language", "ru", "-t"}} {
		if _, err := ParseArgs(append([]string{"agent"}, args...)); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}

func TestRefreshLanguage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	cfg := New()
	if err := cfg.SaveConfig(path); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var expected map[string]any
	if err := yaml.Unmarshal(original, &expected); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct{ lang, marker string }{{"ru", "Язык комментариев"}, {"ru", "Язык комментариев"}, {"zh", "配置注释语言"}, {"en", "Comment language"}} {
		if err := SetLanguage(path, item.lang); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(data), item.marker) != 1 || strings.Count(string(data), "# ") != strings.Count(string(original), "# ") {
			t.Errorf("unexpected comments after switching to %s", item.lang)
		}
		var got map[string]any
		if err := yaml.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		expected["language"] = item.lang
		if !reflect.DeepEqual(got, expected) {
			t.Fatal("settings changed")
		}
	}
}

func TestLanguagePreservesSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	for _, data := range []string{"language: ru\nlanguage: zh", "---\na: b\n---\nc: d", "broken: ["} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err := SetLanguage(path, "ru"); err == nil {
			t.Fatalf("accepted %s", data)
		}
		if got, _ := os.ReadFile(path); string(got) != data {
			t.Fatal("invalid configuration overwritten")
		}
	}
	const data = "# local note\nssh_monitor:\n  tries: 0 # keep\ncustom: yes\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"ru", "zh", "zh"} {
		if err := SetLanguage(path, lang); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := os.ReadFile(path)
	for _, want := range []string{"# local note", "tries: 0", "# keep", "custom: yes", "SSH 登录失败", "language: zh"} {
		if strings.Count(string(got), want) != 1 {
			t.Errorf("missing or duplicate %q in %s", want, got)
		}
	}
}
