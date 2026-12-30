package config

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"open-defender/pkg/translations"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

const commentTag = "comment"
const defaultLanguage = "en"

var (
	interfaceAddrs = net.InterfaceAddrs
	encodeNode     = (*yaml.Node).Encode
	marshalYAML    = yaml.Marshal
)

type BaseFields struct {
	Mode          string `yaml:"mode" json:"mode" comment:"mode"`
	Engine        string `yaml:"engine" json:"engine" comment:"engine"`
	LogPath       string `yaml:"log_path" json:"log_path" comment:"log_path"`
	UnitName      string `yaml:"unit_name" json:"unit_name" comment:"unit_name"`
	Tries         uint64 `yaml:"tries" json:"tries" comment:"tries"`
	WindowSeconds uint64 `yaml:"window_seconds" json:"window_seconds" comment:"window_seconds"`
	BanSeconds    uint64 `yaml:"ban_seconds" json:"ban_seconds" comment:"ban_seconds"`
	Pattern       string `yaml:"pattern" json:"pattern" comment:"pattern"`
}

type ResourceFields struct {
	Warning uint64 `yaml:"warning" json:"warning" comment:"warning"`
	Alert   uint64 `yaml:"alert" json:"alert" comment:"alert"`
}

type SSHMonitorConfig struct {
	BaseFields `yaml:",inline" json:",inline"`
}

type WebReconMonitorConfig struct {
	BaseFields `yaml:",inline" json:",inline"`
}

type WebBruteMonitorConfig struct {
	BaseFields `yaml:",inline" json:",inline"`
}

type DatabaseMonitorConfig struct {
	BaseFields `yaml:",inline" json:",inline"`
}

type EbpfNetworkAntireconConfig struct {
	Mode           string   `yaml:"mode" json:"mode" comment:"mode"`
	PortsCount     uint64   `yaml:"ports_count" json:"ports_count" comment:"ports_count"`
	WindowSeconds  uint64   `yaml:"window_seconds" json:"window_seconds" comment:"window_seconds"`
	BanSeconds     uint64   `yaml:"ban_seconds" json:"ban_seconds" comment:"ban_seconds"`
	WhitelistPorts []uint64 `yaml:"whitelist_ports" json:"whitelist_ports" comment:"whitelist_ports"`
	BlacklistPorts []uint64 `yaml:"blacklist_ports" json:"blacklist_ports" comment:"blacklist_ports"`
}

type UserCommandExecutionController struct {
	Mode           string   `yaml:"mode" json:"mode" comment:"mode"`
	BlockType      string   `yaml:"block_type" json:"block_type" comment:"block_type"`
	TargetUsersIDs []string `yaml:"target_users_ids" json:"target_users_ids" comment:"target_users_ids"`
	TargetCommands []string `yaml:"target_commands" json:"target_commands" comment:"target_commands"`
}

type ResourceMonitorConfig struct {
	Enabled              bool           `yaml:"enabled" json:"enabled"`
	CpuUsagePersentage   ResourceFields `yaml:"cpu_usage_persentage" json:"cpu_usage_persentage" comment:"cpu_usage_persentage"`
	RamUsagePersentage   ResourceFields `yaml:"ram_usage_persentage" json:"ram_usage_persentage" comment:"ram_usage_persentage"`
	TrafficUsageMBs      ResourceFields `yaml:"traffic_usage_mbs" json:"traffic_usage_mbs" comment:"traffic_usage_mbs"`
	DiskUsageIOps        ResourceFields `yaml:"disk_usage_iops" json:"disk_usage_iops" comment:"disk_usage_iops"`
	OutputTopSnapshotDir string         `yaml:"output_top_snaphot_dir" json:"output_top_snaphot_dir" comment:"output_top_snaphot_dir"`
}

type EbpfConfig struct {
	NetworkAntirecon      EbpfNetworkAntireconConfig     `yaml:"network_antirecon" json:"network_antirecon" comment:"network_antirecon"`
	UserCommandController UserCommandExecutionController `yaml:"user_command_controller" json:"user_command_controller" comment:"user_command_controller"`
}

type ExporterConfig struct {
	Enabled              bool   `yaml:"enabled" json:"enabled"`
	EndpointAddress      string `yaml:"endpoint_address" json:"endpoint_address" comment:"endpoint_address"`
	UserID               string `yaml:"user_id" json:"user_id" comment:"user_id"`
	ConfigID             string `yaml:"config_id" json:"config_id" comment:"config_id"`
	EndpointRsaPublicKey string `yaml:"endpoint_rsa_public_key" json:"endpoint_rsa_public_key" comment:"endpoint_rsa_public_key"`
}

type Config struct {
	Language           string                `yaml:"language" json:"-" comment:"language"`
	IPWhiteList        []string              `yaml:"ip_whitelist" json:"ip_whitelist" comment:"ip_whitelist"`
	BlockedIPsDatabase string                `yaml:"blocked_ips_database" json:"blocked_ips_database" comment:"blocked_ips_database"`
	FirewallEngine     string                `yaml:"firewall_engine" json:"firewall_engine" comment:"firewall_engine"`
	FirewallChains     []string              `yaml:"firewall_chains" json:"firewall_chains" comment:"firewall_chains"`
	Exporter           ExporterConfig        `yaml:"exporter" json:"exporter" comment:"exporter"`
	SSHMonitor         SSHMonitorConfig      `yaml:"ssh_monitor" json:"ssh_monitor" comment:"ssh_monitor"`
	WebReconMonitor    WebReconMonitorConfig `yaml:"web_recon_monitor" json:"web_recon_monitor" comment:"web_recon_monitor"`
	WebBruteMonitor    WebBruteMonitorConfig `yaml:"web_brute_monitor" json:"web_brute_monitor" comment:"web_brute_monitor"`
	DatabaseMonitor    DatabaseMonitorConfig `yaml:"database_monitor" json:"database_monitor" comment:"database_monitor"`
	ResourceMonitor    ResourceMonitorConfig `yaml:"resource_monitor" json:"resource_monitor" comment:"resource_monitor"`
	EbpfMonitors       EbpfConfig            `yaml:"ebpf_monitors" json:"ebpf_monitors" comment:"ebpf_monitors"`
}

const ipPattern = `?P<ip>(?:\d{1,3}\.){3}\d{1,3}`

func defaultUserCommandExecutionController() UserCommandExecutionController {
	return UserCommandExecutionController{
		Mode: "disabled", BlockType: "positive",
		TargetUsersIDs: []string{}, TargetCommands: []string{},
	}
}

func New() *Config {
	config := &Config{
		Language:           defaultLanguage,
		BlockedIPsDatabase: "/var/open-defender/blocked.db",
		FirewallEngine:     "xdp",
		Exporter: ExporterConfig{
			Enabled:              false,
			EndpointAddress:      "wss://connector.light-defender.ru/ (get this in dashboard.light-defender.ru)",
			UserID:               "your_id (get this in dashboard.light-defender.ru)",
			ConfigID:             "config_id (get this in dashboard.light-defender.ru)",
			EndpointRsaPublicKey: "rsa_pub_key (get this in dashboard.light-defender.ru)",
		},
		SSHMonitor: SSHMonitorConfig{
			BaseFields: BaseFields{
				Mode:          "logger",
				Engine:        "syslog",
				LogPath:       defaultSSHLogPath,
				UnitName:      "sshd",
				Tries:         5,
				WindowSeconds: 300,
				BanSeconds:    900,
				Pattern:       fmt.Sprintf(`Failed password for (?:invalid user )?\S+ from (%s)`, ipPattern),
			},
		},
		WebReconMonitor: WebReconMonitorConfig{
			BaseFields: BaseFields{
				Mode:          "disabled",
				Engine:        "syslog",
				LogPath:       "/var/log/nginx/access.log",
				UnitName:      "nginx",
				Tries:         10,
				WindowSeconds: 60,
				BanSeconds:    600,
				Pattern:       fmt.Sprintf(`(%s) - - \[.*?\] "(?:GET|POST|HEAD) \S+ HTTP/\d\.\d" 40[34]`, ipPattern),
			},
		},
		WebBruteMonitor: WebBruteMonitorConfig{
			BaseFields: BaseFields{
				Mode:          "disabled",
				Engine:        "syslog",
				LogPath:       "/var/log/nginx/access.log",
				UnitName:      "nginx",
				Tries:         5,
				WindowSeconds: 120,
				BanSeconds:    900,
				Pattern:       fmt.Sprintf(`(%s) - - \[.*?\] "POST (?:/login|/wp-login\.php|/admin) HTTP/\d\.\d" 40[13]`, ipPattern),
			},
		},
		DatabaseMonitor: DatabaseMonitorConfig{
			BaseFields: BaseFields{
				Mode:          "disabled",
				Engine:        "journal",
				LogPath:       "/var/log/postgresql/postgresql-16-main.log",
				UnitName:      "postgresql",
				Tries:         5,
				WindowSeconds: 300,
				BanSeconds:    900,
				Pattern:       fmt.Sprintf(`host=(%s).*FATAL:\s+password authentication failed for user`, ipPattern),
			},
		},
		ResourceMonitor: ResourceMonitorConfig{
			Enabled: false,
			CpuUsagePersentage: ResourceFields{
				Warning: 60,
				Alert:   90,
			},
			RamUsagePersentage: ResourceFields{
				Warning: 60,
				Alert:   90,
			},
			TrafficUsageMBs: ResourceFields{
				Warning: 0,
				Alert:   0,
			},
			DiskUsageIOps: ResourceFields{
				Warning: 0,
				Alert:   0,
			},
			OutputTopSnapshotDir: "/var/log/open-defender/",
		},
		EbpfMonitors: EbpfConfig{
			UserCommandController: defaultUserCommandExecutionController(),
			NetworkAntirecon: EbpfNetworkAntireconConfig{
				Mode:           "disabled",
				PortsCount:     10,
				WindowSeconds:  300,
				BanSeconds:     900,
				WhitelistPorts: []uint64{22, 80, 443, 5432, 3306},
				BlacklistPorts: []uint64{},
			},
		},
	}
	config.setFirewallChains()
	return config
}

type NamedMonitor struct {
	Name   string
	Fields *BaseFields
}

func (c *Config) Monitors() []NamedMonitor {
	return []NamedMonitor{
		{"ssh_monitor", &c.SSHMonitor.BaseFields},
		{"web_recon_monitor", &c.WebReconMonitor.BaseFields},
		{"web_brute_monitor", &c.WebBruteMonitor.BaseFields},
		{"database_monitor", &c.DatabaseMonitor.BaseFields},
	}
}

func (bm *BaseFields) Enabled() bool {
	return bm.Mode != modeDisabled
}

func (bm *BaseFields) Source() string {
	if bm.Engine == engineSyslog {
		return bm.LogPath
	}

	return bm.UnitName
}

func (c *Config) GetLocalIps() ([]string, error) {
	var ips []string

	addrs, err := interfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("config.GetLocalIps() -> %w: %v", ErrGettingNetworkInterfaces, err)
	}

	for _, addr := range addrs {
		var ip net.IP

		switch v := addr.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}

		if ip == nil {
			continue
		}

		ips = append(ips, ip.String())
	}

	return ips, nil
}

func (c *Config) SaveConfig(path string) error {
	dir := filepath.Dir(path)

	if err := os.MkdirAll(dir, 0750); err != nil {
		return fmt.Errorf("config.SaveConfig() -> %w: %v", ErrCreateConfigDir, err)
	}

	node := &yaml.Node{}
	if err := encodeNode(node, c); err != nil {
		return fmt.Errorf("config.SaveConfig() -> %w: %v", ErrMarshalConfig, err)
	}

	c.applyComments(node, reflect.TypeOf(*c))

	return saveNode(path, node)
}

// SetLanguage edits the existing YAML tree so unknown settings and explicit zero values survive.
func SetLanguage(path, language string) error {
	if !translations.Language(language).Valid() {
		return translations.Errorf("language: %w: %q, expected en, ru or zh", ErrInvalidValue, language)
	}
	data, err := readConfigFile(path)
	if err != nil {
		return err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := decoder.Decode(&doc); err != nil {
		return fmt.Errorf("%w: %v", ErrParseConfig, err)
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode || decoder.Decode(new(yaml.Node)) != io.EOF {
		return ErrParseConfig
	}
	var cfg Config
	if err := doc.Decode(&cfg); err != nil {
		return fmt.Errorf("%w: %v", ErrParseConfig, err)
	}
	root := doc.Content[0]
	_, value := cfg.findKey(root, "language")
	if value == nil {
		value = &yaml.Node{}
		root.Content = append([]*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: "language"}, value}, root.Content...)
	}
	if value.Anchor != "" || value.Kind == yaml.AliasNode {
		return ErrParseConfig
	}
	value.SetString(language)
	cfg.Language = language
	cfg.applyComments(root, reflect.TypeOf(cfg))
	return saveNode(path, &doc)
}

func saveNode(path string, node *yaml.Node) error {
	dir := filepath.Dir(path)
	data, err := marshalYAML(node)
	if err != nil {
		return fmt.Errorf("config.SaveConfig() -> %w: %v", ErrMarshalConfig, err)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("config.SaveConfig() -> %w: %v", ErrWriteConfig, err)
	}
	defer root.Close()

	if err := replaceConfigFile(root, filepath.Base(path), data); err != nil {
		return fmt.Errorf("config.SaveConfig() -> %w: %v", ErrWriteConfig, err)
	}

	return nil
}

func replaceConfigFile(root *os.Root, name string, data []byte) error {
	tempName := ".open-defender-config-" + rand.Text()
	file, err := root.OpenFile(tempName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}

	_, writeErr := file.Write(data)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	if writeErr = errors.Join(writeErr, file.Close()); writeErr == nil {
		writeErr = root.Rename(tempName, name)
	}
	if writeErr != nil {
		return errors.Join(writeErr, root.Remove(tempName))
	}
	return nil
}

func (c *Config) applyComments(node *yaml.Node, structType reflect.Type) {
	if node.Kind != yaml.MappingNode || structType.Kind() != reflect.Struct {
		return
	}

	for i := range structType.NumField() {
		field := structType.Field(i)
		name, inline := c.yamlName(field)

		if inline {
			c.applyComments(node, field.Type)
			continue
		}

		if name == "" || name == "-" {
			continue
		}

		key, value := c.findKey(node, name)
		if key == nil {
			continue
		}

		if comment := field.Tag.Get(commentTag); comment != "" {
			key.HeadComment = translations.Language(c.Language).RefreshComment(comment, key.HeadComment)
		}

		c.applyComments(value, field.Type)
	}
}

func (c *Config) yamlName(field reflect.StructField) (string, bool) {
	options := strings.Split(field.Tag.Get("yaml"), ",")

	inline := slices.Contains(options[1:], "inline")

	name := options[0]
	if name == "" && !inline {
		name = strings.ToLower(field.Name)
	}

	return name, inline
}

func (c *Config) findKey(node *yaml.Node, name string) (*yaml.Node, *yaml.Node) {
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == name {
			return node.Content[i], node.Content[i+1]
		}
	}

	return nil, nil
}

func (c *Config) LoadConfigReadOnly(path string) error {
	data, err := readConfigFile(path)
	if err != nil {
		return fmt.Errorf("config.LoadConfigReadOnly() -> %w", err)
	}

	c.Language = defaultLanguage
	c.FirewallChains = nil
	c.EbpfMonitors.UserCommandController = defaultUserCommandExecutionController()
	if err := yaml.Unmarshal(data, c); err != nil {
		return fmt.Errorf("config.LoadConfigReadOnly() -> %w: %v", ErrParseConfig, err)
	}
	c.setFirewallChains()

	return nil
}

func (c *Config) LoadConfig(path string) error {
	data, err := readConfigFile(path)
	if errors.Is(err, ErrConfigNotFound) {
		ips, err := c.GetLocalIps()
		if err != nil {
			return fmt.Errorf("config.LoadConfig() -> %w", err)
		}
		c.IPWhiteList = ips
		c.setFirewallChains()
		return c.SaveConfig(path)
	}
	if err != nil {
		return fmt.Errorf("config.LoadConfig() -> %w", err)
	}

	c.Language = defaultLanguage
	c.FirewallChains = nil
	c.EbpfMonitors.UserCommandController = defaultUserCommandExecutionController()
	if err := yaml.Unmarshal(data, c); err != nil {
		return fmt.Errorf("config.LoadConfig() -> %w: %v", ErrParseConfig, err)
	}

	if !translations.Language(c.Language).Valid() {
		c.Language = defaultLanguage
	}
	c.setFirewallChains()

	if err := c.SaveConfig(path); err != nil {
		return err
	}

	return nil
}

func readConfigFile(path string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if os.IsNotExist(err) {
		return nil, fmt.Errorf("%w: %s", ErrConfigNotFound, path)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStatConfig, err)
	}
	defer root.Close()

	name := filepath.Base(path)
	info, err := root.Stat(name)
	if os.IsNotExist(err) {
		return nil, fmt.Errorf("%w: %s", ErrConfigNotFound, path)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStatConfig, err)
	}
	if !info.Mode().IsRegular() {
		return nil, translations.Errorf("%w: %q is not a regular file", ErrReadConfig, path)
	}

	data, err := root.ReadFile(name)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrReadConfig, err)
	}
	return data, nil
}

func (c *Config) setFirewallChains() {
	if len(c.FirewallChains) != 0 {
		return
	}

	switch c.FirewallEngine {
	case "iptables":
		c.FirewallChains = []string{"INPUT", "DOCKER-USER"}
	case "nftables":
		c.FirewallChains = []string{"open_defender", "open_defender_forward"}
	case "firewalld":
		c.FirewallChains = []string{"INPUT", "DOCKER-USER"}
	}
}

func (c *Config) NormalizeFirewallChains() {
	c.setFirewallChains()
}
