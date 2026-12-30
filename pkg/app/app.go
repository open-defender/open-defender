package app

//go:generate mockgen -source=app.go -destination=mocks/app_mock.go -package=mocks

import (
	"fmt"
	"log"
	"open-defender/pkg/banpool"
	"open-defender/pkg/config"
	"open-defender/pkg/installer"
	"open-defender/pkg/monitor"
	"open-defender/pkg/translations"
	"open-defender/pkg/updater"
	"os"
	"strings"
	"text/tabwriter"
)

type App interface {
	Initialize() error
	Install() error
	Update() error
	TestConfig() error
	Status() error
	Restart() error
	Run()
}

type app struct {
	lang       translations.Language
	cfg        *config.Config
	configPath string
	bp         banpool.BanPool
	installer  installer.Installer
	updater    updater.Updater
}

const ConfigPath = "/etc/open-defender/config.yaml"

func New() App { return NewWithLanguage("en") }
func NewWithLanguage(lang translations.Language) App {
	inst := installer.New()

	return &app{
		configPath: ConfigPath,
		lang:       lang,
		cfg:        &config.Config{},
		installer:  inst,
		updater:    updater.NewWithLanguage(inst, lang),
	}
}

func (a *app) Initialize() error {
	cfg := config.New()
	err := cfg.LoadConfig(a.configPath)
	if err != nil {
		return fmt.Errorf("app.Initialize() -> %w", err)
	}
	if problems := cfg.ValidateMonitoringIn(a.lang); len(problems) != 0 {
		return translations.Errorf("app.Initialize() -> %w: %s: %d problem(s)", config.ErrInvalidConfig, a.configPath, len(problems))
	}
	a.cfg = cfg
	a.bp, err = banpool.New(cfg)
	if err != nil {
		return fmt.Errorf("app.Initialize() -> %w", err)
	}
	return nil
}

func (a *app) Install() error {
	if err := a.installer.Install(); err != nil {
		return fmt.Errorf("app.Install() -> %w", err)
	}

	log.Printf(a.lang.Text("%s installed and started, check it with: systemctl status %s"), a.installer.ServiceName(), a.installer.ServiceName())

	return nil
}

func (a *app) Update() error {
	if err := a.updater.Update(); err != nil {
		return fmt.Errorf("app.Update() -> %w", err)
	}

	return nil
}

func (a *app) Restart() error {
	if err := a.installer.Restart(); err != nil {
		return fmt.Errorf("app.Restart() -> %w", err)
	}

	log.Printf(a.lang.Text("%s restarted, check it with: systemctl status %s"), a.installer.ServiceName(), a.installer.ServiceName())

	return nil
}

func (a *app) TestConfig() error {
	cfg := config.New()

	if err := cfg.LoadConfigReadOnly(a.configPath); err != nil {
		return fmt.Errorf("app.TestConfig() -> %w", err)
	}

	problems := cfg.ValidateIn(a.lang)
	if len(problems) != 0 {
		for _, problem := range problems {
			log.Println(a.lang.ErrorText(problem))
		}

		return translations.Errorf("app.TestConfig() -> %w: %s: %d problem(s)", config.ErrInvalidConfig, a.configPath, len(problems))
	}

	log.Printf(a.lang.Text("%s is valid"), a.configPath)

	return nil
}

func (a *app) Status() error {
	cfg := config.New()

	if err := cfg.LoadConfigReadOnly(a.configPath); err != nil {
		return fmt.Errorf("app.Status() -> %w", err)
	}

	fmt.Printf("%s\n\n", a.configPath)

	writer := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)

	fmt.Fprintln(writer, a.lang.Text("MONITOR\tMODE\tENGINE\tSOURCE\tTRIES"))

	var disabled []string

	for _, monitor := range cfg.Monitors() {
		if !monitor.Fields.Enabled() {
			disabled = append(disabled, monitor.Name)
			continue
		}

		tries := fmt.Sprintf(a.lang.Text("%d in %ds"), monitor.Fields.Tries, monitor.Fields.WindowSeconds)
		if monitor.Fields.Mode == "blocker" {
			tries += fmt.Sprintf(a.lang.Text(", ban %ds"), monitor.Fields.BanSeconds)
		}

		fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\n", monitor.Name, monitor.Fields.Mode, monitor.Fields.Engine, monitor.Fields.Source(), tries)
	}

	if cfg.ResourceMonitor.Enabled {
		fmt.Fprintf(writer, "resource_monitor\t%s\t-\t%s\t%s\n", a.lang.Text("enabled"), cfg.ResourceMonitor.OutputTopSnapshotDir, a.resourceLimits(&cfg.ResourceMonitor))
	} else {
		disabled = append(disabled, "resource_monitor")
	}

	network := cfg.EbpfMonitors.NetworkAntirecon
	if network.Mode == "" || network.Mode == "disabled" {
		disabled = append(disabled, "network_antirecon")
	} else {
		tries := fmt.Sprintf(a.lang.Text("%d ports in %ds"), network.PortsCount, network.WindowSeconds)
		if network.Mode == "blocker" {
			tries += fmt.Sprintf(a.lang.Text(", ban %ds"), network.BanSeconds)
		}
		fmt.Fprintf(writer, "network_antirecon\t%s\tebpf\t-\t%s\n", network.Mode, tries)
	}
	command := cfg.EbpfMonitors.UserCommandController
	if command.Mode == "" || command.Mode == "disabled" {
		disabled = append(disabled, "user_command_controller")
	} else {
		fmt.Fprintf(writer, "user_command_controller\t%s\tebpf\t-\t-\n", command.Mode)
	}

	if err := writer.Flush(); err != nil {
		return fmt.Errorf("app.Status() -> %w: %v", ErrWriteStatus, err)
	}

	if len(disabled) != 0 {
		fmt.Printf("\n%s: %s\n", a.lang.Text("disabled"), strings.Join(disabled, ", "))
	}

	return nil
}

func (a *app) resourceLimits(rm *config.ResourceMonitorConfig) string {
	limits := []struct {
		name   string
		fields config.ResourceFields
	}{
		{"cpu", rm.CpuUsagePersentage},
		{"ram", rm.RamUsagePersentage},
		{"traffic", rm.TrafficUsageMBs},
		{"disk", rm.DiskUsageIOps},
	}

	var set []string

	for _, limit := range limits {
		if limit.fields.Warning == 0 && limit.fields.Alert == 0 {
			continue
		}

		set = append(set, fmt.Sprintf("%s %d/%d", a.lang.Text(limit.name), limit.fields.Warning, limit.fields.Alert))
	}

	if len(set) == 0 {
		return a.lang.Text("no limits")
	}

	return strings.Join(set, ", ")
}

func (a *app) Run() {
	mh := monitor.New(a.cfg, a.bp, a.configPath)
	mh.RunMonitoring()
}
