package installer

//go:generate mockgen -source=installer.go -destination=mocks/installer_mock.go -package=mocks

import (
	"fmt"
	"io"
	"open-defender/pkg/translations"
	"os"
	"os/exec"
	"path"
	"path/filepath"
)

const serviceName = "open-defender"

var (
	runSystemctl = func(action string) ([]byte, error) {
		switch action {
		case "start":
			return exec.Command("systemctl", "start", serviceName).CombinedOutput()
		case "stop":
			return exec.Command("systemctl", "stop", serviceName).CombinedOutput()
		case "restart":
			return exec.Command("systemctl", "restart", serviceName).CombinedOutput()
		case "enable":
			return exec.Command("systemctl", "enable", serviceName).CombinedOutput()
		case "daemon-reload":
			return exec.Command("systemctl", "daemon-reload").CombinedOutput()
		default:
			return nil, fmt.Errorf("unsupported systemctl action %q", action)
		}
	}
	osExecutable   = os.Executable
	evalSymlinks   = filepath.EvalSymlinks
	openExecutable = os.Open
	openBinary     = os.OpenFile
	copyBinary     = io.Copy
)

const unitTemplate = `[Unit]
Description=Open Defender
After=network.target

[Service]
Type=simple
ExecStart=%s
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`

type Installer interface {
	Install() error
	ServiceName() string
	BinaryPath() string
	Start() error
	Stop() error
	Restart() error
}

type installer struct {
	binaryPath string
	unitPath   string
}

func New() Installer {
	return &installer{
		binaryPath: path.Join("/", "usr", "bin", serviceName),
		unitPath:   path.Join("/", "etc", "systemd", "system", serviceName+".service"),
	}
}

func (i *installer) ServiceName() string {
	return serviceName
}

func (i *installer) BinaryPath() string {
	return i.binaryPath
}

func (i *installer) Start() error {
	if output, err := runSystemctl("start"); err != nil {
		return fmt.Errorf("installer.Start() -> %w: %v: %s", ErrStartService, err, output)
	}

	return nil
}

func (i *installer) Stop() error {
	if output, err := runSystemctl("stop"); err != nil {
		return fmt.Errorf("installer.Stop() -> %w: %v: %s", ErrStopService, err, output)
	}

	return nil
}

func (i *installer) Restart() error {
	if output, err := runSystemctl("restart"); err != nil {
		return fmt.Errorf("installer.Restart() -> %w: %v: %s", ErrRestartService, err, output)
	}

	return nil
}

func (i *installer) Install() error {
	if err := i.installBinary(); err != nil {
		return fmt.Errorf("installer.Install() -> %w", err)
	}

	if err := i.installUnit(); err != nil {
		return fmt.Errorf("installer.Install() -> %w", err)
	}

	if err := i.enableService(); err != nil {
		return fmt.Errorf("installer.Install() -> %w", err)
	}

	return nil
}

func (i *installer) installBinary() error {
	executable, err := osExecutable()
	if err != nil {
		return fmt.Errorf("installer.installBinary() -> %w: %v", ErrGettingExecutable, err)
	}

	executable, err = evalSymlinks(executable)
	if err != nil {
		return fmt.Errorf("installer.installBinary() -> %w: %v", ErrGettingExecutable, err)
	}

	if executable == i.binaryPath {
		return nil
	}

	source, err := openExecutable(executable)
	if err != nil {
		return fmt.Errorf("installer.installBinary() -> %w: %v", ErrOpenExecutable, err)
	}
	defer source.Close()

	dir := filepath.Dir(i.binaryPath)
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("installer.installBinary() -> %w: %v", ErrCreateBinaryDir, err)
	}
	if !info.IsDir() {
		return translations.Errorf("installer.installBinary() -> %w: %q is not a directory", ErrCreateBinaryDir, dir)
	}

	if err := os.Remove(i.binaryPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("installer.installBinary() -> %w: %v", ErrReplaceBinary, err)
	}

	destination, err := openBinary(i.binaryPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0755)
	if err != nil {
		return fmt.Errorf("installer.installBinary() -> %w: %v", ErrWriteBinary, err)
	}
	defer destination.Close()

	if _, err := copyBinary(destination, source); err != nil {
		return fmt.Errorf("installer.installBinary() -> %w: %v", ErrWriteBinary, err)
	}

	return nil
}

func (i *installer) installUnit() error {
	root, err := os.OpenRoot(filepath.Dir(i.unitPath))
	if err != nil {
		return fmt.Errorf("installer.installUnit() -> %w: %v", ErrCreateUnitDir, err)
	}
	defer root.Close()

	unit := fmt.Sprintf(unitTemplate, i.binaryPath)

	// #nosec G306 -- The systemd unit is public metadata and contains no credentials.
	if err := root.WriteFile(filepath.Base(i.unitPath), []byte(unit), 0644); err != nil {
		return fmt.Errorf("installer.installUnit() -> %w: %v", ErrWriteUnit, err)
	}

	return nil
}

func (i *installer) enableService() error {
	if output, err := runSystemctl("daemon-reload"); err != nil {
		return fmt.Errorf("installer.enableService() -> %w: %v: %s", ErrDaemonReload, err, output)
	}

	if output, err := runSystemctl("enable"); err != nil {
		return fmt.Errorf("installer.enableService() -> %w: %v: %s", ErrEnableService, err, output)
	}

	if err := i.Restart(); err != nil {
		return fmt.Errorf("installer.enableService() -> %w", err)
	}

	return nil
}
