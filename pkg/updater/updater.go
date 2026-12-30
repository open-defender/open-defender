package updater

//go:generate mockgen -source=updater.go -destination=mocks/updater_mock.go -package=mocks

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"open-defender/pkg/installer"
	"open-defender/pkg/translations"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

var (
	versionURL = "https://raw.githubusercontent.com/open-defender/open-defender/main/version.txt"
	releaseURL = "https://github.com/open-defender/open-defender/releases/download/%s/open-defender_%s"
)

const (
	fetchTimeout    = 15 * time.Second
	downloadTimeout = 10 * time.Minute
)

var releasedArches = []string{"amd64", "386", "arm64", "arm32"}

var versionPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

var (
	renameFile = os.Rename
	createTemp = os.CreateTemp
	copyFile   = io.Copy
	chmodFile  = os.Chmod
	readAll    = io.ReadAll
	goArch     = runtime.GOARCH
)

type Updater interface {
	Update() error
}

type updater struct {
	lang   translations.Language
	svc    installer.Installer
	in     *bufio.Reader
	out    io.Writer
	client *http.Client
}

func New(svc installer.Installer) Updater { return NewWithLanguage(svc, "en") }
func NewWithLanguage(svc installer.Installer, lang translations.Language) Updater {
	return &updater{
		lang:   lang,
		svc:    svc,
		in:     bufio.NewReader(os.Stdin),
		out:    os.Stdout,
		client: &http.Client{Timeout: downloadTimeout},
	}
}

func (u *updater) fetchChecksum(version, arch string) (string, error) {
	url := fmt.Sprintf(
		"https://api.github.com/repos/open-defender/open-defender/releases/tags/%s",
		version,
	)

	resp, err := u.client.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub API: %s", resp.Status)
	}

	var release struct {
		Assets []struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil {
		return "", err
	}

	for _, asset := range release.Assets {
		if asset.Name == "open-defender_"+arch {
			hash, ok := strings.CutPrefix(asset.Digest, "sha256:")
			decoded, err := hex.DecodeString(hash)

			if !ok || err != nil || len(decoded) != sha256.Size {
				return "", fmt.Errorf("invalid SHA-256 digest")
			}

			return hash, nil
		}
	}

	return "", fmt.Errorf("release checksum not found")
}

func (u *updater) verifyChecksum(name, expected string) error {
	root, err := os.OpenRoot(filepath.Dir(u.svc.BinaryPath()))
	if err != nil {
		return err
	}
	defer root.Close()

	file, err := root.Open(name)
	if err != nil {
		return err
	}
	defer file.Close()

	hash := sha256.New()

	if _, err := io.Copy(hash, file); err != nil {
		return err
	}

	actual := hex.EncodeToString(hash.Sum(nil))

	if !strings.EqualFold(actual, expected) {
		return translations.Errorf(
			"checksum mismatch: expected %s, got %s",
			expected, actual,
		)
	}

	return nil
}

func (u *updater) Update() error {
	version, err := u.resolveVersion()
	if err != nil {
		return fmt.Errorf("updater.Update() -> %w", err)
	}

	arch, err := u.resolveArch()
	if err != nil {
		return fmt.Errorf("updater.Update() -> %w", err)
	}

	url := fmt.Sprintf(releaseURL, version, arch)
	log.Printf(u.lang.Text("downloading %s"), url)

	downloaded, err := u.download(url)
	if err != nil {
		return fmt.Errorf("updater.Update() -> %w", err)
	}
	defer func() {
		if err := removeUpdateFile(downloaded); err != nil {
			log.Printf(u.lang.Text("updater: remove downloaded file: %v"), u.lang.ErrorText(err))
		}
	}()
	expected, err := u.fetchChecksum(version, arch)
	if err != nil {
		return fmt.Errorf("updater.Update() -> %w", err)
	}

	if err := u.verifyChecksum(filepath.Base(downloaded), expected); err != nil {
		return fmt.Errorf("updater.Update() -> %w", err)
	}

	log.Println(u.lang.Text("SHA-256 checksum verified"))
	if err := u.swapBinary(downloaded); err != nil {
		return fmt.Errorf("updater.Update() -> %w", err)
	}

	log.Printf(u.lang.Text("%s updated to %s, check it with: systemctl status %s"), u.svc.ServiceName(), version, u.svc.ServiceName())

	return nil
}

func (u *updater) swapBinary(downloaded string) error {
	target := u.svc.BinaryPath()
	backup := target + ".bak"

	if err := u.svc.Stop(); err != nil {
		return fmt.Errorf("updater.swapBinary() -> %w", err)
	}

	restore := false

	if err := renameFile(target, backup); err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("updater.swapBinary() -> %w: %v", ErrReplaceBinary, err)
		}
	} else {
		restore = true
	}

	if err := renameFile(downloaded, target); err != nil {
		if restore {
			if restoreErr := renameFile(backup, target); restoreErr != nil {
				return translations.Errorf("updater.swapBinary() -> %w: %v, the previous binary is left at %s", ErrReplaceBinary, err, backup)
			}

			if startErr := u.svc.Start(); startErr != nil {
				log.Println(u.lang.ErrorText(startErr))
			}
		}

		return fmt.Errorf("updater.swapBinary() -> %w: %v", ErrReplaceBinary, err)
	}

	if err := u.svc.Start(); err != nil {
		if !restore {
			return fmt.Errorf("updater.swapBinary() -> %w", err)
		}

		log.Printf(u.lang.Text("%v, rolling back to the previous binary"), u.lang.ErrorText(err))

		if restoreErr := renameFile(backup, target); restoreErr != nil {
			return translations.Errorf("updater.swapBinary() -> %w: %v, the previous binary is left at %s", ErrReplaceBinary, restoreErr, backup)
		}

		if startErr := u.svc.Start(); startErr != nil {
			return fmt.Errorf("updater.swapBinary() -> %w", startErr)
		}

		return fmt.Errorf("updater.swapBinary() -> %w", err)
	}

	if restore {
		if err := removeUpdateFile(backup); err != nil {
			log.Printf(u.lang.Text("updater: remove previous binary: %v"), u.lang.ErrorText(err))
		}
	}

	return nil
}

func (u *updater) download(url string) (string, error) {
	response, err := u.client.Get(url)
	if err != nil {
		return "", fmt.Errorf("updater.download() -> %w: %v", ErrDownloadRelease, err)
	}
	defer response.Body.Close()

	if response.StatusCode == http.StatusNotFound {
		return "", fmt.Errorf("updater.download() -> %w: %s", ErrReleaseNotFound, url)
	}

	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("updater.download() -> %w: %s: %s", ErrDownloadRelease, response.Status, url)
	}

	target := u.svc.BinaryPath()

	file, err := createTemp(filepath.Dir(target), filepath.Base(target)+".new-*")
	if err != nil {
		return "", fmt.Errorf("updater.download() -> %w: %v", ErrWriteBinary, err)
	}
	_, copyErr := copyFile(file, response.Body)
	if err := errors.Join(copyErr, file.Close()); err != nil {
		return "", fmt.Errorf("updater.download() -> %w: %w", ErrWriteBinary, errors.Join(err, removeUpdateFile(file.Name())))
	}

	if err := chmodFile(file.Name(), 0755); err != nil {
		return "", fmt.Errorf("updater.download() -> %w: %w", ErrWriteBinary, errors.Join(err, removeUpdateFile(file.Name())))
	}

	return file.Name(), nil
}

func removeUpdateFile(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (u *updater) resolveVersion() (string, error) {
	suggestion, err := u.fetchVersion()
	if err != nil {
		log.Printf(u.lang.Text("%v, enter the version by hand"), u.lang.ErrorText(err))
	}

	answer, err := u.ask(u.lang.Text("version"), suggestion)
	if err != nil {
		return "", fmt.Errorf("updater.resolveVersion() -> %w", err)
	}

	if answer == "" {
		return "", fmt.Errorf("updater.resolveVersion() -> %w", ErrEmptyVersion)
	}

	if !versionPattern.MatchString(answer) {
		return "", fmt.Errorf("updater.resolveVersion() -> %w: %q", ErrInvalidVersion, answer)
	}

	return answer, nil
}

func (u *updater) fetchVersion() (string, error) {
	client := &http.Client{Timeout: fetchTimeout}

	response, err := client.Get(versionURL)
	if err != nil {
		return "", fmt.Errorf("updater.fetchVersion() -> %w: %v", ErrFetchVersion, err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("updater.fetchVersion() -> %w: %s", ErrFetchVersion, response.Status)
	}

	body, err := readAll(io.LimitReader(response.Body, 256))
	if err != nil {
		return "", fmt.Errorf("updater.fetchVersion() -> %w: %v", ErrFetchVersion, err)
	}

	version := strings.TrimSpace(string(body))
	if version == "" {
		return "", translations.Errorf("updater.fetchVersion() -> %w: %s is empty", ErrFetchVersion, versionURL)
	}

	if !versionPattern.MatchString(version) {
		return "", fmt.Errorf("updater.fetchVersion() -> %w: %q", ErrInvalidVersion, version)
	}

	return version, nil
}

func (u *updater) resolveArch() (string, error) {
	suggestion, err := u.detectArch()
	if err != nil {
		log.Printf(u.lang.Text("%v, enter the architecture by hand"), u.lang.ErrorText(err))
	}

	answer, err := u.ask(fmt.Sprintf(u.lang.Text("architecture (%s)"), strings.Join(releasedArches, ", ")), suggestion)
	if err != nil {
		return "", fmt.Errorf("updater.resolveArch() -> %w", err)
	}

	if !slices.Contains(releasedArches, answer) {
		return "", translations.Errorf("updater.resolveArch() -> %w: %q, expected one of: %s", ErrUnknownArch, answer, strings.Join(releasedArches, ", "))
	}

	return answer, nil
}

func (u *updater) detectArch() (string, error) {
	switch goArch {
	case "amd64":
		return "amd64", nil
	case "386":
		return "386", nil
	case "arm64":
		return "arm64", nil
	case "arm":
		return "arm32", nil
	default:
		return "", fmt.Errorf("updater.detectArch() -> %w: %s", ErrUnknownArch, goArch)
	}
}

func (u *updater) ask(prompt string, suggestion string) (string, error) {
	if suggestion != "" {
		fmt.Fprintf(u.out, "%s [%s]: ", prompt, suggestion)
	} else {
		fmt.Fprintf(u.out, "%s: ", prompt)
	}

	line, err := u.in.ReadString('\n')
	if err != nil && (err != io.EOF || line == "") {
		return "", fmt.Errorf("updater.ask() -> %w: %v", ErrReadInput, err)
	}

	answer := strings.TrimSpace(line)
	if answer == "" {
		return suggestion, nil
	}

	return answer, nil
}
