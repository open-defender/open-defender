package monitor

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"open-defender/pkg/config"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/client"
	"github.com/docker/docker/pkg/stdcopy"
	"github.com/fsnotify/fsnotify"
)

var startSource = func(ctx context.Context, bm *config.BaseFields, logsChan chan<- string) error {
	switch bm.Engine {
	case "docker":
		go connectToDocker(ctx, bm.UnitName, logsChan)
	case "journal":
		go connectToJournal(ctx, bm.UnitName, logsChan)
	case "syslog":
		go connectToSyslog(ctx, bm.LogPath, logsChan)
	default:
		return fmt.Errorf("monitor.RunBaseMonitor(engine: %s) -> %w", bm.Engine, ErrEngineNotFound)
	}

	return nil
}

func connectToDocker(ctx context.Context, containerName string, logsChan chan<- string) {
	runSource(ctx, fmt.Sprintf("connectToDocker(containerName: %s)", containerName), logsChan,
		func(ctx context.Context, logsChan chan<- string) error {
			return attachToDocker(ctx, containerName, logsChan)
		})
}

func connectToJournal(ctx context.Context, unitName string, logsChan chan<- string) {
	runSource(ctx, fmt.Sprintf("connectToJournal(unitName: %s)", unitName), logsChan,
		func(ctx context.Context, logsChan chan<- string) error {
			return attachToJournal(ctx, unitName, logsChan)
		})
}

func connectToSyslog(ctx context.Context, path string, logsChan chan<- string) {
	runSource(ctx, fmt.Sprintf("connectToSyslog(path: %s)", path), logsChan,
		func(ctx context.Context, logsChan chan<- string) error {
			return attachToSyslog(ctx, path, logsChan)
		})
}

func runSource(ctx context.Context, name string, logsChan chan<- string, attach func(context.Context, chan<- string) error) {
	defer close(logsChan)

	for {
		if err := attach(ctx, logsChan); err != nil && ctx.Err() == nil {
			log.Printf("monitor.%s -> %v, retrying in %s", name, err, sourceRetryInterval)
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(sourceRetryInterval):
		}
	}
}

func attachToDocker(ctx context.Context, containerName string, logsChan chan<- string) error {
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCantConnectToDocker, err)
	}
	defer cli.Close()

	reader, err := cli.ContainerLogs(ctx, containerName, container.LogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Follow:     true,
		Tail:       "0",
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCantReadContainerLogs, err)
	}
	defer reader.Close()

	pr, pw := io.Pipe()
	go func() {
		_, err := stdcopy.StdCopy(pw, pw, reader)
		pw.CloseWithError(err)
	}()

	scanner := bufio.NewScanner(pr)
	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return nil
		case logsChan <- scanner.Text():
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("%w: %v", ErrCantReadContainerLogs, err)
	}

	return fmt.Errorf("%w: logs of the container ended", ErrCantReadContainerLogs)
}

func attachToJournal(ctx context.Context, unitName string, logsChan chan<- string) error {
	if err := config.ValidateJournalUnit(unitName); err != nil {
		return fmt.Errorf("%w: %w", ErrCantConnectToJournal, err)
	}
	commandCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// #nosec G204 -- The executable is fixed and the validated selector stays in one --unit argument.
	command := exec.CommandContext(commandCtx, journalctlCommand,
		"--unit="+unitName, "--follow", "--lines", "0", "--output", "cat")

	stdout, err := command.StdoutPipe()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCantConnectToJournal, err)
	}

	var stderr bytes.Buffer
	command.Stderr = &stderr

	if err := command.Start(); err != nil {
		return fmt.Errorf("%w: %v", ErrCantConnectToJournal, err)
	}

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, bufio.MaxScanTokenSize), maxLogLineSize)

readLogs:
	for scanner.Scan() {
		select {
		case <-ctx.Done():
			break readLogs
		case logsChan <- scanner.Text():
		}
	}

	scanErr := scanner.Err()
	if scanErr != nil || ctx.Err() != nil {
		cancel()
	}

	waitErr := command.Wait()
	if ctx.Err() != nil {
		return nil
	}
	if err := errors.Join(scanErr, waitErr); err != nil {
		return fmt.Errorf("%w: %w: %s", ErrCantReadJournal, err, strings.TrimSpace(stderr.String()))
	}

	return fmt.Errorf("%w: journalctl exited", ErrCantReadJournal)
}

func attachToSyslog(ctx context.Context, path string, logsChan chan<- string) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCantWatchLogFile, err)
	}
	defer watcher.Close()

	file, err := openLogFile(ctx, path)
	if err != nil {
		return err
	}
	closeLog := func() {
		if file != nil {
			if err := file.Close(); err != nil {
				log.Printf("monitor: close log file %q: %v", path, err)
			}
			file = nil
		}
	}
	defer closeLog()

	if _, err := file.Seek(0, io.SeekEnd); err != nil {
		return fmt.Errorf("%w: %v", ErrCantReadLogFile, err)
	}

	if err := watcher.Add(path); err != nil {
		return fmt.Errorf("%w: %v", ErrCantWatchLogFile, err)
	}

	reader := bufio.NewReader(file)

	readNewLines := func() {
		for {
			line, err := reader.ReadString('\n')
			if len(line) > 0 {
				select {
				case logsChan <- line:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			return nil

		case event, ok := <-watcher.Events:
			if !ok {
				return fmt.Errorf("%w", ErrWatcherClosed)
			}
			if event.Has(fsnotify.Write) {
				readNewLines()
			}
			if event.Has(fsnotify.Rename) || event.Has(fsnotify.Remove) {
				readNewLines()
				closeLog()

				file, err = openLogFile(ctx, path)
				if err != nil {
					return err
				}

				reader = bufio.NewReader(file)

				if err := watcher.Add(path); err != nil {
					return fmt.Errorf("%w: %v", ErrCantWatchLogFile, err)
				}
			}

		case err, ok := <-watcher.Errors:
			if !ok {
				return fmt.Errorf("%w", ErrWatcherClosed)
			}
			return fmt.Errorf("%w: %v", ErrCantWatchLogFile, err)
		}
	}
}

func openLogFile(ctx context.Context, path string) (*os.File, error) {
	var err error

	for range openLogFileRetries {
		var file *os.File

		file, err = openRegularLog(path)
		if err == nil {
			return file, nil
		}

		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %v", ErrCantOpenLogFile, err)
		case <-time.After(openLogFileRetryInterval):
		}
	}

	return nil, fmt.Errorf("%w: %v", ErrCantOpenLogFile, err)
}

func openRegularLog(path string) (*os.File, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()

	name := filepath.Base(path)
	info, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", path)
	}

	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err = file.Stat()
	if err == nil && info.Mode().IsRegular() {
		return file, nil
	}
	_ = file.Close()
	if err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("%q is not a regular file", path)
}
