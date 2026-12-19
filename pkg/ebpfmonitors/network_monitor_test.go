//go:build linux

package ebpfmonitors

import (
	"bytes"
	"context"
	"errors"
	"log"
	"strings"
	"testing"

	"open-defender/pkg/banpool/mocks"
	"open-defender/pkg/config"
	gobpfs "open-defender/pkg/ebpfmonitors/gobpfs"

	"go.uber.org/mock/gomock"
)

func TestNetworkWhitelistBitmap(t *testing.T) {
	spec, err := gobpfs.LoadNetworkMonitor()
	if err != nil {
		t.Fatal(err)
	}
	v := spec.Variables[gobpfs.NetworkMonitorVarWhitelistPorts]
	if v == nil || v.Size() != 8192 {
		t.Fatal("missing or invalid port bitmap")
	}
	for _, ports := range []portSet{{0: {}, 7: {}, 8: {}, 443: {}, 65535: {}}, {}} {
		if err := v.Set(ports.bitmap()); err != nil {
			t.Fatal(err)
		}
		var bits [8192]byte
		if err := v.Get(&bits); err != nil {
			t.Fatal(err)
		}
		for port := range 65536 {
			_, want := ports[uint16(port)]
			if got := bits[port/8]&(1<<(port%8)) != 0; got != want {
				t.Fatalf("port %d: allowed=%v, want %v", port, got, want)
			}
		}
	}
}

func TestNetworkProgramHasBanMapAndScanSwitch(t *testing.T) {
	spec, err := gobpfs.LoadNetworkMonitor()
	if err != nil {
		t.Fatal(err)
	}
	m := spec.Maps["banned_ips"]
	if m == nil || m.KeySize != 4 || m.ValueSize != 1 || m.MaxEntries != 65536 {
		t.Fatalf("unexpected ban map: %+v", m)
	}
	if spec.Variables["collect_scan_events"] == nil {
		t.Fatal("missing scan event switch")
	}
	if err := spec.Variables["collect_scan_events"].Set(uint32(0)); err != nil {
		t.Fatal(err)
	}
}

func newNetworkMonitor(t *testing.T, cfg config.EbpfNetworkAntireconConfig, bp *mocks.MockBanPool, logFunction func(string, bool)) *networkMonitor {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return &networkMonitor{ctx: ctx, cancel: cancel, cfg: cfg, bp: bp, logFunction: logFunction}
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	original := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(original) })
	return &buf
}

func TestNewNetworkMonitor(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	nm := NewNetworkMonitor(ctx, cancel, config.EbpfNetworkAntireconConfig{}, nil, func(string, bool) {}, nil)
	if nm == nil {
		t.Fatal("NewNetworkMonitor() returned nil")
	}
}

func TestParseEvent(t *testing.T) {
	// 192.168.1.5:80 as written by bpfel, including struct padding.
	sample := []byte{5, 1, 168, 192, 0x50, 0x00, 0x00, 0x00}
	event, ok := parseEvent(sample)
	if !ok {
		t.Fatal("parseEvent() rejected a valid sample")
	}
	if event.SrcIP != 0xC0A80105 {
		t.Errorf("SrcIP = %#x, want 0xC0A80105", event.SrcIP)
	}
	if event.DestPort != 80 {
		t.Errorf("DestPort = %d, want 80", event.DestPort)
	}

	if _, ok := parseEvent([]byte{1, 2, 3}); ok {
		t.Error("parseEvent() accepted a short sample")
	}
}

func TestIPString(t *testing.T) {
	if got := ipString(0xC0A80105); got != "192.168.1.5" {
		t.Errorf("ipString() = %q, want 192.168.1.5", got)
	}
	if got := ipString(0); got != "0.0.0.0" {
		t.Errorf("ipString() = %q, want 0.0.0.0", got)
	}
}

func TestPortsToSet(t *testing.T) {
	set, err := portsToSet([]uint64{0, 22, 80, 65535})
	if err != nil {
		t.Fatalf("portsToSet() error = %v", err)
	}
	if len(set) != 4 {
		t.Fatalf("len = %d, want 4", len(set))
	}
	for _, port := range []uint16{0, 22, 80, 65535} {
		if _, ok := set[port]; !ok {
			t.Errorf("port %d missing", port)
		}
	}
	if _, err := portsToSet([]uint64{22, 65536}); !errors.Is(err, config.ErrInvalidValue) {
		t.Errorf("portsToSet() error = %v, want ErrInvalidValue", err)
	}
}

func TestReport(t *testing.T) {
	t.Run("whitelisted IP is neither banned nor reported", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		bp := mocks.NewMockBanPool(ctrl)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		nm := NewNetworkMonitor(ctx, cancel, config.EbpfNetworkAntireconConfig{Mode: "blocker", BanSeconds: 60}, bp, func(string, bool) { t.Error("whitelisted IP was reported") }, []string{"::ffff:1.2.3.4"}).(*networkMonitor)
		nm.report("1.2.3.4", "scan")
	})
	t.Run("logger does not ban", func(t *testing.T) {
		var gotMessage string
		logFunction := func(message string, isNewBan bool) {
			gotMessage = message
			if isNewBan {
				t.Error("logger unexpectedly reported a new ban")
			}
		}
		nm := newNetworkMonitor(t, config.EbpfNetworkAntireconConfig{Mode: "logger"}, nil, logFunction)
		nm.report("1.2.3.4", "network_antirecon -> scan")
		if gotMessage != "network_antirecon -> scan" {
			t.Errorf("message = %q", gotMessage)
		}
	})

	t.Run("blocker bans", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		bp := mocks.NewMockBanPool(ctrl)
		bp.EXPECT().BanIP(gomock.Any(), "1.2.3.4", uint64(60)).Return(false, nil)

		logFunction := func(_ string, isNewBan bool) {
			if !isNewBan {
				t.Error("blocker did not report a new ban")
			}
		}
		nm := newNetworkMonitor(t, config.EbpfNetworkAntireconConfig{Mode: "blocker", BanSeconds: 60}, bp, logFunction)
		nm.report("1.2.3.4", "network_antirecon -> scan")
	})

	t.Run("blocker ban error", func(t *testing.T) {
		buf := captureLog(t)
		ctrl := gomock.NewController(t)
		bp := mocks.NewMockBanPool(ctrl)
		bp.EXPECT().BanIP(gomock.Any(), "1.2.3.4", uint64(60)).Return(false, errors.New("boom"))

		logFunction := func(_ string, _ bool) { t.Error("alert emitted after ban error") }
		nm := newNetworkMonitor(t, config.EbpfNetworkAntireconConfig{Mode: "blocker", BanSeconds: 60}, bp, logFunction)
		nm.report("1.2.3.4", "network_antirecon -> scan")
		if !strings.Contains(buf.String(), "boom") {
			t.Errorf("log = %q, want it to contain the ban error", buf.String())
		}
	})
}

func TestRunDisabled(t *testing.T) {
	alerted := false
	logFunction := func(string, bool) { alerted = true }
	nm := newNetworkMonitor(t, config.EbpfNetworkAntireconConfig{Mode: "disabled"}, nil, logFunction)
	if err := nm.Run(); err != nil {
		t.Fatalf("error = %v", err)
	}
	if alerted {
		t.Error("disabled monitor produced an alert")
	}
}
