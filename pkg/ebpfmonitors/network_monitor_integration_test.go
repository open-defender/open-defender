//go:build linux && integration

package ebpfmonitors

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"open-defender/pkg/config"
	gobpfs "open-defender/pkg/ebpfmonitors/gobpfs"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

func TestXDPFirewallPartialAttachmentIntegration(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("loading eBPF requires root")
	}
	_ = rlimit.RemoveMemlock()
	banMap, err := ebpf.NewMap(&ebpf.MapSpec{Name: "banned_ips", Type: ebpf.Hash, KeySize: 4, ValueSize: 1, MaxEntries: 65536})
	if err != nil {
		t.Fatalf("create ban map: %v", err)
	}
	defer banMap.Close()
	loopback, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	missing := net.Interface{Index: 2147483647, Name: "missing-test-interface", Flags: net.FlagUp}
	original := networkInterfaces
	t.Cleanup(func() { networkInterfaces = original })
	for _, tc := range []struct {
		name       string
		interfaces []net.Interface
		wantError  bool
	}{
		{"one failed, one attached", []net.Interface{missing, *loopback}, false},
		{"none attached", []net.Interface{missing}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			networkInterfaces = func() ([]net.Interface, error) { return tc.interfaces, nil }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			monitor := NewNetworkMonitor(ctx, cancel, config.EbpfNetworkAntireconConfig{Mode: "disabled"}, nil, func(string, bool) {}, nil, banMap)
			result := make(chan error, 1)
			go func() { result <- monitor.Run() }()
			if tc.wantError {
				select {
				case err := <-result:
					if !errors.Is(err, ErrCantAttachProgram) || !strings.Contains(err.Error(), "missing-test-interface") {
						t.Fatalf("Run error = %v", err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("Run did not report failure")
				}
				return
			}
			select {
			case err := <-result:
				t.Fatalf("Run stopped despite an attached interface: %v", err)
			case <-time.After(300 * time.Millisecond):
			}
			cancel()
			select {
			case err := <-result:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Run did not stop after cancellation")
			}
		})
	}
}

func TestXDPBanFilteringIntegration(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("loading eBPF requires root")
	}
	_ = rlimit.RemoveMemlock()
	spec, err := gobpfs.LoadNetworkMonitor()
	if err != nil {
		t.Fatal(err)
	}
	if err := spec.Variables["collect_scan_events"].Set(uint32(0)); err != nil {
		t.Fatal(err)
	}
	var objs gobpfs.NetworkMonitorObjects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		t.Fatalf("cannot load eBPF: %v", err)
	}
	defer objs.Close()

	ip := uint32(0xc0000201)
	if err := objs.BannedIps.Put(ip, uint8(1)); err != nil {
		t.Fatal(err)
	}
	for _, vlan := range []bool{false, true} {
		packet := make([]byte, 64)
		offset := 14
		if vlan {
			binary.BigEndian.PutUint16(packet[12:14], 0x8100)
			binary.BigEndian.PutUint16(packet[16:18], 0x0800)
			offset = 18
		} else {
			binary.BigEndian.PutUint16(packet[12:14], 0x0800)
		}
		packet[offset] = 0x45
		packet[offset+9] = 17 // UDP must be filtered too.
		binary.BigEndian.PutUint32(packet[offset+12:offset+16], ip)
		result, _, err := objs.XdpNetworkMonitor.Test(packet)
		if err != nil {
			t.Fatal(err)
		}
		if result != 1 {
			t.Fatalf("vlan=%v: banned packet returned %d, want XDP_DROP", vlan, result)
		}
		binary.BigEndian.PutUint32(packet[offset+12:offset+16], ip+1)
		result, _, err = objs.XdpNetworkMonitor.Test(packet)
		if err != nil {
			t.Fatal(err)
		}
		if result != 2 {
			t.Fatalf("vlan=%v: unbanned packet returned %d, want XDP_PASS", vlan, result)
		}
	}
	if err := objs.BannedIps.Delete(ip); err != nil {
		t.Fatal(err)
	}
	unbanned := make([]byte, 64)
	binary.BigEndian.PutUint16(unbanned[12:14], 0x0800)
	unbanned[14] = 0x45
	unbanned[23] = 17
	binary.BigEndian.PutUint32(unbanned[26:30], ip)
	if result, _, err := objs.XdpNetworkMonitor.Test(unbanned); err != nil || result != 2 {
		t.Fatalf("unbanned packet result=%d err=%v", result, err)
	}
	reader, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	packet := make([]byte, 64)
	binary.BigEndian.PutUint16(packet[12:14], 0x0800)
	packet[14] = 0x45
	packet[23] = 6
	packet[47] = 0x02 // TCP SYN
	if result, _, err := objs.XdpNetworkMonitor.Test(packet); err != nil || result != 2 {
		t.Fatalf("SYN result=%d err=%v", result, err)
	}
	reader.SetDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := reader.Read(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("disabled scan collection produced an event or unexpected error: %v", err)
	}
}

func TestXDPWhitelistIntegration(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("loading eBPF requires root")
	}
	_ = rlimit.RemoveMemlock()
	spec, err := gobpfs.LoadNetworkMonitor()
	if err != nil {
		t.Fatal(err)
	}
	ports := portSet{0: {}, 443: {}, 65535: {}}
	if err := spec.Variables[gobpfs.NetworkMonitorVarWhitelistPorts].Set(ports.bitmap()); err != nil {
		t.Fatal(err)
	}
	var objs gobpfs.NetworkMonitorObjects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		t.Fatal(err)
	}
	defer objs.Close()
	reader, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	const ip = uint32(0xc0000201)
	packet := make([]byte, 64)
	binary.BigEndian.PutUint16(packet[12:14], 0x0800)
	packet[14], packet[23], packet[47] = 0x45, 6, 0x02 // IPv4 TCP SYN
	binary.BigEndian.PutUint32(packet[26:30], ip)
	send := func(port uint16, want uint32) {
		t.Helper()
		binary.BigEndian.PutUint16(packet[36:38], port)
		if got, _, err := objs.XdpNetworkMonitor.Test(packet); err != nil || got != want {
			t.Fatalf("port %d: XDP result=%d, want %d, err=%v", port, got, want, err)
		}
	}
	for port := range ports {
		send(port, 2) // XDP_PASS
	}
	const unlisted = 0xbb01 // 443 with bytes reversed
	send(unlisted, 2)
	reader.SetDeadline(time.Now().Add(time.Second))
	record, err := reader.Read()
	if err != nil {
		t.Fatal(err)
	}
	if event, ok := parseEvent(record.RawSample); !ok || event.DestPort != unlisted || event.SrcIP != ip {
		t.Fatalf("unexpected first event: %+v", event)
	}
	if err := objs.BannedIps.Put(ip, uint8(1)); err != nil {
		t.Fatal(err)
	}
	send(443, 1) // XDP_DROP takes priority over the whitelist.
}

func closedLoopbackPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

func TestRunDetectsSYNIntegration(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("loading eBPF requires root, skipping")
	}

	_ = rlimit.RemoveMemlock()

	// ИСПРАВЛЕНО: используем правильное имя пакета gobpfs
	probe := gobpfs.NetworkMonitorObjects{}
	if err := gobpfs.LoadNetworkMonitorObjects(&probe, nil); err != nil {
		t.Fatalf("cannot load eBPF objects: %v", err)
	}
	defer probe.Close()

	port := closedLoopbackPort(t)

	messages := make(chan string, 100)
	logFunction := func(message string, _ bool) {
		select {
		case messages <- message:
		default:
		}
	}

	cfg := config.EbpfNetworkAntireconConfig{
		Mode:           "logger",
		BlacklistPorts: []uint64{uint64(port)},
		WindowSeconds:  3600,
	}

	ctx, cancel := context.WithCancel(context.Background())
	nm := NewNetworkMonitor(ctx, cancel, cfg, nil, logFunction, nil)

	done := make(chan struct{})
	go func() {
		nm.Run()
		close(done)
	}()

	time.Sleep(300 * time.Millisecond)

	want := fmt.Sprintf("ip 127.0.0.1 hit blacklisted port %d", port)
	deadline := time.After(10 * time.Second)
	got := false
loop:
	for !got {
		if conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond); err == nil {
			conn.Close()
		}

		select {
		case message := <-messages:
			if strings.Contains(message, want) {
				got = true
			}
		case <-deadline:
			break loop
		case <-time.After(200 * time.Millisecond):
		}
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop after cancel")
	}

	if !got {
		t.Fatalf("did not observe a SYN event matching %q", want)
	}
}
