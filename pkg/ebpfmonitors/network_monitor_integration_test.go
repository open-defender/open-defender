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

	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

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
		t.Skipf("cannot load eBPF: %v", err)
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
		t.Skipf("cannot load eBPF objects (kernel/BTF unsupported): %v", err)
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
	nm := NewNetworkMonitor(ctx, cancel, cfg, nil, logFunction)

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
