package banpool

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"open-defender/pkg/config"
)

func NewBanPoolForTest(repository Repository, firewall FirewallI) BanPool {
	return &banPool{repository: repository, firewall: firewall}
}

func newFirewallForTest(engine string, chains ...[]string) (FirewallI, error) {
	if len(chains) == 0 {
		return NewFW(engine, nil, nil, nil)
	}
	return NewFW(engine, chains[0], nil, nil)
}

func NewRepositoryForTest(db DB) Repository {
	return &repository{db: db}
}

func WaitUnbanForTest(bp BanPool, ctx context.Context, ban *Ban) {
	pool := bp.(*banPool)
	pool.mutex.Lock()
	pool.scheduleUnban(ctx, ban)
	scheduler := pool.expirations
	pool.mutex.Unlock()
	if scheduler != nil {
		<-scheduler.done
	}
}

func SetUnbanRetryIntervalForTest(interval time.Duration) func() {
	original := unbanRetryInterval
	unbanRetryInterval = interval
	return func() { unbanRetryInterval = original }
}

func MaxUnbanRetriesForTest() int {
	return maxUnbanRetries
}

func stubRunCommand(t *testing.T, fn func(name string, args ...string) ([]byte, error)) {
	t.Helper()
	original := runCommand
	runCommand = fn
	t.Cleanup(func() { runCommand = original })
}

func hasArg(args []string, want string) bool {
	for _, arg := range args {
		if arg == want {
			return true
		}
	}
	return false
}

func TestFirewallRejectsInvalidChainsBeforeRunningCommands(t *testing.T) {
	stubRunCommand(t, func(string, ...string) ([]byte, error) {
		t.Fatal("runCommand must not be called for an invalid chain")
		return nil, nil
	})
	for _, name := range []string{"--help", "INPUT extra", "input;"} {
		if _, err := newFirewallForTest("nftables", []string{"input", name}); !errors.Is(err, config.ErrInvalidValue) {
			t.Errorf("newFirewallForTest() with chain %q error = %v, want ErrInvalidValue", name, err)
		}
	}
}

func TestFirewallCopiesValidatedChainNames(t *testing.T) {
	chains := []string{"DOCKER-USER"}
	fw, err := newFirewallForTest("iptables", chains)
	if err != nil {
		t.Fatal(err)
	}
	chains[0] = "changed"
	stubRunCommand(t, func(_ string, args ...string) ([]byte, error) {
		if !hasArg(args, "DOCKER-USER") {
			t.Fatalf("firewall command lost the validated chain: %v", args)
		}
		return nil, nil
	})
	if err := fw.Ban("192.0.2.1"); err != nil {
		t.Fatal(err)
	}
}

func TestFirewallRejectsInvalidIP(t *testing.T) {
	stubRunCommand(t, func(string, ...string) ([]byte, error) {
		t.Fatal("runCommand must not be called for an invalid ip")
		return nil, nil
	})

	fw, _ := newFirewallForTest("iptables")
	if err := fw.Ban("not-an-ip"); !errors.Is(err, ErrInvalidIP) {
		t.Errorf("Ban() error = %v, want ErrInvalidIP", err)
	}
	if err := fw.Unban("999.999.999.999"); !errors.Is(err, ErrInvalidIP) {
		t.Errorf("Unban() error = %v, want ErrInvalidIP", err)
	}
}

func TestXDPFirewallConvertsAndValidatesAddresses(t *testing.T) {
	var inserted, deleted uint32
	fw, err := NewFW("xdp", nil, func(ip uint32) error { inserted = ip; return nil }, func(ip uint32) error { deleted = ip; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := fw.Ban("192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if err := fw.Unban("192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	if inserted != 0xc0000201 || deleted != inserted {
		t.Fatalf("inserted=%x deleted=%x", inserted, deleted)
	}
	if err := fw.Ban("2001:db8::1"); !errors.Is(err, ErrInvalidIP) {
		t.Fatalf("IPv6 error = %v", err)
	}
	if _, err := NewFW("xdp", nil, nil, nil); err == nil {
		t.Fatal("expected an error for missing map callbacks")
	}
}

func TestFirewallRejectsReservedIPv4Addresses(t *testing.T) {
	stubRunCommand(t, func(string, ...string) ([]byte, error) {
		t.Fatal("runCommand must not be called for a reserved IPv4 address")
		return nil, nil
	})
	fw, _ := newFirewallForTest("iptables")
	for _, ip := range []string{"192.0.2.0", "192.0.2.255"} {
		if err := fw.Ban(ip); !errors.Is(err, ErrReservedIPv4Address) {
			t.Errorf("Ban(%q) error = %v, want ErrReservedIPv4Address", ip, err)
		}
	}
}

func TestFirewallBan(t *testing.T) {
	var calls [][]string
	stubRunCommand(t, func(name string, args ...string) ([]byte, error) {
		calls = append(calls, args)
		if hasArg(args, "--check") {
			return nil, errors.New("no rule")
		}
		return nil, nil
	})
	fw, _ := newFirewallForTest("iptables")
	if err := fw.Ban("10.0.0.1"); err != nil {
		t.Fatalf("Ban() error: %v", err)
	}
	if len(calls) != 2 || !hasArg(calls[1], "--insert") {
		t.Fatalf("Ban() calls = %v, want --check then --insert", calls)
	}
}

func TestFirewallBanUsesConfiguredIPTablesChain(t *testing.T) {
	var calls [][]string
	stubRunCommand(t, func(name string, args ...string) ([]byte, error) {
		calls = append(calls, args)
		if hasArg(args, "--check") {
			return nil, errors.New("no rule")
		}
		return nil, nil
	})

	fw, _ := newFirewallForTest("iptables", []string{"DOCKER-USER"})
	if err := fw.Ban("10.0.0.1"); err != nil {
		t.Fatalf("Ban() error: %v", err)
	}
	for _, call := range calls {
		if hasArg(call, "DOCKER-USER") {
			return
		}
	}
	t.Fatalf("iptables calls = %v, want DOCKER-USER", calls)
}

func TestFirewallBanSucceedsWhenOneConfiguredChainFails(t *testing.T) {
	stubRunCommand(t, func(name string, args ...string) ([]byte, error) {
		if hasArg(args, "--check") {
			return nil, errors.New("no rule")
		}
		if hasArg(args, "DOCKER-USER") {
			return []byte("missing chain"), errors.New("exit 1")
		}
		return nil, nil
	})

	fw, _ := newFirewallForTest("iptables", []string{"INPUT", "DOCKER-USER"})
	if err := fw.Ban("10.0.0.1"); err != nil {
		t.Fatalf("Ban() error = %v, want success when INPUT was updated", err)
	}
}

func TestFirewallUnbanAttemptsEveryConfiguredChain(t *testing.T) {
	var dockerDelete bool
	stubRunCommand(t, func(name string, args ...string) ([]byte, error) {
		if hasArg(args, "--check") {
			return nil, nil
		}
		if hasArg(args, "--delete") && hasArg(args, "DOCKER-USER") {
			dockerDelete = true
			return nil, nil
		}
		if hasArg(args, "--delete") {
			return []byte("failed"), errors.New("exit 1")
		}
		return nil, nil
	})

	fw, _ := newFirewallForTest("iptables", []string{"INPUT", "DOCKER-USER"})
	if err := fw.Unban("10.0.0.1"); !errors.Is(err, ErrCantUnbanIP) {
		t.Fatalf("Unban() error = %v, want ErrCantUnbanIP", err)
	}
	if !dockerDelete {
		t.Fatal("Unban() did not try DOCKER-USER after INPUT failed")
	}
}

func TestNewFirewallCreatesNftablesForwardChainBeforeDocker(t *testing.T) {
	var addChain []string
	stubRunCommand(t, func(name string, args ...string) ([]byte, error) {
		if hasArg(args, "list") {
			return nil, errors.New("missing")
		}
		if hasArg(args, "chain") {
			addChain = args
		}
		return nil, nil
	})

	if _, err := newFirewallForTest("nftables", []string{nftablesForwardBanChain}); err != nil {
		t.Fatalf("newFirewallForTest() error: %v", err)
	}
	if !hasArg(addChain, "{ type filter hook forward priority filter - 1; policy accept; }") {
		t.Fatalf("nft add-chain arguments = %v, want forward chain before Docker", addChain)
	}
}

func TestFirewallBanAlreadyPresent(t *testing.T) {
	calls := 0
	stubRunCommand(t, func(string, ...string) ([]byte, error) {
		calls++
		return nil, nil
	})
	fw, _ := newFirewallForTest("iptables")
	if err := fw.Ban("10.0.0.1"); err != nil {
		t.Fatalf("Ban() error: %v", err)
	}
	if calls != 1 {
		t.Fatalf("Ban() made %d calls, want only the --check probe", calls)
	}
}

func TestFirewallBanInsertFails(t *testing.T) {
	stubRunCommand(t, func(name string, args ...string) ([]byte, error) {
		if hasArg(args, "--check") {
			return nil, errors.New("no rule")
		}
		return []byte("err"), errors.New("exit 1")
	})
	fw, _ := newFirewallForTest("iptables")
	if err := fw.Ban("10.0.0.1"); !errors.Is(err, ErrCantBanIP) {
		t.Fatalf("Ban() error = %v, want ErrCantBanIP", err)
	}
}

func TestFirewallUnban(t *testing.T) {
	var calls [][]string
	stubRunCommand(t, func(name string, args ...string) ([]byte, error) {
		calls = append(calls, args)
		return nil, nil
	})
	fw, _ := newFirewallForTest("iptables")
	if err := fw.Unban("10.0.0.1"); err != nil {
		t.Fatalf("Unban() error: %v", err)
	}
	if len(calls) != 2 || !hasArg(calls[1], "--delete") {
		t.Fatalf("Unban() calls = %v, want --check then --delete", calls)
	}
}

func TestNftablesUnbanValidatesHandle(t *testing.T) {
	for _, tc := range []struct {
		handle string
		valid  bool
	}{
		{handle: "18446744073709551615", valid: true},
		{handle: "18446744073709551616"},
		{handle: "0"},
		{handle: "23 extra"},
	} {
		t.Run(tc.handle, func(t *testing.T) {
			const ip = "192.0.2.1"
			var deletion []string
			stubRunCommand(t, func(name string, args ...string) ([]byte, error) {
				if name != "nft" {
					t.Fatalf("unexpected command: %s %v", name, args)
				}
				if slices.Equal(args, []string{"-a", "list", "chain", "inet", "filter", nftablesBanChain}) {
					return []byte("ip saddr " + ip + " drop # handle " + tc.handle + "\n"), nil
				}
				if args[0] == "delete" {
					deletion = args
				}
				return nil, nil
			})
			fw, err := newFirewallForTest("nftables")
			if err != nil {
				t.Fatal(err)
			}
			err = fw.Unban(ip)
			if !tc.valid {
				if !errors.Is(err, ErrCantUnbanIP) || deletion != nil {
					t.Fatalf("Unban() error = %v, delete arguments = %v, want rejection", err, deletion)
				}
				return
			}
			want := []string{"delete", "rule", "inet", "filter", nftablesBanChain, "handle", tc.handle}
			if err != nil || !slices.Equal(deletion, want) {
				t.Fatalf("Unban() error = %v, delete arguments = %v, want %v", err, deletion, want)
			}
		})
	}
}

func TestFirewallUnbanAbsent(t *testing.T) {
	stubRunCommand(t, func(string, ...string) ([]byte, error) {
		return nil, errors.New("no rule")
	})
	fw, _ := newFirewallForTest("iptables")
	if err := fw.Unban("10.0.0.1"); err != nil {
		t.Fatalf("Unban() error: %v", err)
	}
}

func TestFirewallUnbanDeleteFails(t *testing.T) {
	stubRunCommand(t, func(name string, args ...string) ([]byte, error) {
		if hasArg(args, "--check") {
			return nil, nil
		}
		return []byte("err"), errors.New("exit 1")
	})
	fw, _ := newFirewallForTest("iptables")

	if err := fw.Unban("10.0.0.1"); !errors.Is(err, ErrCantUnbanIP) {
		t.Fatalf("Unban() error = %v, want ErrCantUnbanIP", err)
	}
}

func TestNewRepositoryMkdirFails(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRepository(filepath.Join(blocker, "blocked.db")); !errors.Is(err, ErrCantCreateDatabaseDir) {
		t.Fatalf("error = %v, want ErrCantCreateDatabaseDir", err)
	}
}

func TestNewRepositoryOpenFails(t *testing.T) {
	original := openDB
	openDB = func(string) (*sql.DB, error) { return nil, errors.New("boom") }
	t.Cleanup(func() { openDB = original })

	if _, err := NewRepository(filepath.Join(t.TempDir(), "blocked.db")); !errors.Is(err, ErrCantOpenDatabase) {
		t.Fatalf("error = %v, want ErrCantOpenDatabase", err)
	}
}

func TestNewRepositoryCreateTableFails(t *testing.T) {
	if _, err := NewRepository(t.TempDir()); !errors.Is(err, ErrCantCreateTable) {
		t.Fatalf("error = %v, want ErrCantCreateTable", err)
	}
}
