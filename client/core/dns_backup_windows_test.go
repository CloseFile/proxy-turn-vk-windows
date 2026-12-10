//go:build windows

package core

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

var testDNSAdapter = dnsAdapter{id: "{6EB62B3A-416A-4DC9-BB58-7091F34D8087}", name: "Ethernet", index: 6}
var testOriginalDNS = dnsConfig{Mode: dnsStatic, Servers: []string{"192.0.2.11", "192.0.2.12"}}

type fakeDNS struct {
	adapters []dnsAdapter
	current  dnsConfig
	writes   int
}

func newFakeDNS(t *testing.T) (*dnsRecovery, *fakeDNS) {
	t.Helper()
	dir := t.TempDir()
	f := &fakeDNS{adapters: []dnsAdapter{testDNSAdapter}, current: testOriginalDNS}
	r := &dnsRecovery{
		path:     filepath.Join(dir, "dns_backup_v2.json"),
		legacy:   filepath.Join(dir, "dns_backup.json"),
		adapters: func() ([]dnsAdapter, error) { return f.adapters, nil },
		read:     func(dnsAdapter) (dnsConfig, error) { return f.current, nil },
		write: func(_ dnsAdapter, current, target dnsConfig) error {
			if !f.current.equal(current) {
				return errors.New("DNS changed before write")
			}
			f.writes++
			f.current = target
			return nil
		},
		active: make(map[string]bool),
	}
	return r, f
}

func checkDNSBackup(t *testing.T, r *dnsRecovery, want dnsConfig, exists bool) {
	t.Helper()
	entries, err := r.load()
	if err != nil {
		t.Fatal(err)
	}
	got, ok := entries[testDNSAdapter.id]
	if ok != exists || (ok && !got.equal(want)) {
		t.Fatalf("backup = %+v, exists=%v; want %+v, exists=%v", got, ok, want, exists)
	}
}

func overrideTestDNS(t *testing.T, r *dnsRecovery) {
	t.Helper()
	if changed, err := r.override(testDNSAdapter); !changed || err != nil {
		t.Fatalf("override = %v, %v", changed, err)
	}
}

func TestDNSRecoveryNeedsConfirmation(t *testing.T) {
	r, f := newFakeDNS(t)
	if notices, err := r.pending(); err != nil || len(notices) != 0 {
		t.Fatalf("clean start: %v, %v", notices, err)
	}

	write := r.write
	r.write = func(a dnsAdapter, current, target dnsConfig) error {
		checkDNSBackup(t, r, testOriginalDNS, true)
		return write(a, current, target)
	}
	overrideTestDNS(t, r)
	r.write = write
	if notices, err := r.pending(); err != nil || len(notices) != 0 {
		t.Fatalf("running session: %v, %v", notices, err)
	}

	clear(r.active) // предыдущий процесс завершился без teardown
	f.adapters[0].name = "Проводная сеть"
	f.adapters[0].index = 27
	notices, err := r.pending()
	want := []DNSRecoveryNotice{{ID: testDNSAdapter.id, Interface: f.adapters[0].name, CanRestore: true}}
	if err != nil || !reflect.DeepEqual(notices, want) {
		t.Fatalf("pending after rename = %v, %v; want %v", notices, err, want)
	}
	if !f.current.equal(dnsLoopback) || f.writes != 1 {
		t.Fatal("read-only startup changed DNS")
	}
	if changed, err := r.override(f.adapters[0]); changed || err == nil {
		t.Fatalf("new connection after refusal = %v, %v", changed, err)
	}
	r.restoreActive()
	checkDNSBackup(t, r, testOriginalDNS, true)
	if !f.current.equal(dnsLoopback) || f.writes != 1 {
		t.Fatal("refused or unresolved recovery changed DNS")
	}

	if err := r.restorePending(notices[0].ID); err != nil {
		t.Fatal(err)
	}
	if !f.current.equal(testOriginalDNS) || f.writes != 2 {
		t.Fatalf("restore should write the full ordered list once; got %+v, %d writes", f.current, f.writes)
	}
	checkDNSBackup(t, r, dnsConfig{}, false)
}

func TestDNSRecoveryDoesNotOverwriteOtherChanges(t *testing.T) {
	for _, manual := range []bool{false, true} {
		name := "shutdown"
		if manual {
			name = "dialog"
		}
		t.Run(name, func(t *testing.T) {
			r, f := newFakeDNS(t)
			overrideTestDNS(t, r)
			changed := dnsConfig{Mode: dnsStatic, Servers: []string{"203.0.113.53"}}
			f.current = changed // пользователь намеренно поставил другой DNS
			if manual {
				clear(r.active)
				if err := r.restorePending(testDNSAdapter.id); err == nil {
					t.Fatal("dialog did not detect concurrent DNS change")
				}
			} else {
				r.restoreActive()
			}
			if f.writes != 1 || !f.current.equal(changed) {
				t.Fatal("WDTT overwrote the current DNS")
			}
			checkDNSBackup(t, r, testOriginalDNS, manual)
		})
	}
}

func TestDNSPartialRestoreIsConfirmed(t *testing.T) {
	r, f := newFakeDNS(t)
	overrideTestDNS(t, r)
	clear(r.active)
	f.current = dnsConfig{Mode: dnsStatic, Servers: testOriginalDNS.Servers[:1]}
	notices, err := r.pending()
	if err != nil || len(notices) != 1 || !notices[0].CanRestore {
		t.Fatalf("partial restore notice = %v, %v", notices, err)
	}
	if changed, err := r.override(testDNSAdapter); changed || err == nil {
		t.Fatalf("override while recovery is unclear = %v, %v", changed, err)
	}
	if err := r.restorePending(testDNSAdapter.id); err != nil {
		t.Fatal(err)
	}
	if !f.current.equal(testOriginalDNS) || f.writes != 2 {
		t.Fatalf("partial list was not completed: %+v, writes=%d", f.current, f.writes)
	}
	checkDNSBackup(t, r, dnsConfig{}, false)
}

func TestDNSFailedRestoreKeepsOriginalAcrossReconnect(t *testing.T) {
	r, f := newFakeDNS(t)
	overrideTestDNS(t, r)
	clear(r.active)
	r.write = func(dnsAdapter, dnsConfig, dnsConfig) error {
		f.writes++
		return errors.New("write failed")
	}
	f.current = dnsLoopback
	if err := r.restorePending(testDNSAdapter.id); err == nil {
		t.Fatal("failed restore reported success")
	}
	if changed, err := r.override(testDNSAdapter); changed || err == nil {
		t.Fatalf("override with incomplete recovery = %v, %v", changed, err)
	}
	r.restoreActive()
	checkDNSBackup(t, r, testOriginalDNS, true)
	if f.writes != 2 {
		t.Fatalf("attempted unexpected write, total %d", f.writes)
	}
}

func TestDNSRecoveryRestoresAutomaticOnShutdown(t *testing.T) {
	r, f := newFakeDNS(t)
	original := dnsConfig{Mode: dnsAutomatic}
	f.current = original
	overrideTestDNS(t, r)
	checkDNSBackup(t, r, original, true)
	r.restoreActive()
	if !f.current.equal(original) || f.writes != 2 {
		t.Fatalf("teardown = %+v, writes=%d", f.current, f.writes)
	}
	checkDNSBackup(t, r, dnsConfig{}, false)
}

func TestDNSLegacyBackupOnlyWarns(t *testing.T) {
	r, f := newFakeDNS(t)
	legacy := `{"version":1,"entries":{"Ethernet":null}}`
	if err := os.WriteFile(r.legacy, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	if notices, err := r.pending(); err != nil || len(notices) != 0 {
		t.Fatalf("legacy backup without loopback: %v, %v", notices, err)
	}
	f.current = dnsLoopback
	notices, err := r.pending()
	if err != nil || len(notices) != 1 || notices[0].CanRestore {
		t.Fatalf("legacy backup with loopback: %v, %v", notices, err)
	}
	if err := r.restorePending(testDNSAdapter.id); err == nil || f.writes != 0 {
		t.Fatal("legacy backup must never be applied")
	}
	if data, err := os.ReadFile(r.legacy); err != nil || string(data) != legacy {
		t.Fatalf("legacy backup changed: %q, %v", data, err)
	}
}

func TestDNSOverrideFailsClosed(t *testing.T) {
	for _, failure := range []string{"read", "storage", "corrupt", "unowned loopback"} {
		t.Run(failure, func(t *testing.T) {
			r, f := newFakeDNS(t)
			switch failure {
			case "read":
				r.read = func(dnsAdapter) (dnsConfig, error) { return dnsConfig{}, errors.New("read failed") }
			case "storage":
				blocker := filepath.Join(filepath.Dir(r.path), "file")
				if err := os.WriteFile(blocker, nil, 0600); err != nil {
					t.Fatal(err)
				}
				r.path = filepath.Join(blocker, "backup.json")
			case "corrupt":
				if err := os.WriteFile(r.path, []byte("{broken"), 0600); err != nil {
					t.Fatal(err)
				}
			case "unowned loopback":
				f.current = dnsLoopback
			}
			if changed, err := r.override(testDNSAdapter); changed || err == nil || f.writes != 0 {
				t.Fatalf("override = %v, %v; writes=%d", changed, err, f.writes)
			}
		})
	}
}

func TestParseStaticNameServers(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input string
		want  dnsConfig
		valid bool
	}{
		{"automatic", "", dnsConfig{Mode: dnsAutomatic}, true},
		{"static ordered", "192.0.2.11, 192.0.2.12", testOriginalDNS, true},
		{"sole loopback", "127.0.0.1", dnsLoopback, true},
		{"unknown", "unknown", dnsConfig{}, false},
		{"not IPv4", "::1", dnsConfig{}, false},
		{"not an empty setting", "  ", dnsConfig{}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseStaticNameServers(tt.input)
			if (err == nil) != tt.valid || (tt.valid && !got.equal(tt.want)) {
				t.Fatalf("parse %q = %+v, %v; want %+v, valid=%v", tt.input, got, err, tt.want, tt.valid)
			}
		})
	}
}
