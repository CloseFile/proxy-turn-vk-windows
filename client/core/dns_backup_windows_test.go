//go:build windows

package core

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDNSRecoveryAction(t *testing.T) {
	tests := []struct {
		name    string
		current []string
		exists  bool
		restore bool
		drop    bool
	}{
		{"loopback after crash", []string{"127.0.0.1"}, true, true, false},
		{"already restored by user", []string{"8.8.8.8"}, true, false, true},
		{"dhcp after crash", nil, true, false, true},
		{"adapter not found", []string{"127.0.0.1"}, false, false, false},
		{"loopback plus other server", []string{"127.0.0.1", "8.8.8.8"}, true, false, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			restore, drop := dnsRecoveryAction(tt.current, tt.exists)
			if restore != tt.restore || drop != tt.drop {
				t.Fatalf("dnsRecoveryAction(%v, %v) = (%v, %v), want (%v, %v)",
					tt.current, tt.exists, restore, drop, tt.restore, tt.drop)
			}
		})
	}
}

func TestDNSBackupKeepsFirstOriginal(t *testing.T) {
	path := filepath.Join(t.TempDir(), dnsBackupFileName)

	if err := rememberOriginalDNSAt(path, "Ethernet", []string{"8.8.8.8", "1.1.1.1"}); err != nil {
		t.Fatalf("remember first: %v", err)
	}
	// Повторная подмена при переподключении не должна затереть оригинал.
	if err := rememberOriginalDNSAt(path, "Ethernet", []string{"127.0.0.1"}); err != nil {
		t.Fatalf("remember second: %v", err)
	}

	got, err := loadDNSBackups(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	want := []string{"8.8.8.8", "1.1.1.1"}
	if !reflect.DeepEqual(got["Ethernet"], want) {
		t.Fatalf("backup = %v, want %v", got["Ethernet"], want)
	}
}

func TestDNSBackupDHCPAndForget(t *testing.T) {
	path := filepath.Join(t.TempDir(), dnsBackupFileName)

	if err := rememberOriginalDNSAt(path, "Ethernet", nil); err != nil {
		t.Fatalf("remember DHCP: %v", err)
	}
	got, err := loadDNSBackups(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if servers, ok := got["Ethernet"]; !ok || len(servers) != 0 {
		t.Fatalf("DHCP backup = %v (present=%v), want empty entry", servers, ok)
	}

	if err := forgetOriginalDNSAt(path, "Ethernet"); err != nil {
		t.Fatalf("forget: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("backup file still exists: %v", err)
	}
}

func TestDNSBackupCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), dnsBackupFileName)
	if err := os.WriteFile(path, []byte("{broken"), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := loadDNSBackups(path); err == nil {
		t.Fatal("expected an error for a corrupt backup")
	}
}

func TestDNSBackupMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), dnsBackupFileName)
	got, err := loadDNSBackups(path)
	if err != nil {
		t.Fatalf("missing file: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("missing file returned %v, want empty", got)
	}
}
