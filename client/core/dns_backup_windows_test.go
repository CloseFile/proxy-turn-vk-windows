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
		saved   []string
		exists  bool
		restore bool
		drop    bool
	}{
		{"loopback after crash", []string{"127.0.0.1"}, []string{"8.8.8.8"}, true, true, false},
		{"partial restore first server", []string{"8.8.8.8"}, []string{"8.8.8.8", "1.1.1.1"}, true, true, false},
		{"full restore already applied", []string{"8.8.8.8", "1.1.1.1"}, []string{"8.8.8.8", "1.1.1.1"}, true, true, false},
		{"already restored by user", []string{"9.9.9.9"}, []string{"8.8.8.8"}, true, false, true},
		{"dhcp after crash", nil, []string{"8.8.8.8"}, true, false, true},
		{"saved DHCP, loopback remains", []string{"127.0.0.1"}, nil, true, true, false},
		{"saved DHCP, user set DHCP", nil, nil, true, false, true},
		{"adapter not found", []string{"127.0.0.1"}, []string{"8.8.8.8"}, false, false, false},
		{"loopback plus foreign server", []string{"127.0.0.1", "9.9.9.9"}, []string{"8.8.8.8"}, true, false, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			restore, drop := dnsRecoveryAction(tt.current, tt.saved, tt.exists)
			if restore != tt.restore || drop != tt.drop {
				t.Fatalf("dnsRecoveryAction(%v, %v, %v) = (%v, %v), want (%v, %v)",
					tt.current, tt.saved, tt.exists, restore, drop, tt.restore, tt.drop)
			}
		})
	}
}

func TestExtractIPv4Servers(t *testing.T) {
	tests := []struct {
		name string
		out  string
		want []string
	}{
		{
			name: "russian label keeps first server",
			out:  "Настройка DNS-серверов для интерфейса \"Ethernet\" статически: 77.88.8.8\n                                    77.88.8.1\n",
			want: []string{"77.88.8.8", "77.88.8.1"},
		},
		{
			name: "english label keeps first server",
			out:  "Statically Configured DNS Servers: 8.8.8.8\n                                    8.8.4.4\n",
			want: []string{"8.8.8.8", "8.8.4.4"},
		},
		{
			name: "dhcp has no addresses",
			out:  "Configuration for interface \"Ethernet\"\n    DNS servers configured through DHCP: None\n",
			want: nil,
		},
		{
			name: "invalid and duplicate addresses",
			out:  "999.1.1.1\n8.8.8.8\n8.8.8.8\n",
			want: []string{"8.8.8.8"},
		},
		{
			name: "interface name with digits is not an address",
			out:  "Configuration for interface \"Ethernet 3\"\n    1.1.1.1\n",
			want: []string{"1.1.1.1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractIPv4Servers([]byte(tt.out))
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("extractIPv4Servers(%q) = %v, want %v", tt.out, got, tt.want)
			}
		})
	}
}

func TestParseInterfaceDNSOutput(t *testing.T) {
	tests := []struct {
		name string
		out  string
		want []string
	}{
		{
			name: "static russian",
			out:  "Configuration for interface \"Ethernet\"\n    Настройка DNS-серверов для интерфейса \"Ethernet\" статически: 77.88.8.8\n    77.88.8.1\n",
			want: []string{"77.88.8.8", "77.88.8.1"},
		},
		{
			name: "static english",
			out:  "Configuration for interface \"Ethernet\"\n    Statically Configured DNS Servers: 8.8.8.8\n    8.8.4.4\n",
			want: []string{"8.8.8.8", "8.8.4.4"},
		},
		{
			name: "dhcp with assigned address is not static",
			out:  "Configuration for interface \"Ethernet\"\n    DNS servers configured through DHCP: 192.168.1.1\n",
			want: nil,
		},
		{
			name: "dhcp none",
			out:  "Configuration for interface \"Ethernet\"\n    DNS servers configured through DHCP: None\n",
			want: nil,
		},
		{
			name: "interface named DHCP does not match the mode",
			out:  "Configuration for interface \"DHCP\"\n    Statically Configured DNS Servers: 1.1.1.1\n",
			want: []string{"1.1.1.1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseInterfaceDNSOutput([]byte(tt.out))
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("parseInterfaceDNSOutput(%q) = %v, want %v", tt.out, got, tt.want)
			}
		})
	}
}

func TestDNSBackupSaveError(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	// Родитель пути — файл, поэтому MkdirAll/запись должны вернуть ошибку.
	path := filepath.Join(blocker, dnsBackupFileName)
	if err := rememberOriginalDNSAt(path, "Ethernet", []string{"8.8.8.8"}); err == nil {
		t.Fatal("expected an error when the backup cannot be written")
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
