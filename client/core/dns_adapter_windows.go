//go:build windows

package core

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const ipv4DNSKey = `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\`

func listDNSAdapters() ([]dnsAdapter, error) {
	const flags = windows.GAA_FLAG_INCLUDE_ALL_INTERFACES | windows.GAA_FLAG_SKIP_ANYCAST |
		windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
	size := uint32(16 * 1024)
	for attempt := 0; attempt < 4; attempt++ {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if errors.Is(err, windows.ERROR_NO_DATA) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		var adapters []dnsAdapter
		for a := first; a != nil; a = a.Next {
			name := windows.UTF16PtrToString(a.FriendlyName)
			if a.IfIndex == 0 || name == "" {
				continue
			}
			id, err := windows.GUIDFromString(windows.BytePtrToString(a.AdapterName))
			if err != nil {
				continue
			}
			adapters = append(adapters, dnsAdapter{id: guidString(id), name: name, index: a.IfIndex})
		}
		runtime.KeepAlive(buf)
		return adapters, nil
	}
	return nil, windows.ERROR_BUFFER_OVERFLOW
}

func readAdapterDNS(a dnsAdapter) (dnsConfig, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, ipv4DNSKey+a.id, registry.QUERY_VALUE)
	if err != nil {
		return dnsConfig{}, err
	}
	defer key.Close()
	servers, _, err := key.GetStringValue("NameServer")
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return dnsConfig{}, err
	}
	return parseStaticNameServers(servers)
}

// NameServer хранит только ручную настройку; выданные DHCP адреса не копируем.
func parseStaticNameServers(value string) (dnsConfig, error) {
	if value == "" {
		return dnsConfig{Mode: dnsAutomatic}, nil
	}
	config := dnsConfig{Mode: dnsStatic, raw: value, Servers: strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == ';' || unicode.IsSpace(r)
	})}
	if !config.valid() {
		return dnsConfig{}, errors.New("не удалось разобрать ручную настройку IPv4 DNS")
	}
	return config, nil
}

// Перед заменой всего списка ещё раз проверяем GUID и исходное значение:
// другой VPN мог изменить DNS, пока PowerShell инициализировал сетевые модули.
func writeAdapterDNS(a dnsAdapter, current, target dnsConfig) error {
	if !target.valid() || !current.valid() || a.index == 0 {
		return errors.New("неизвестная настройка IPv4 DNS")
	}
	id, err := windows.GUIDFromString(a.id)
	if err != nil {
		return err
	}
	guid := guidString(id)
	set := `-ResetServerAddresses`
	if target.Mode == dnsStatic {
		set = `-ServerAddresses @('` + strings.Join(target.Servers, `','`) + `')`
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(current.raw))
	script := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
$a = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.ifIndex -eq %d })
if ($a.Count -ne 1 -or ([guid]$a[0].InterfaceGuid).ToString('B') -ne '%s') { throw 'Network adapter changed' }
$dns = @(Get-DnsClientServerAddress -InterfaceIndex %d -AddressFamily IPv4)
if ($dns.Count -ne 1) { throw 'IPv4 DNS configuration not found' }
$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('%s')
if ($null -eq $key) { throw 'IPv4 DNS key not found' }
try { $value = $key.GetValue('NameServer', '') } finally { $key.Close() }
$expected = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s'))
if ($value -isnot [string] -or $value -cne $expected) { throw 'DNS changed before write' }
Set-DnsClientServerAddress -InputObject $dns[0] %s
`, a.index, guid, a.index, ipv4DNSKey+guid, encoded, set)
	if err := runDNSCommand(`WindowsPowerShell\v1.0\powershell.exe`, "-NoProfile", "-NonInteractive", "-Command", script); err != nil {
		return err
	}
	actual, err := readAdapterDNS(a)
	if err != nil {
		return err
	}
	if !actual.equal(target) {
		return errors.New("Windows не подтвердила изменение IPv4 DNS; резерв оставлен")
	}
	return nil
}

var getDNSSystemDirectory = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemDirectoryW")

func runDNSCommand(program string, args ...string) error {
	var buf [windows.MAX_PATH]uint16
	n, _, err := getDNSSystemDirectory.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || n >= uintptr(len(buf)) {
		return fmt.Errorf("не удалось найти каталог Windows: %w", err)
	}
	dir := windows.UTF16ToString(buf[:n])
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(dir, program), args...)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w (%s)", filepath.Base(program), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func flushDNSCache() {
	_ = runDNSCommand("ipconfig.exe", "/flushdns")
}

func guidString(g windows.GUID) string {
	return fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
		g.Data1, g.Data2, g.Data3, g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
		g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7])
}

func replaceDNSBackup(from, to string) error {
	src, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	dst, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(src, dst, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}
