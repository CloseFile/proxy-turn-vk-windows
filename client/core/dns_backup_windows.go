//go:build windows

package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

const (
	dnsBackupVersion  = 1
	dnsBackupFileName = "dns_backup.json"
)

var ipv4Re = regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}`)

// extractIPv4Servers вытаскивает IPv4-адреса из вывода netsh в порядке
// появления. Первый сервер часто стоит в одной строке с подписью
// ("... статически: 77.88.8.8"), поэтому искать нужно по всему выводу,
// а не только в строках, состоящих из одного адреса.
func extractIPv4Servers(out []byte) []string {
	matches := ipv4Re.FindAll(out, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(matches))
	servers := make([]string, 0, len(matches))
	for _, m := range matches {
		s := string(m)
		if net.ParseIP(s) == nil {
			continue
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		servers = append(servers, s)
	}
	return servers
}

// parseInterfaceDNSOutput отличает DHCP от статического DNS. В выводе netsh
// DHCP-строка тоже содержит адрес ("... through DHCP: 192.168.1.1"), поэтому
// вытаскивать адреса без проверки режима нельзя: DHCP-адрес сохранился бы как
// статический и после восстановления перестал бы обновляться. Метка "DHCP:"
// не зависит от локализации; имя интерфейса с DHCP двоеточия не содержит.
func parseInterfaceDNSOutput(out []byte) []string {
	if strings.Contains(strings.ToUpper(string(out)), "DHCP:") {
		return nil
	}
	return extractIPv4Servers(out)
}

// dnsBackupFile — состояние, которое нужно вернуть, если процесс завершился
// между подменой DNS и teardown. Хранится в %APPDATA%\wdtt.
type dnsBackupFile struct {
	Version int                 `json:"version"`
	Entries map[string][]string `json:"entries"`
}

var dnsBackupMu sync.Mutex

func dnsBackupDir() string {
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "wdtt")
	}
	return os.TempDir()
}

func dnsBackupPath() string {
	return filepath.Join(dnsBackupDir(), dnsBackupFileName)
}

func loadDNSBackups(path string) (map[string][]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string][]string{}, nil
		}
		return nil, err
	}
	var f dnsBackupFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}
	if f.Version != dnsBackupVersion {
		return nil, fmt.Errorf("unsupported DNS backup version %d", f.Version)
	}
	if f.Entries == nil {
		f.Entries = map[string][]string{}
	}
	return f.Entries, nil
}

func saveDNSBackups(path string, entries map[string][]string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(dnsBackupFile{Version: dnsBackupVersion, Entries: entries}, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// rememberOriginalDNSAt сохраняет первый известный DNS интерфейса. Повторные
// вызовы не перезаписывают оригинал значением 127.0.0.1 от прошлой сессии.
func rememberOriginalDNSAt(path, iface string, servers []string) error {
	dnsBackupMu.Lock()
	defer dnsBackupMu.Unlock()
	entries, err := loadDNSBackups(path)
	if err != nil {
		return err
	}
	if _, exists := entries[iface]; exists {
		return nil
	}
	entries[iface] = append([]string(nil), servers...)
	return saveDNSBackups(path, entries)
}

func forgetOriginalDNSAt(path, iface string) error {
	dnsBackupMu.Lock()
	defer dnsBackupMu.Unlock()
	entries, err := loadDNSBackups(path)
	if err != nil {
		return err
	}
	if _, exists := entries[iface]; !exists {
		return nil
	}
	delete(entries, iface)
	if len(entries) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return saveDNSBackups(path, entries)
}

func rememberOriginalDNS(iface string, servers []string) error {
	if iface == "" {
		return nil
	}
	return rememberOriginalDNSAt(dnsBackupPath(), iface, servers)
}

func forgetOriginalDNS(iface string) {
	if iface == "" {
		return
	}
	if err := forgetOriginalDNSAt(dnsBackupPath(), iface); err != nil {
		log.Printf("[DNS] Не удалось удалить резерв DNS %s: %v", iface, err)
	}
}

// isOurDNSOverride отличает нашу подмену или её частичное восстановление от
// чужого изменения. Частичное восстановление — это префикс сохранённого
// списка: setInterfaceDNS сначала ставит первый сервер, затем добавляет
// остальные, поэтому обрыв может оставить ровно начало списка.
func isOurDNSOverride(current, saved []string) bool {
	if len(current) == 1 && current[0] == "127.0.0.1" {
		return true
	}
	if len(current) == 0 || len(current) > len(saved) {
		return false
	}
	for i := range current {
		if current[i] != saved[i] {
			return false
		}
	}
	return true
}

// dnsRecoveryAction решает судьбу записи по текущему DNS интерфейса.
// Восстанавливать можно только нашу подмену или её частичное восстановление.
// Если DNS уже другой, пользователь или другой VPN его изменили — не трогаем.
func dnsRecoveryAction(current, saved []string, ifaceExists bool) (restore, drop bool) {
	if !ifaceExists {
		return false, false
	}
	if isOurDNSOverride(current, saved) {
		return true, false
	}
	return false, true
}

// RecoverStaleDNS восстанавливает DNS, оставшийся от сессии, которая не
// успела выполнить teardown. Вызывается при старте приложения и при поднятии
// туннеля. Восстановление идемпотентно: запись удаляется только после
// успешного возврата DNS или если DNS уже изменили без нас.
func RecoverStaleDNS() {
	recoverStaleDNS()
}

func recoverStaleDNS() {
	path := dnsBackupPath()
	dnsBackupMu.Lock()
	defer dnsBackupMu.Unlock()

	entries, err := loadDNSBackups(path)
	if err != nil {
		log.Printf("[DNS] Резерв DNS не читается (%s): %v", path, err)
		return
	}
	if len(entries) == 0 {
		return
	}

	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, iface := range names {
		saved := entries[iface]
		if !interfaceExists(iface) {
			log.Printf("[DNS] Резерв для %s оставлен: интерфейс не найден", iface)
			continue
		}
		current, ok := getInterfaceDNSOK(iface)
		if !ok {
			log.Printf("[DNS] Не удалось прочитать DNS %s, резерв оставлен", iface)
			continue
		}
		restore, drop := dnsRecoveryAction(current, saved, true)
		if !restore {
			if drop {
				log.Printf("[DNS] DNS %s уже изменён (%v), устаревший резерв удалён", iface, current)
				delete(entries, iface)
			}
			continue
		}
		if err := restoreInterfaceDNS(iface, saved); err != nil {
			log.Printf("[DNS] Не удалось восстановить DNS %s из резерва: %v", iface, err)
			continue
		}
		_ = hiddenCmd("ipconfig", "/flushdns").Run()
		log.Printf("[DNS] DNS %s восстановлен после аварийного завершения: %v", iface, saved)
		delete(entries, iface)
	}

	if len(entries) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("[DNS] Не удалось удалить файл резерва: %v", err)
		}
		return
	}
	if err := saveDNSBackups(path, entries); err != nil {
		log.Printf("[DNS] Не удалось обновить файл резерва: %v", err)
	}
}

func interfaceExists(iface string) bool {
	if iface == "" {
		return false
	}
	out, err := hiddenCmd("netsh", "interface", "ipv4", "show", "addresses", fmt.Sprintf("name=%s", iface)).Output()
	return err == nil && len(out) > 0
}
