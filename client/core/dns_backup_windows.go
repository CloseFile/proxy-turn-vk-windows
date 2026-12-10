//go:build windows

package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
)

const (
	dnsBackupVersion = 2
	dnsAutomatic     = "automatic"
	dnsStatic        = "static"
)

type dnsConfig struct {
	Mode    string   `json:"mode"`
	Servers []string `json:"servers,omitempty"`
	raw     string   // исходное значение NameServer для проверки перед записью
}

func (d dnsConfig) valid() bool {
	switch d.Mode {
	case dnsAutomatic:
		return len(d.Servers) == 0
	case dnsStatic:
		if len(d.Servers) == 0 {
			return false
		}
		for _, s := range d.Servers {
			ip, err := netip.ParseAddr(s)
			if err != nil || !ip.Is4() || ip.IsUnspecified() {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func (d dnsConfig) equal(other dnsConfig) bool {
	return d.Mode == other.Mode && slices.Equal(d.Servers, other.Servers)
}

// Частичное восстановление: статический список — начало сохранённого.
// Само по себе это не доказывает, что список укоротил WDTT, поэтому
// при автоматическом восстановлении такой случай не трогаем.
func isDNSPrefix(current, saved dnsConfig) bool {
	if current.Mode != dnsStatic || saved.Mode != dnsStatic {
		return false
	}
	if len(current.Servers) == 0 || len(current.Servers) >= len(saved.Servers) {
		return false
	}
	return slices.Equal(current.Servers, saved.Servers[:len(current.Servers)])
}

var dnsLoopback = dnsConfig{Mode: dnsStatic, Servers: []string{"127.0.0.1"}}

type dnsAdapter struct {
	id    string
	name  string
	index uint32
}

type dnsBackupFile struct {
	Version int                  `json:"version"`
	Entries map[string]dnsConfig `json:"entries"` // GUID адаптера → исходный IPv4 DNS
}

type dnsRecovery struct {
	path     string
	legacy   string
	adapters func() ([]dnsAdapter, error)
	read     func(dnsAdapter) (dnsConfig, error)
	write    func(dnsAdapter, dnsConfig, dnsConfig) error
	active   map[string]bool // подмены текущего сеанса; всё состояние под dnsProxyMu
}

var windowsDNS = newWindowsDNSRecovery()

func newWindowsDNSRecovery() dnsRecovery {
	r := dnsRecovery{
		adapters: listDNSAdapters,
		read:     readAdapterDNS,
		write:    writeAdapterDNS,
		active:   make(map[string]bool),
	}
	if dir, err := os.UserConfigDir(); err == nil && filepath.IsAbs(dir) {
		r.path = filepath.Join(dir, "wdtt", "dns_backup_v2.json")
		r.legacy = filepath.Join(dir, "wdtt", "dns_backup.json")
	}
	return r
}

func (r *dnsRecovery) load() (map[string]dnsConfig, error) {
	if r.path == "" {
		return nil, errors.New("каталог для резерва DNS недоступен")
	}
	data, err := os.ReadFile(r.path)
	if errors.Is(err, os.ErrNotExist) {
		return make(map[string]dnsConfig), nil
	}
	if err != nil {
		return nil, err
	}
	var file dnsBackupFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, err
	}
	if file.Version != dnsBackupVersion || file.Entries == nil {
		return nil, errors.New("неизвестный формат резерва DNS")
	}
	return file.Entries, nil
}

func (r *dnsRecovery) save(entries map[string]dnsConfig) error {
	if len(entries) == 0 {
		if err := os.Remove(r.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	dir := filepath.Dir(r.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".dns-backup-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(dnsBackupFile{Version: dnsBackupVersion, Entries: entries}); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return replaceDNSBackup(f.Name(), r.path)
}

// Старый резерв определяет лишь адаптер для предупреждения. Его пустой список
// мог означать ошибку разбора netsh, а не DHCP, поэтому ничего из него не пишем.
func (r *dnsRecovery) legacyNames() (map[string]json.RawMessage, error) {
	if r.legacy == "" {
		return nil, nil
	}
	data, err := os.ReadFile(r.legacy)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var file struct {
		Version int                        `json:"version"`
		Entries map[string]json.RawMessage `json:"entries"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, err
	}
	if file.Version != 1 {
		return nil, errors.New("неизвестный формат старого резерва DNS")
	}
	return file.Entries, nil
}

func (r *dnsRecovery) pending() ([]DNSRecoveryNotice, error) {
	entries, err := r.load()
	if err != nil {
		return nil, err
	}
	legacy, err := r.legacyNames()
	if err != nil {
		log.Printf("[DNS] Старый резерв DNS не читается: %v", err)
	}
	if len(entries) == 0 && len(legacy) == 0 {
		return nil, nil
	}
	adapters, err := r.adapters()
	if err != nil {
		return nil, err
	}
	var notices []DNSRecoveryNotice
	for _, a := range adapters {
		if r.active[a.id] {
			continue
		}
		saved, found := entries[a.id]
		_, old := legacy[a.name]
		if !found && !old {
			continue
		}
		current, err := r.read(a)
		if err == nil && (current.equal(dnsLoopback) || isDNSPrefix(current, saved)) {
			notices = append(notices, DNSRecoveryNotice{ID: a.id, Interface: a.name, CanRestore: found && saved.valid() && !saved.equal(dnsLoopback)})
		}
	}
	sort.Slice(notices, func(i, j int) bool { return notices[i].Interface < notices[j].Interface })
	return notices, nil
}

func (r *dnsRecovery) override(a dnsAdapter) (bool, error) {
	if r.active[a.id] {
		return false, nil
	}
	entries, err := r.load()
	if err != nil {
		return false, err
	}
	current, err := r.read(a)
	if err != nil {
		return false, err
	}
	if saved, found := entries[a.id]; found {
		// Не заменяем полный резерв состоянием после неудачного восстановления.
		if !saved.valid() {
			return false, errors.New("резерв предыдущего сеанса повреждён")
		}
		if !saved.equal(current) {
			if current.equal(dnsLoopback) || isDNSPrefix(current, saved) {
				return false, errors.New("остался незавершённый резерв предыдущего сеанса")
			}
			if !current.valid() {
				return false, errors.New("исходный DNS не определён")
			}
			// DNS изменили без нас: это и есть новое исходное состояние.
			entries[a.id] = current
			if err := r.save(entries); err != nil {
				return false, err
			}
		}
	} else {
		if !current.valid() || current.equal(dnsLoopback) {
			return false, errors.New("исходный DNS не определён или уже указывает на WDTT")
		}
		entries[a.id] = current
		if err := r.save(entries); err != nil {
			return false, err
		}
	}
	if current.equal(dnsLoopback) {
		return false, errors.New("не удалось определить DNS до подмены")
	}
	if err := r.write(a, current, dnsLoopback); err != nil {
		return false, err
	}
	r.active[a.id] = true
	return true, nil
}

// И обычное отключение, и подтверждение в диалоге проверяют точную подмену.
// Восстановление списка выполняется одной операцией, не по одному адресу.
func (r *dnsRecovery) restore(a dnsAdapter, manual bool) error {
	entries, err := r.load()
	if err != nil {
		return err
	}
	saved, found := entries[a.id]
	if !found || !saved.valid() || saved.equal(dnsLoopback) {
		return errors.New("прежние настройки DNS неизвестны")
	}
	current, err := r.read(a)
	if err != nil {
		return err
	}
	if current.equal(dnsLoopback) || (manual && isDNSPrefix(current, saved)) {
		if err := r.write(a, current, saved); err != nil {
			return err
		}
	} else if !current.equal(saved) {
		if manual {
			return errors.New("DNS уже изменён; восстановление отменено")
		}
		if isDNSPrefix(current, saved) {
			// Похоже на наше неполное восстановление: резерв не теряем.
			return nil
		}
		// DNS другого клиента: не трогаем, устаревший резерв удаляем.
	}
	delete(entries, a.id)
	return r.save(entries)
}

func (r *dnsRecovery) restorePending(id string) error {
	adapters, err := r.adapters()
	if err != nil {
		return err
	}
	for _, a := range adapters {
		if a.id != id {
			continue
		}
		if r.active[a.id] {
			return errors.New("DNS используется текущим сеансом WDTT")
		}
		return r.restore(a, true)
	}
	return errors.New("сетевой адаптер для восстановления не найден")
}

func (r *dnsRecovery) findAdapter(name string) (dnsAdapter, error) {
	adapters, err := r.adapters()
	if err != nil {
		return dnsAdapter{}, err
	}
	for _, a := range adapters {
		if a.name == name {
			return a, nil
		}
	}
	return dnsAdapter{}, fmt.Errorf("сетевой адаптер %q не найден", name)
}

func (r *dnsRecovery) restoreActive() {
	if len(r.active) == 0 {
		return
	}
	defer clear(r.active)
	adapters, err := r.adapters()
	if err != nil {
		log.Printf("[DNS] Не удалось получить список адаптеров; резерв оставлен: %v", err)
		return
	}
	for _, a := range adapters {
		if r.active[a.id] {
			if err := r.restore(a, false); err != nil {
				log.Printf("[DNS] Не удалось восстановить DNS %s; резерв оставлен: %v", a.name, err)
			}
		}
	}
}

func overrideInterfaceDNS(iface string) bool {
	dnsProxyMu.Lock()
	defer dnsProxyMu.Unlock()
	if iface == "" || globalDNSProxy == nil {
		return false
	}
	a, err := windowsDNS.findAdapter(iface)
	if err == nil {
		var changed bool
		changed, err = windowsDNS.override(a)
		if changed {
			log.Printf("[DNS] Системный DNS %s → 127.0.0.1 (через локальный прокси)", iface)
		}
		if err == nil {
			return changed
		}
	}
	log.Printf("[DNS] Не удалось подменить DNS %s: %v", iface, err)
	return false
}

// PendingDNSRecovery проверяет состояние после прошлого сеанса, ничего не меняя.
func PendingDNSRecovery() ([]DNSRecoveryNotice, error) {
	dnsProxyMu.Lock()
	defer dnsProxyMu.Unlock()
	if globalDNSProxy != nil {
		return nil, nil
	}
	return windowsDNS.pending()
}

// RestorePendingDNS вызывается только после явного выбора в диалоге.
func RestorePendingDNS(id string) error {
	dnsProxyMu.Lock()
	if globalDNSProxy != nil {
		dnsProxyMu.Unlock()
		return errors.New("сначала отключите текущий сеанс WDTT")
	}
	err := windowsDNS.restorePending(id)
	dnsProxyMu.Unlock()
	if err != nil {
		return err
	}
	flushDNSCache()
	log.Print("[DNS] Восстановление DNS подтверждено")
	return nil
}
