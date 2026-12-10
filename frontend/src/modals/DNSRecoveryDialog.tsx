import { useEffect, useRef, useState } from 'react';
import { OpenNetworkSettings, PendingDNSRecovery, RestorePendingDNS } from '../../wailsjs/go/backend/App';
import { logStore } from '../lib/stores/logStore';

type Notice = { id: string; interface: string; canRestore: boolean };

export default function DNSRecoveryDialog() {
  const dialog = useRef<HTMLDialogElement>(null);
  const [pending, setPending] = useState<Notice[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const notice = pending[0];

  useEffect(() => {
    let alive = true;
    PendingDNSRecovery()
      .then(items => { if (alive) setPending((items as unknown as Notice[]) ?? []); })
      .catch(err => { if (alive) logStore.push('WARN', `Не удалось проверить резерв DNS: ${err}`); });
    return () => { alive = false; };
  }, []);

  useEffect(() => {
    const el = dialog.current;
    if (!notice || !el) return;
    el.showModal();
    return () => el.close();
  }, [notice]);

  if (!notice) return null;

  const dismiss = () => {
    setError('');
    setPending(items => items.slice(1));
  };

  const confirm = async () => {
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      if (notice.canRestore) await RestorePendingDNS(notice.id);
      else await OpenNetworkSettings();
      dismiss();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <dialog ref={dialog} className="dns-recovery" aria-labelledby="dns-recovery-title" aria-describedby="dns-recovery-message"
      onCancel={e => { e.preventDefault(); if (!busy) dismiss(); }}>
      <h3 id="dns-recovery-title">Настройки DNS</h3>
      <p id="dns-recovery-message">
        Похоже, в прошлый раз WDTT завершился некорректно и не успел восстановить настройки DNS для адаптера «{notice.interface}».{' '}
        {notice.canRestore ? 'Вернуть прежние настройки?' : 'Прежние настройки неизвестны. Проверьте DNS в сетевых подключениях Windows.'}
      </p>
      {error && <p role="alert">{error}</p>}
      <div className="dns-recovery-actions">
        <button type="button" disabled={busy} onClick={dismiss}>Не сейчас</button>
        <button type="button" disabled={busy} onClick={confirm}>
          {notice.canRestore ? 'Восстановить' : 'Открыть сетевые подключения'}
        </button>
      </div>
    </dialog>
  );
}
