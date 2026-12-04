/* Phone access (P5b): Settings card, the pairing page, push sign-up.
   The QR code holds the address only — never the pairing code. */
import { useEffect, useState } from 'preact/hooks';
import { api } from './api';
import { qrPath } from './qr';

type PhoneStatus = Awaited<ReturnType<typeof api.phoneStatus>>;

function when(ts: number): string {
  return ts ? new Date(ts * 1000).toLocaleString() : 'unknown';
}

export function QrCode({ address }: { address: string }) {
  const { size, path } = qrPath(`${address}/#pair`);
  return <svg class="qr" viewBox={`0 0 ${size} ${size}`} role="img"
    aria-label={`Code for ${address}`} width="180" height="180">
    <rect width={size} height={size} fill="#fff" />
    <path d={path} fill="#000" />
  </svg>;
}

export function PhoneAccess() {
  const [status, setStatus] = useState<PhoneStatus | null>(null);
  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const load = () => api.phoneStatus().then(setStatus).catch(e => setError(String(e?.message ?? e)));
  useEffect(() => { void load(); }, []);
  async function addPhone() {
    setError('');
    try {
      const made = await api.phonePairing();
      setCode(made.code);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not make a pairing code.');
    }
  }
  async function signOut(name: string) {
    try {
      await api.phoneRemove(name);
      void load();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not sign that phone out.');
    }
  }
  if (!status) return <article class="card pad stack"><h3>Phone access</h3>
    <p class="hint">Loading…</p></article>;
  return <article class="card pad stack">
    <h3>Phone access</h3>
    {error && <p role="alert" class="errorline">{error}</p>}
    {!status.on ? <p class="hint">
      Off. Turn it on from a terminal with <code>atlas phone on</code>, then add a phone here.
    </p> : <>
      <p>On. Phones reach Atlas at <strong class="plain-text">{status.address}</strong> —
        only devices signed in to your private network can open it.</p>
      <button type="button" class="btn small primary" onClick={() => void addPhone()}>Add a phone</button>
      {code && status.address && <div class="stack pair-box">
        <QrCode address={status.address} />
        <p>On the phone, open the address (or scan the code), then enter this code within five minutes:</p>
        <p class="pair-code">{code}</p>
        <p class="hint">The code works once. The picture holds the address only, never the code.</p>
      </div>}
      {status.phones.length === 0
        ? <p class="hint">No phones yet.</p>
        : <ul class="phone-list">{status.phones.map(p => <li key={p.name}>
          <span><strong>{p.name}</strong> — added {when(p.added)}, last used {when(p.last_used)}</span>
          <button type="button" class="btn small" onClick={() => void signOut(p.name)}>Sign out</button>
        </li>)}</ul>}
    </>}
  </article>;
}

/** On a phone: the one place to turn notifications on. iPhone and iPad
 * only allow it from the app added to the home screen, and only after a
 * tap, so this is a button, never an automatic prompt. */
export function PhoneNotifications() {
  const supported = typeof window !== 'undefined' && 'serviceWorker' in navigator
    && 'PushManager' in window && 'Notification' in window;
  const [state, setState] = useState<string>(
    supported ? Notification.permission : 'unsupported');
  const [message, setMessage] = useState('');
  async function turnOn() {
    setMessage('');
    try {
      const answer = await Notification.requestPermission();
      setState(answer);
      if (answer !== 'granted') {
        setMessage('Notifications are off for Atlas. You can allow them in this device\'s settings.');
        return;
      }
      await subscribePush();
      setMessage('Notifications are on. They say only "Atlas has something for you".');
    } catch {
      setMessage('Notifications could not be turned on. Try again in a moment.');
    }
  }
  return <article class="card pad stack">
    <h3>Notifications on this phone</h3>
    {state === 'unsupported'
      ? <p class="hint">Add Atlas to your home screen (Share, then Add to Home Screen), open it from
        there, and come back here to turn notifications on.</p>
      : <>
        <p class="hint">A notification says only "Atlas has something for you". Nothing about your
          tasks or files passes through the notification service.</p>
        <button type="button" class="btn small primary" onClick={() => void turnOn()}>
          {state === 'granted' ? 'Turn notifications on again' : 'Turn on notifications'}</button>
      </>}
    {message && <p role="status">{message}</p>}
  </article>;
}

/** True when the server served this page through the phone door (the
 * private name). The server decides, by the door the request came through;
 * the address in the browser is never used to guess it. */
export function atPhoneDoor(doc: Document = document): boolean {
  return doc.querySelector('meta[name="atlas-door"]')?.getAttribute('content') === 'phone';
}

/* Open the cockpit with a fresh page load. Changing only the part after #
   keeps the pairing page on screen: the app doesn't learn that this
   phone is now signed in until the page loads again. */
export function openCockpit(loc: Pick<Location, 'replace' | 'reload'> = location) {
  loc.replace('/#chat');
  loc.reload();
}

export function PairPage({ signedOut = false, open = openCockpit }: { signedOut?: boolean; open?: () => void }) {
  const [name, setName] = useState('');
  const [code, setCode] = useState('');
  const [done, setDone] = useState(false);
  const [error, setError] = useState('');
  async function pair() {
    setError('');
    try {
      await api.phonePair(code.trim(), name.trim());
      setDone(true);
      await subscribePush().catch(() => {});
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Pairing did not work. Check the code and try again.');
    }
  }
  if (done) return <main class="pair-page stack">
    <h1>You're signed in</h1>
    <p>This phone stays signed in for 30 days. Add Atlas to your home screen to open it like an app.</p>
    <a class="btn primary" href="/#chat" onClick={(e) => { e.preventDefault(); open(); }}>Open Atlas</a>
  </main>;
  return <main class="pair-page stack">
    <h1>Add this phone</h1>
    {signedOut && <p>This phone is signed out. Add it again from your computer.</p>}
    <p>Give this phone a name, and enter the one-time code shown on the computer. It works once, for five minutes.</p>
    {error && <p role="alert" class="errorline">{error}</p>}
    <label>Phone name <input value={name} onInput={e => setName((e.target as HTMLInputElement).value)}
      placeholder="Navneet's iPhone" maxLength={40} /></label>
    <label>Pairing code <input value={code} onInput={e => setCode((e.target as HTMLInputElement).value)}
      placeholder="From the computer" autoComplete="one-time-code" /></label>
    <button type="button" class="btn primary" disabled={!name.trim() || !code.trim()}
      onClick={() => void pair()}>Pair this phone</button>
  </main>;
}

/** Ask for notifications and send the empty-push subscription to Atlas. */
export async function subscribePush(): Promise<void> {
  if (!('serviceWorker' in navigator) || !('PushManager' in window)) return;
  const registration = await navigator.serviceWorker.ready;
  const { public_key: key } = await api.pushKey();
  const subscription = await registration.pushManager.subscribe({
    userVisibleOnly: true,
    applicationServerKey: key
  });
  await api.pushSubscribe(subscription.toJSON());
}
