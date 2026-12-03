/* Found on a real iPad: notifications were only requested right after
   pairing, in the browser, where iPhone and iPad don't allow them. The
   installed app now has a button for it, on a phone only. */
import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, waitFor } from '@testing-library/preact';
import { PhoneNotifications } from './Phone';
import { api } from './api';

afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

test('without push support it explains adding to the home screen, with no button', () => {
  const r = render(<PhoneNotifications />);
  expect(r.container.textContent).toContain('Add to Home Screen');
  expect(r.queryByRole('button')).toBeNull();
});

test('the button asks for permission on a tap and signs this phone up', async () => {
  const subscribe = vi.fn().mockResolvedValue({ toJSON: () => ({ endpoint: 'https://web.push.apple.com/x' }) });
  vi.stubGlobal('PushManager', function PushManager() {});
  const requestPermission = vi.fn().mockResolvedValue('granted');
  vi.stubGlobal('Notification', Object.assign(function Notification() {}, { permission: 'default', requestPermission }));
  Object.defineProperty(navigator, 'serviceWorker', {
    configurable: true, value: { ready: Promise.resolve({ pushManager: { subscribe } }) } });
  vi.spyOn(api, 'pushKey').mockResolvedValue({ public_key: 'BKey' });
  const sent = vi.spyOn(api, 'pushSubscribe').mockResolvedValue({ ok: true } as never);
  const r = render(<PhoneNotifications />);
  expect(requestPermission).not.toHaveBeenCalled();
  fireEvent.click(r.getByRole('button', { name: 'Turn on notifications' }));
  await waitFor(() => expect(sent).toHaveBeenCalled());
  expect(requestPermission).toHaveBeenCalledTimes(1);
  expect(r.container.textContent).toContain('Notifications are on');
});

/* The code reviewer: the tests above bypass Settings and its door check. */
import { Settings } from './ReadScreens';

function servedThroughPhoneDoor() {
  const meta = document.createElement('meta');
  meta.name = 'atlas-door';
  meta.content = 'phone';
  document.head.appendChild(meta);
  return meta;
}

test('Settings on the phone shows the notifications card, not phone access', async () => {
  vi.spyOn(api, 'fieldtest').mockResolvedValue({ summary: {}, no_results: true } as never);
  const status = vi.spyOn(api, 'phoneStatus');
  const meta = servedThroughPhoneDoor();
  try {
    const r = render(<Settings policy={{ mode: 'normal' }} />);
    await waitFor(() => expect(r.container.textContent).toContain('Add to Home Screen'));
    expect(r.queryByRole('button', { name: 'Add a phone' })).toBeNull();
    expect(status).not.toHaveBeenCalled();
  } finally { meta.remove(); }
});

test('Settings on the computer shows phone access, not the notifications card', async () => {
  vi.spyOn(api, 'fieldtest').mockResolvedValue({ summary: {}, no_results: true } as never);
  const status = vi.spyOn(api, 'phoneStatus').mockResolvedValue({ on: false } as never);
  const r = render(<Settings policy={{ mode: 'normal' }} />);
  await waitFor(() => expect(status).toHaveBeenCalled());
  expect(r.container.textContent).not.toContain('Add to Home Screen');
  expect(r.queryByRole('button', { name: 'Turn on notifications' })).toBeNull();
});
