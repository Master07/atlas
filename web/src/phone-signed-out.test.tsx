/* Finding 7: at the private name, a phone whose session has ended
   (signed out, expired, access turned off) must get the pairing page,
   never the computer's token box - token login is refused at the
   private door, so that box can never work there. */
import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, render, waitFor } from '@testing-library/preact';
import { App } from './App';
import { api, ApiError } from './api';

afterEach(() => {
  cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals();
  document.querySelector('meta[name="atlas-door"]')?.remove();
});

function servedThroughPhoneDoor() {
  const meta = document.createElement('meta');
  meta.name = 'atlas-door';
  meta.content = 'phone';
  document.head.appendChild(meta);
}

test('a signed-out phone at the private name sees the pairing page, not the token box', async () => {
  class Stream { close() {} addEventListener() {} }
  vi.stubGlobal('EventSource', Stream);
  const refused = () => Promise.reject(new ApiError(401, 'unauthorized'));
  vi.spyOn(api, 'sessions').mockImplementation(refused);
  vi.spyOn(api, 'approvals').mockImplementation(refused);
  vi.spyOn(api, 'health').mockImplementation(refused);
  vi.spyOn(api, 'policy').mockImplementation(refused);
  servedThroughPhoneDoor();
  const r = render(<App />);
  await waitFor(() => {
    expect(r.container.textContent).toContain('This phone is signed out. Add it again from your computer.');
  });
  expect(r.queryByLabelText('Login token')).toBeNull();
  expect(r.container.textContent).not.toContain('Paste the token');
  expect(r.getByLabelText('Pairing code')).toBeTruthy();
});

test('on the computer (no phone-door mark) a refused session still shows the token box', async () => {
  class Stream { close() {} addEventListener() {} }
  vi.stubGlobal('EventSource', Stream);
  const refused = () => Promise.reject(new ApiError(401, 'unauthorized'));
  vi.spyOn(api, 'sessions').mockImplementation(refused);
  vi.spyOn(api, 'approvals').mockImplementation(refused);
  vi.spyOn(api, 'health').mockImplementation(refused);
  vi.spyOn(api, 'policy').mockImplementation(refused);
  const r = render(<App />);
  await waitFor(() => expect(r.queryByLabelText('Login token')).toBeTruthy());
  expect(r.container.textContent).not.toContain('This phone is signed out');
});
