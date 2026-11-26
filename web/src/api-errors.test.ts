import { afterEach, expect, test, vi } from 'vitest';
import { api, ApiError } from './api';
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); });
const calls = [
  () => api.login('x'), () => api.logout(), () => api.health(), () => api.tools(),
  () => api.sessions(), () => api.session('s'), () => api.create(), () => api.delete('s'),
  () => api.run('s', 'x'), () => api.legacyRun('x'), () => api.reset(), () => api.approvals(),
  () => api.decide('a', 'deny'), () => api.audit({}), () => api.skills(), () => api.skill('s'),
  () => api.version('s', '1'), () => api.toggle('s', true), () => api.test('s', {}),
  () => api.memory(), () => api.jobs(), () => api.policy(), () => api.fieldtest()
];
for (const status of [401, 404, 409, 422, 500]) {
  test(`every client operation propagates HTTP ${status}`, async () => {
    const unauthorized = vi.fn();
    window.addEventListener('atlas:unauthorized', unauthorized);
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({detail: 'reason'}), {status})));
    try {
      for (const call of calls) await expect(call()).rejects.toMatchObject({status});
      expect(unauthorized).toHaveBeenCalledTimes(status === 401 ? calls.length : 0);
    } finally { window.removeEventListener('atlas:unauthorized', unauthorized); }
  });
}
test('every client operation propagates network failure', async () => {
  vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('offline'); }));
  for (const call of calls) await expect(call()).rejects.toThrow('offline');
});
