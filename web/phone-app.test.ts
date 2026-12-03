/* Section 5 (rule 10), served files: the worker caches only the shell.
   These are the files Vite copies into the build, read here as text. */
import { readFileSync } from 'node:fs';
import { describe, expect, test } from 'vitest';

const worker = readFileSync('public/sw.js', 'utf-8');
const manifest = JSON.parse(readFileSync('public/manifest.webmanifest', 'utf-8'));

describe('service worker (rule 10)', () => {
  test('its fixed cache list holds no /api/ path', () => {
    const list = worker.match(/const SHELL = \[([^\]]*)\]/)?.[1] ?? '';
    expect(list).not.toContain('/api/');
    expect(list).toContain("'/'");
  });

  test('its fetch handler passes /api/ to the network and never stores it', () => {
    expect(worker).toContain("url.pathname.startsWith('/api/')");
    const fetchHandler = worker.split("addEventListener('fetch'")[1] ?? '';
    expect(fetchHandler).not.toContain('atlas_session');
    expect(fetchHandler).not.toContain('atlas_phone');
  });

  test('its cache name carries the build and pages load network-first', () => {
    expect(worker).toContain('__ATLAS_BUILD__');
    expect(worker).toContain("event.request.mode === 'navigate'");
    expect(worker).toContain("caches.match('/')");
  });

  test('its push handler ignores any payload and shows the fixed line', () => {
    expect(worker).toContain('Atlas has something for you');
    expect(worker).not.toContain('event.data');
  });

  test('the manifest is same-origin', () => {
    expect(manifest.scope).toBe('/');
    expect(manifest.start_url).toBe('/');
    expect(manifest.display).toBe('standalone');
  });
});
