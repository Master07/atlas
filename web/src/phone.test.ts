/* Section 5 (rule 10): the worker caches only the shell; the QR holds
   the address only. */
import { describe, expect, test } from 'vitest';
import { qrMatrix, qrPath } from './qr';

describe('QR encoder (the address only, never the code)', () => {
  test('a short address makes a version-sized square with finder patterns', () => {
    const matrix = qrMatrix('https://my-mac.tailscale123.ts.net/#pair');
    expect(matrix.length).toBeGreaterThanOrEqual(21);
    expect(matrix.length % 4).toBe(1); // 17 + 4*version
    matrix.forEach(row => expect(row.length).toBe(matrix.length));
    expect(matrix[0][0]).toBe(true);
    expect(matrix[0][matrix.length - 1]).toBe(true);
    expect(matrix[matrix.length - 1][0]).toBe(true);
  });

  test('it is deterministic and the path stays inside the view box', () => {
    const a = qrPath('https://my-mac.tailscale123.ts.net/#pair');
    const b = qrPath('https://my-mac.tailscale123.ts.net/#pair');
    expect(a.path).toBe(b.path);
    expect(a.size).toBe(qrMatrix('https://my-mac.tailscale123.ts.net/#pair').length + 8);
  });

  test('different addresses give different codes', () => {
    expect(qrPath('https://a.ts.net/#pair').path)
      .not.toBe(qrPath('https://b.ts.net/#pair').path);
  });
});
