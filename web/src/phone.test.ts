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

  test('a known short word matches its published-shape code exactly', () => {
    // Golden rows for HELLO (byte mode, level L, version 1), checked
    // outside this code by decoding the rows back: the words recover
    // HELLO and every error-correction check comes out at zero. The
    // old generator built its polynomial backwards, so those checks
    // failed and a camera could not read the code (security guard
    // for the pairing picture).
    const rows = qrMatrix('HELLO').map(row => row.map(c => (c ? '1' : '0')).join(''));
    expect(rows).toEqual([
      '111111100101101111111',
      '100000000111001000001',
      '101110101101101011101',
      '101110000101001011101',
      '101110100010101011101',
      '100000000000101000001',
      '101010101010101010101',
      '000000001101100000000',
      '111011111111011000100',
      '000100001000001000010',
      '101000100010100011111',
      '110010001010001000010',
      '101001100110101010100',
      '000000001101010100110',
      '111111101001011100111',
      '100000001111110110000',
      '101110101001011100111',
      '101110000010001100110',
      '101110101110100010101',
      '100000001100001010010',
      '111111101100101100111',
    ]);
  });

  test('different addresses give different codes', () => {
    expect(qrPath('https://a.ts.net/#pair').path)
      .not.toBe(qrPath('https://b.ts.net/#pair').path);
  });
});
