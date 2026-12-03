/* Section 5 (rule 10): the worker caches only the shell; the QR holds
   the address only. */
import { describe, expect, test } from 'vitest';
import { qrMatrix, qrPath } from './qr';
import { atPhoneDoor } from './Phone';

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
    // outside this code by the independent decoder below: the words
    // recover HELLO and every error-correction check comes out at
    // zero, and the finder patterns are exact. An earlier golden
    // preserved a defect — the timing pattern painted over the
    // finders — so those rows failed once the finders were restored
    // (security guard for the pairing picture).
    const rows = qrMatrix('HELLO').map(row => row.map(c => (c ? '1' : '0')).join(''));
    expect(rows).toEqual([
      '111111100101101111111',
      '100000100111001000001',
      '101110101101101011101',
      '101110100101001011101',
      '101110100010101011101',
      '100000100000101000001',
      '111111101010101111111',
      '000000001101100000000',
      '111011111111011000100',
      '000100001000001000010',
      '101000100010100011111',
      '110010001010001000010',
      '101001100110101010100',
      '000000001101010100110',
      '111111101001011100111',
      '100000101111110110000',
      '101110101001011100111',
      '101110100010001100110',
      '101110101110100010101',
      '100000101100001010010',
      '111111101100101100111',
    ]);
  });

  test('different addresses give different codes', () => {
    expect(qrPath('https://a.ts.net/#pair').path)
      .not.toBe(qrPath('https://b.ts.net/#pair').path);
  });
});

/* Finding 4: exact finder and alignment modules for versions 1-3, and
   an independent decoder (written here from the QR rules, not shared
   with the encoder) that samples the modules, unmasks, reads the data
   words back and checks every Reed-Solomon syndrome is zero. */
const FINDER = [
  '1111111',
  '1000001',
  '1011101',
  '1011101',
  '1011101',
  '1000001',
  '1111111',
];
const ALIGNMENT = [
  '11111',
  '10001',
  '10101',
  '10001',
  '11111',
];

function expectPattern(matrix: boolean[][], x0: number, y0: number, pattern: string[]) {
  pattern.forEach((row, dy) => {
    [...row].forEach((cell, dx) => {
      expect(matrix[y0 + dy][x0 + dx], `module (${x0 + dx},${y0 + dy})`).toBe(cell === '1');
    });
  });
}

describe('QR function patterns (finding 4)', () => {
  test('version 1 (HELLO): three intact finders, timing only between them', () => {
    const m = qrMatrix('HELLO');
    expect(m.length).toBe(21);
    expectPattern(m, 0, 0, FINDER);
    expectPattern(m, m.length - 7, 0, FINDER);
    expectPattern(m, 0, m.length - 7, FINDER);
    // timing runs between the finders: dark, light, dark, ...
    for (let i = 8; i < m.length - 8; i++) {
      expect(m[6][i]).toBe(i % 2 === 0);
      expect(m[i][6]).toBe(i % 2 === 0);
    }
  });

  test('version 2: finders intact and the one alignment pattern at (18,18)', () => {
    const m = qrMatrix('https://a.ts.net/#pair');
    expect(m.length).toBe(25);
    expectPattern(m, 0, 0, FINDER);
    expectPattern(m, m.length - 7, 0, FINDER);
    expectPattern(m, 0, m.length - 7, FINDER);
    expectPattern(m, 16, 16, ALIGNMENT);
  });

  test('version 3: finders intact and the one alignment pattern at (22,22)', () => {
    const m = qrMatrix('https://my-mac.tailscale123.ts.net/#pair');
    expect(m.length).toBe(29);
    expectPattern(m, 0, 0, FINDER);
    expectPattern(m, m.length - 7, 0, FINDER);
    expectPattern(m, 0, m.length - 7, FINDER);
    expectPattern(m, 20, 20, ALIGNMENT);
  });
});

// -- an independent decoder, from the QR rules -------------------------
const D_EXP = new Uint8Array(512);
const D_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    D_EXP[i] = x;
    D_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) D_EXP[i] = D_EXP[i - 255];
}
const dMul = (a: number, b: number) => (a && b ? D_EXP[D_LOG[a] + D_LOG[b]] : 0);
const D_TABLE: Record<number, [number, number]> = {
  1: [19, 7], 2: [34, 10], 3: [55, 15], 4: [80, 20], 5: [108, 26], 6: [136, 18]
};
const D_ALIGN: Record<number, number[]> = {
  2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34]
};
const D_FORMAT_L = [
  '111011111000100', '111001011110011', '111110110101010', '111100010011101',
  '110011000101111', '110001100011000', '110110001000001', '110100101110110'
];
const D_MASKS: ((r: number, c: number) => boolean)[] = [
  (r, c) => (r + c) % 2 === 0,
  r => r % 2 === 0,
  (_r, c) => c % 3 === 0,
  (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
  (r, c) => (r * c) % 2 + (r * c) % 3 === 0,
  (r, c) => ((r * c) % 2 + (r * c) % 3) % 2 === 0,
  (r, c) => ((r + c) % 2 + (r * c) % 3) % 2 === 0
];

function decodeQr(matrix: boolean[][]): string {
  const size = matrix.length;
  const version = (size - 17) / 4;
  const [dataCap, ecLen] = D_TABLE[version];
  const reserved: boolean[][] = Array.from({ length: size }, () => new Array(size).fill(false));
  const mark = (x: number, y: number) => {
    if (x >= 0 && x < size && y >= 0 && y < size) reserved[y][x] = true;
  };
  for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]]) {
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) mark(cx + dx, cy + dy);
  }
  for (let i = 0; i < size; i++) { mark(i, 6); mark(6, i); }
  const positions = D_ALIGN[version] || [];
  if (positions.length) {
    const first = positions[0];
    const last = positions[positions.length - 1];
    for (const y of positions) {
      for (const x of positions) {
        if ((x === first && y === first) || (x === last && y === first)
          || (x === first && y === last)) continue;
        for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) mark(x + dx, y + dy);
      }
    }
  }
  mark(8, size - 8);
  for (let i = 0; i < 9; i++) { mark(i, 8); mark(8, i); }
  for (let i = 0; i < 8; i++) { mark(size - 1 - i, 8); mark(8, size - 1 - i); }
  // format information -> the mask that was applied
  let format = 0;
  const bitAt = (x: number, y: number) => (matrix[y][x] ? 1 : 0);
  for (let i = 0; i <= 5; i++) format |= bitAt(8, i) << i;
  format |= bitAt(8, 7) << 6;
  format |= bitAt(8, 8) << 7;
  format |= bitAt(7, 8) << 8;
  for (let i = 9; i < 15; i++) format |= bitAt(14 - i, 8) << i;
  const formatText = format.toString(2).padStart(15, '0');
  const mask = D_FORMAT_L.indexOf(formatText);
  expect(mask, `format bits ${formatText}`).toBeGreaterThanOrEqual(0);
  // sample the data modules, unmask, and read the words back
  const bits: number[] = [];
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vertical = 0; vertical < size; vertical++) {
      for (let dx = 0; dx < 2; dx++) {
        const x = right - dx;
        const upward = ((right + 1) & 2) === 0;
        const y = upward ? size - 1 - vertical : vertical;
        if (!reserved[y][x]) {
          let dark = matrix[y][x];
          if (D_MASKS[mask](y, x)) dark = !dark;
          bits.push(dark ? 1 : 0);
        }
      }
    }
  }
  const words: number[] = [];
  for (let i = 0; i + 8 <= bits.length && words.length < dataCap + ecLen; i += 8) {
    words.push(bits.slice(i, i + 8).reduce((a, b) => (a << 1) | b, 0));
  }
  expect(words.length).toBe(dataCap + ecLen);
  // every Reed-Solomon syndrome must be zero
  for (let s = 0; s < ecLen; s++) {
    let syndrome = 0;
    for (const word of words) syndrome = dMul(syndrome, D_EXP[s]) ^ word;
    expect(syndrome, `syndrome ${s}`).toBe(0);
  }
  // byte mode: 0100, 8-bit count, then the bytes
  const data = words.slice(0, dataCap);
  const dataBits: number[] = [];
  data.forEach(w => { for (let i = 7; i >= 0; i--) dataBits.push((w >>> i) & 1); });
  const read = (at: number, count: number) =>
    dataBits.slice(at, at + count).reduce((a, b) => (a << 1) | b, 0);
  expect(read(0, 4)).toBe(0b0100);
  const length = read(4, 8);
  const bytes = new Uint8Array(length);
  for (let i = 0; i < length; i++) bytes[i] = read(12 + i * 8, 8);
  return new TextDecoder().decode(bytes);
}

describe('the phone door (finding 7)', () => {
  test('only a page the server marked as served through the phone door counts', () => {
    const doc = document.implementation.createHTMLDocument('t');
    expect(atPhoneDoor(doc)).toBe(false);
    const meta = doc.createElement('meta');
    meta.name = 'atlas-door';
    meta.content = 'computer';
    doc.head.appendChild(meta);
    expect(atPhoneDoor(doc)).toBe(false);
    meta.content = 'phone';
    expect(atPhoneDoor(doc)).toBe(true);
  });
});

describe('QR independent decoder (finding 4)', () => {
  test('a typical private address decodes back exactly, syndromes zero', () => {
    const address = 'https://my-mac.tailscale123.ts.net/#pair';
    expect(decodeQr(qrMatrix(address))).toBe(address);
  });

  test('a short word and a version-2 address decode back exactly', () => {
    expect(decodeQr(qrMatrix('HELLO'))).toBe('HELLO');
    expect(decodeQr(qrMatrix('https://a.ts.net/#pair'))).toBe('https://a.ts.net/#pair');
  });
});
