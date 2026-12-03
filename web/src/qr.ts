/* A small QR encoder (byte mode, error level L, versions 1-6), written
   for one job: drawing the phone address (`https://<name>/#pair`) as a
   code a phone camera can scan. The address only — never a pairing
   code — is encoded. Reed-Solomon over GF(256) with the standard
   tables; tested in phone.test.ts. */

// GF(256), primitive polynomial x^8+x^4+x^3+x^2+1 (0x11d).
const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
}
const mul = (a: number, b: number) => (a && b ? EXP[LOG[a] + LOG[b]] : 0);

function rsGenerator(degree: number): number[] {
  let poly = [1];
  for (let i = 0; i < degree; i++) {
    const next = new Array(poly.length + 1).fill(0);
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= mul(poly[j], EXP[i]);
    }
    poly = next;
  }
  return poly.slice(1); // drop the leading 1
}

function rsRemainder(data: number[], degree: number): number[] {
  const gen = rsGenerator(degree);
  const result = new Array(degree).fill(0);
  for (const byte of data) {
    const factor = byte ^ result.shift()!;
    result.push(0);
    gen.forEach((coef, i) => { result[i] ^= mul(coef, factor); });
  }
  return result;
}

// version -> [data codewords, ec codewords per block, blocks]
const TABLE: Record<number, [number, number, number]> = {
  1: [19, 7, 1], 2: [34, 10, 1], 3: [55, 15, 1],
  4: [80, 20, 1], 5: [108, 26, 1], 6: [136, 18, 2]
};
const ALIGN: Record<number, number[]> = {
  2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34]
};
const FORMAT_L = [
  '111011111000100', '111001011110011', '111110110101010', '111100010011101',
  '110011000101111', '110001100011000', '110110001000001', '110100101110110'
];

function codewords(text: string): { version: number; words: number[] } {
  const bytes = new TextEncoder().encode(text);
  let version = 0;
  for (let v = 1; v <= 6; v++) {
    if (4 + 8 + bytes.length * 8 <= TABLE[v][0] * 8) { version = v; break; }
  }
  if (!version) throw new Error('Address is too long for a pairing code.');
  const [dataCap, ecLen, blocks] = TABLE[version];
  const bits: number[] = [];
  const push = (value: number, count: number) => {
    for (let i = count - 1; i >= 0; i--) bits.push((value >>> i) & 1);
  };
  push(0b0100, 4);
  push(bytes.length, 8);
  bytes.forEach(b => push(b, 8));
  const capacity = dataCap * 8;
  push(0, Math.min(4, capacity - bits.length));
  while (bits.length % 8) bits.push(0);
  const data: number[] = [];
  for (let i = 0; i < bits.length; i += 8) {
    data.push(bits.slice(i, i + 8).reduce((a, b) => (a << 1) | b, 0));
  }
  for (let pad = 0xec; data.length < dataCap; pad ^= 0xec ^ 0x11) data.push(pad);
  // Split into blocks, add each block's check words, then interleave.
  const perBlock = Math.ceil(dataCap / blocks);
  const dataBlocks: number[][] = [];
  const ecBlocks: number[][] = [];
  for (let b = 0; b < blocks; b++) {
    const block = data.slice(b * perBlock, (b + 1) * perBlock);
    dataBlocks.push(block);
    ecBlocks.push(rsRemainder(block, ecLen));
  }
  const words: number[] = [];
  for (let i = 0; i < perBlock; i++) dataBlocks.forEach(b => { if (i < b.length) words.push(b[i]); });
  for (let i = 0; i < ecLen; i++) ecBlocks.forEach(b => words.push(b[i]));
  return { version, words };
}

const MASKS: ((r: number, c: number) => boolean)[] = [
  (r, c) => (r + c) % 2 === 0,
  r => r % 2 === 0,
  (_r, c) => c % 3 === 0,
  (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
  (r, c) => (r * c) % 2 + (r * c) % 3 === 0,
  (r, c) => ((r * c) % 2 + (r * c) % 3) % 2 === 0,
  (r, c) => ((r + c) % 2 + (r * c) % 3) % 2 === 0
];

export function qrMatrix(text: string): boolean[][] {
  const { version, words } = codewords(text);
  const size = version * 4 + 17;
  const modules: boolean[][] = Array.from({ length: size }, () => new Array(size).fill(false));
  const reserved: boolean[][] = Array.from({ length: size }, () => new Array(size).fill(false));
  const set = (x: number, y: number, dark: boolean) => {
    if (x >= 0 && x < size && y >= 0 && y < size) {
      modules[y][x] = dark;
      reserved[y][x] = true;
    }
  };
  const finder = (x: number, y: number) => {
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const dist = Math.max(Math.abs(dx), Math.abs(dy));
        set(x + dx, y + dy, dist !== 2 && dist !== 4);
      }
    }
  };
  finder(3, 3);
  finder(size - 4, 3);
  finder(3, size - 4);
  // Timing runs only between the finders (and their white borders):
  // drawing it across the whole row and column would paint over the
  // finder patterns' solid borders.
  for (let i = 8; i < size - 8; i++) {
    set(i, 6, i % 2 === 0);
    set(6, i, i % 2 === 0);
  }
  // Alignment patterns at every required centre except the three
  // that would overlap the finders, drawn (and so reserved) before
  // any data is placed.
  const positions = ALIGN[version] || [];
  if (positions.length) {
    const first = positions[0];
    const last = positions[positions.length - 1];
    for (const y of positions) {
      for (const x of positions) {
        if ((x === first && y === first) || (x === last && y === first)
          || (x === first && y === last)) continue;
        for (let dy = -2; dy <= 2; dy++) {
          for (let dx = -2; dx <= 2; dx++) {
            set(x + dx, y + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
          }
        }
      }
    }
  }
  set(8, size - 8, true); // the dark module
  // Reserve the format areas (drawn once the mask is chosen).
  for (let i = 0; i < 9; i++) { reserved[8][i] = true; reserved[i][8] = true; }
  for (let i = 0; i < 8; i++) { reserved[8][size - 1 - i] = true; reserved[size - 1 - i][8] = true; }
  // Place the data, zig-zagging up and down in column pairs.
  const bits: number[] = [];
  words.forEach(w => { for (let i = 7; i >= 0; i--) bits.push((w >>> i) & 1); });
  let index = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vertical = 0; vertical < size; vertical++) {
      for (let dx = 0; dx < 2; dx++) {
        const x = right - dx;
        const upward = ((right + 1) & 2) === 0;
        const y = upward ? size - 1 - vertical : vertical;
        if (!reserved[y][x]) {
          modules[y][x] = index < bits.length ? bits[index] === 1 : false;
          index++;
        }
      }
    }
  }
  // Try every mask; keep the one with the fewest long runs (a light
  // stand-in for the full penalty rules — any mask stays scannable).
  let best: boolean[][] | null = null;
  let bestScore = Infinity;
  let bestMask = 0;
  for (let mask = 0; mask < 8; mask++) {
    const candidate = modules.map(row => row.slice());
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        if (!reserved[y][x] && MASKS[mask](y, x)) candidate[y][x] = !candidate[y][x];
      }
    }
    let score = 0;
    for (let y = 0; y < size; y++) {
      let run = 1;
      for (let x = 1; x < size; x++) {
        if (candidate[y][x] === candidate[y][x - 1]) { run++; } else {
          if (run >= 5) score += run;
          run = 1;
        }
      }
    }
    if (score < bestScore) { bestScore = score; best = candidate; bestMask = mask; }
  }
  const out = best!;
  const format = parseInt(FORMAT_L[bestMask], 2);
  const bit = (i: number) => ((format >>> i) & 1) === 1;
  for (let i = 0; i <= 5; i++) out[i][8] = bit(i);
  out[7][8] = bit(6);
  out[8][8] = bit(7);
  out[8][7] = bit(8);
  for (let i = 9; i < 15; i++) out[8][14 - i] = bit(i);
  for (let i = 0; i < 8; i++) out[8][size - 1 - i] = bit(i);
  for (let i = 8; i < 15; i++) out[size - 15 + i][8] = bit(i);
  out[size - 8][8] = true;
  return out;
}

/** The dark modules of the code for `text`, as one SVG path. */
export function qrPath(text: string): { size: number; path: string } {
  const matrix = qrMatrix(text);
  const size = matrix.length;
  let path = '';
  matrix.forEach((row, y) => row.forEach((dark, x) => {
    if (dark) path += `M${x + 4} ${y + 4}h1v1h-1z`;
  }));
  return { size: size + 8, path };
}
