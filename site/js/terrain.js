// The shape of the map: a height for every point, and closed contour lines cut through it.
// Knows nothing about drawing. Coordinates run from -1 to 1; y grows toward the viewer.

const HILLS = [
  // x, y, radius, height
  [0.52, -0.34, 0.24, 0.92], [0.7, -0.12, 0.2, 0.42], [-0.42, -0.36, 0.3, 0.62],
  [-0.58, 0.12, 0.24, 0.4], [0.04, 0.02, 0.26, 0.34], [0.5, 0.42, 0.22, 0.38],
  [-0.12, -0.66, 0.2, 0.36], [-0.2, 0.52, 0.22, 0.2], [0.18, -0.5, 0.14, -0.22],
];

export function heightAt(x, y) {
  let h = 0.13;
  for (const [cx, cy, r, a] of HILLS) h += a * Math.exp(-((x - cx) ** 2 + (y - cy) ** 2) / (2 * r * r));
  h += 0.035 * Math.sin(x * 7.3 + y * 3.1) + 0.03 * Math.sin(y * 8.7 - x * 4.2) + 0.018 * Math.sin(x * 15 + 2) * Math.cos(y * 13);
  // An uneven coast, so every line closes before the edge.
  const angle = Math.atan2(y, x);
  const coast = 0.86 + 0.05 * Math.sin(angle * 3 + 0.6) + 0.035 * Math.sin(angle * 7);
  const edge = Math.min(1, Math.max(0, (coast - Math.hypot(x, y * 1.06)) / 0.3));
  return h * edge * edge * (3 - 2 * edge);
}

// For each corner pattern: the edges a line enters and leaves by (inside kept on the left).
const T = 0, R = 1, B = 2, L = 3;
const CASES = [[], [[B, L]], [[R, B]], [[R, L]], [[T, R]], [[T, R], [B, L]], [[T, B]], [[T, L]],
  [[L, T]], [[B, T]], [[L, T], [R, B]], [[R, T]], [[L, R]], [[B, R]], [[L, B]], []];

// Marching squares: the closed loops where `field` crosses `level`.
export function contour(field, n, level) {
  const at = (i, j) => field[j * n + i];
  const spot = i => (i / (n - 1)) * 2 - 1;
  const next = new Map(), place = new Map();
  const edge = (i, j, side) => {
    if (side === B) { j += 1; side = T; }
    if (side === R) { i += 1; side = L; }
    const id = (j * n + i) * 2 + (side === L ? 1 : 0);
    if (!place.has(id)) {
      const a = at(i, j), b = side === T ? at(i + 1, j) : at(i, j + 1), k = (level - a) / (b - a);
      place.set(id, side === T ? [spot(i + k), spot(j)] : [spot(i), spot(j + k)]);
    }
    return id;
  };
  for (let j = 0; j < n - 1; j++) for (let i = 0; i < n - 1; i++) {
    const c = (at(i, j) > level) * 8 + (at(i + 1, j) > level) * 4 + (at(i + 1, j + 1) > level) * 2 + (at(i, j + 1) > level);
    for (const [from, to] of CASES[c]) next.set(edge(i, j, from), edge(i, j, to));
  }
  const loops = [];
  while (next.size) {
    const start = next.keys().next().value, loop = [];
    for (let id = start; next.has(id);) { loop.push(place.get(id)); const to = next.get(id); next.delete(id); id = to; }
    if (loop.length > 5) loops.push(loop);
  }
  return loops;
}

export function sample(fn, n) {
  const field = new Float32Array(n * n);
  for (let j = 0; j < n; j++) for (let i = 0; i < n; i++) field[j * n + i] = fn((i / (n - 1)) * 2 - 1, (j / (n - 1)) * 2 - 1);
  return field;
}

export function layers(count = 24, n = 92) {
  const field = sample(heightAt, n);
  const top = Math.max(...field);
  return Array.from({ length: count }, (_, i) => {
    const z = 0.012 + (top - 0.02) * (i / count);
    return { z, loops: contour(field, n, z), major: i % 5 === 0 };
  });
}

// A smooth path through the given points, resampled into even steps.
export function route(points, steps = 160) {
  const p = [points[0], ...points, points.at(-1)], fine = [];
  for (let i = 1; i < p.length - 2; i++) for (let k = 0; k < 40; k++) {
    const t = k / 40, [a, b, c, d] = [p[i - 1], p[i], p[i + 1], p[i + 2]];
    fine.push([0, 1].map(m => 0.5 * (2 * b[m] + (c[m] - a[m]) * t + (2 * a[m] - 5 * b[m] + 4 * c[m] - d[m]) * t * t + (3 * b[m] - a[m] - 3 * c[m] + d[m]) * t ** 3)));
  }
  fine.push(points.at(-1));
  const run = [0];
  for (let i = 1; i < fine.length; i++) run.push(run[i - 1] + Math.hypot(fine[i][0] - fine[i - 1][0], fine[i][1] - fine[i - 1][1]));
  const total = run.at(-1), out = [];
  for (let s = 0, i = 0; s <= steps; s++) {
    while (i < fine.length - 2 && run[i + 1] < (s / steps) * total) i++;
    const k = Math.min(1, ((s / steps) * total - run[i]) / (run[i + 1] - run[i] || 1));
    const x = fine[i][0] + (fine[i + 1][0] - fine[i][0]) * k, y = fine[i][1] + (fine[i + 1][1] - fine[i][1]) * k;
    out.push([x, y, heightAt(x, y) + 0.02]);
  }
  return out;
}
