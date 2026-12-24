// Draws the relief map on a canvas and turns map positions into screen positions.
// It owns the camera and the clock: when the map is off screen, or Atlas is suspended, time stops.
import { heightAt, layers } from './terrain.js';

const LAYERS = layers();
const mix = (a, b, k) => a + (b - a) * k;
const ease = k => 1 - (1 - k) ** 3;
const DISC = Array.from({ length: 40 }, (_, i) => [Math.cos(i / 20 * Math.PI), Math.sin(i / 20 * Math.PI)]);

export function createRelief(canvas, { calm }) {
  const ctx = canvas.getContext('2d');
  const world = {
    places: [], routes: [], onframe: [],
    flat: 0,                       // 0 = tilted view, 1 = seen from straight above
    frame: { from: [0.68, 0.5, 0.4], to: [0.3, 0.52, 0.4] }, // centre x, centre y, size; as shares of the stage
    rise: calm ? 1 : 0,
  };
  let w = 0, h = 0, colours = {}, visible = true, stopped = false, last = 0, clock = 0, dirty = true;
  let turn = 0, turnTo = 0, lean = 0, leanTo = 0, dragged = 0;
  const pointer = { x: -999, y: -999 }, jobs = new Set();
  let cam = {};

  function readColours() {
    const css = getComputedStyle(document.documentElement);
    const rgb = name => css.getPropertyValue(name).trim();
    colours = { low: rgb('--land-low').split(' ').map(Number), high: rgb('--land-high').split(' ').map(Number), ink: rgb('--land-ink'), brand: rgb('--brand-rgb'), lineLow: +rgb('--land-line'), lineHigh: +rgb('--land-line-major') };
    dirty = true;
  }
  function resize() {
    const box = canvas.getBoundingClientRect(), dpr = Math.min(2, devicePixelRatio || 1);
    w = box.width; h = box.height;
    canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    dirty = true;
  }
  function aim() {
    const k = ease(world.flat), a = world.frame.from, b = world.frame.to;
    const pitch = mix(1.0 + lean, 0.0, k), yaw = mix(-0.32 + turn, 0, k);
    cam = {
      cx: w * mix(a[0], b[0], k), cy: h * mix(a[1], b[1], k), size: Math.min(w, h * 1.5) * mix(a[2], b[2], k),
      cp: Math.cos(pitch), sp: Math.sin(pitch), c: Math.cos(yaw), s: Math.sin(yaw), up: 0.47 * ease(world.rise),
    };
  }
  function project(x, y, z = heightAt(x, y)) {
    const X = x * cam.c - y * cam.s, Y = x * cam.s + y * cam.c, Z = z * cam.up;
    const near = 1 / (1 - (Y * cam.sp + Z * cam.cp) * 0.2);
    return [cam.cx + X * near * cam.size, cam.cy + (Y * cam.cp - Z * cam.sp) * near * cam.size];
  }
  function trace(points, z) {
    for (let i = 0; i < points.length; i++) {
      const p = project(points[i][0], points[i][1], z ?? points[i][2]);
      i ? ctx.lineTo(p[0], p[1]) : ctx.moveTo(p[0], p[1]);
    }
  }
  function drawLand() {
    const light = ctx.createRadialGradient(pointer.x, pointer.y, 0, pointer.x, pointer.y, 260);
    light.addColorStop(0, `rgba(${colours.ink},.62)`); light.addColorStop(1, `rgba(${colours.ink},0)`);
    LAYERS.forEach((layer, i) => {
      const k = i / (LAYERS.length - 1);
      ctx.beginPath();
      for (const loop of layer.loops) { trace(loop, layer.z); ctx.closePath(); }
      ctx.fillStyle = `rgb(${colours.low.map((v, m) => Math.round(mix(v, colours.high[m], k)))})`;
      ctx.fill('evenodd');
      ctx.lineWidth = layer.major ? 1.1 : 0.7;
      ctx.strokeStyle = `rgba(${colours.ink},${layer.major ? colours.lineHigh : colours.lineLow})`;
      ctx.stroke();
      if (pointer.x > 0) { ctx.strokeStyle = light; ctx.stroke(); }
    });
  }
  const facing = (x, y) => {
    const e = 0.02, slope = (heightAt(x + cam.s * e, y + cam.c * e) - heightAt(x, y)) / e;
    return cam.cp - cam.up * slope * cam.sp > 0;
  };
  function drape(lines, style, width, shortest = 2) {
    ctx.beginPath();
    for (const line of lines) {
      let run = [];
      const flush = () => { if (run.length >= shortest) run.forEach((p, i) => i ? ctx.lineTo(p[0], p[1]) : ctx.moveTo(p[0], p[1])); run = []; };
      for (const [x, y] of line) facing(x, y) ? run.push(project(x, y, heightAt(x, y) + 0.012)) : flush();
      flush();
    }
    ctx.strokeStyle = style; ctx.lineWidth = width; ctx.stroke();
  }
  function drawZone(place) {
    const r = place.r * (place.swell ?? 1);
    ctx.beginPath();
    trace(DISC.map(([a, b]) => { const x = place.x + a * r, y = place.y + b * r; return [x, y, heightAt(x, y) + 0.012]; }));
    ctx.closePath();
    if (place.mode === 'deny') {
      // Hatching that lies on the ground: straight across the map, over every rise, hidden behind the peak.
      const chords = [];
      for (let o = -0.94; o < 1; o += 0.13) {
        const half = Math.sqrt(1 - o * o), chord = [];
        for (let i = 0; i <= 18; i++) { const t = half * (i / 9 - 1); chord.push([place.x + (o + t) * r * Math.SQRT1_2, place.y + (o - t) * r * Math.SQRT1_2]); }
        chords.push(chord);
      }
      drape(chords, 'rgba(' + colours.ink + ',.4)', 1);
      drape([[...DISC, DISC[0]].map(([a, b]) => [place.x + a * r, place.y + b * r])], 'rgba(' + colours.ink + ',.8)', 1.5, 8);
    } else if (place.mode === 'ask') {
      ctx.fillStyle = `rgba(${colours.brand},.1)`; ctx.fill();
      ctx.setLineDash([5, 5]); ctx.strokeStyle = `rgba(${colours.brand},.95)`; ctx.lineWidth = 1.4; ctx.stroke(); ctx.setLineDash([]);
    } else {
      ctx.fillStyle = `rgba(${colours.ink},.09)`; ctx.fill();
      ctx.strokeStyle = `rgba(${colours.ink},.6)`; ctx.lineWidth = 1.2; ctx.stroke();
    }
  }
  function drawRoute(route) {
    const steps = route.points.length - 1, reach = Math.max(0.001, route.at) * steps, whole = Math.floor(reach);
    const shown = route.points.slice(0, whole + 1);
    if (whole < steps) shown.push([0, 1, 2].map(m => mix(route.points[whole][m], route.points[whole + 1][m], reach - whole)));
    const tone = route.settled ? colours.ink : colours.brand;
    ctx.lineJoin = ctx.lineCap = 'round';
    ctx.beginPath(); trace(shown);
    ctx.globalAlpha = route.alpha ?? 1;
    ctx.strokeStyle = `rgba(${tone},.16)`; ctx.lineWidth = 11; ctx.stroke();
    ctx.strokeStyle = `rgb(${tone})`; ctx.lineWidth = 2.6; ctx.stroke();
    const [x, y] = project(...shown.at(-1));
    if (route.waiting) {
      const beat = calm ? 0.5 : (clock * 0.7) % 1;
      ctx.beginPath(); ctx.arc(x, y, 8 + beat * 20, 0, 7); ctx.strokeStyle = `rgba(${colours.brand},${0.8 - beat * 0.8})`; ctx.lineWidth = 1.6; ctx.stroke();
    }
    ctx.beginPath(); ctx.arc(x, y, 5.5, 0, 7); ctx.fillStyle = `rgb(${tone})`; ctx.fill();
    ctx.globalAlpha = 1;
  }
  function draw() {
    aim();
    ctx.clearRect(0, 0, w, h);
    drawLand();
    for (const p of world.places) if (p.zone) drawZone(p);
    for (const r of world.routes) drawRoute(r);
    for (const fn of world.onframe) fn(project, { w, h });
  }
  function loop(now) {
    requestAnimationFrame(loop);
    const dt = Math.min(0.05, (now - last) / 1000); last = now;
    if (!visible || document.hidden) return;
    if (!stopped) {
      clock += dt;
      for (const job of jobs) { job.t += dt; const k = Math.min(1, job.t / job.for); job.step(k); if (k === 1) { jobs.delete(job); job.done(); } }
      const sway = calm ? 0 : Math.sin(clock * 0.22) * 0.07;
      turn += (turnTo + dragged + sway - turn) * 0.06; lean += (leanTo - lean) * 0.06;
      if (!calm) dirty = true;
    }
    if (dirty || jobs.size) { dirty = false; draw(); }
  }

  let grab = null;
  canvas.addEventListener('pointerdown', e => { grab = { x: e.clientX, from: dragged }; canvas.setPointerCapture(e.pointerId); });
  canvas.addEventListener('pointerup', () => { grab = null; });
  canvas.addEventListener('pointercancel', () => { grab = null; });
  addEventListener('pointermove', e => {
    const box = canvas.getBoundingClientRect();
    if (e.pointerType === 'mouse') {
      pointer.x = e.clientX - box.left; pointer.y = e.clientY - box.top;
      if (!calm) { turnTo = (pointer.x / w - 0.5) * 0.16; leanTo = (pointer.y / h - 0.5) * -0.1; }
    }
    if (grab) dragged = grab.from - (e.clientX - grab.x) * 0.006;
    dirty = true;
  }, { passive: true });

  new ResizeObserver(resize).observe(canvas);
  new IntersectionObserver(([e]) => { visible = e.isIntersecting; dirty = true; }).observe(canvas);
  matchMedia('(prefers-color-scheme: light)').addEventListener('change', readColours);
  new MutationObserver(() => { readColours(); draw(); }).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme', 'class'] });
  readColours(); resize(); requestAnimationFrame(loop);

  // Runs `step(0..1)` on the map's own clock. With reduced motion it lands at once.
  world.animate = (seconds, step) => new Promise(done => {
    if (calm) { step(1); dirty = true; return setTimeout(done, 60); }
    jobs.add({ t: 0, for: seconds, step, done });
  });
  world.redraw = () => { dirty = true; };
  world.stop = on => { stopped = on; dirty = true; };
  world.animate(1.8, k => { world.rise = k; });
  return world;
}
