// The second screen: the same map from above. Each folder has one of Atlas's three real modes,
// and a test trip shows what the mode means.
import { route } from './terrain.js';
import { home, places } from './places.js';

const MODES = ['ask', 'auto', 'deny'];
const LABEL = { ask: 'asks first', auto: 'goes ahead', deny: 'off limits' };

export function startBoundary(world, stage) {
  const pins = document.getElementById('pins'), readout = document.getElementById('readout'), config = document.getElementById('policy');
  let trip = 0;

  const outcome = p => p.fixed ? `Your SSH keys are off limits from the start. Atlas never reads them.`
    : p.mode === 'ask' ? `Saving a file in ${p.name}? Atlas stops and asks you.`
    : p.mode === 'auto' ? `Saving a file in ${p.name}? Atlas goes ahead.`
    : `Anything in ${p.name}? Atlas can’t read it or write to it.`;

  function showConfig(changed) {
    config.replaceChildren('[policy.paths]\n', ...places.filter(p => p.path && !p.fixed).map(p => {
      const row = document.createElement('span'); row.textContent = `"${p.path}" = "${p.mode}"\n`;
      if (p === changed) row.className = 'changed';
      return row;
    }));
  }
  function label(p) {
    p.pin.lastChild.textContent = LABEL[p.mode];
    p.pin.dataset.mode = p.mode;
    p.pin.setAttribute('aria-label', p.fixed ? `${p.name}: always off limits` : `${p.name}: ${LABEL[p.mode]}. Change`);
  }
  async function send(p) {
    const mine = ++trip, dx = p.x - home[0], dy = p.y - home[1], d = Math.hypot(dx, dy);
    const stop = p.mode === 'auto' ? 1 : 1 - (p.r + 0.01) / d;
    const line = { map: true, at: 0, points: route([home, [home[0] + dx * 0.5 - dy * 0.12, home[1] + dy * 0.5 + dx * 0.12], [p.x, p.y]]) };
    world.routes = world.routes.filter(r => !r.map).concat(line);
    readout.textContent = outcome(p);
    await world.animate(1.1, k => { line.at = stop * (1 - (1 - k) ** 3); }); if (mine !== trip) return;
    line.waiting = p.mode === 'ask';
    if (p.mode === 'deny') { await world.animate(0.7, k => { line.at = stop * (1 - 0.45 * k); }); if (mine !== trip) return; }
    line.settled = p.mode !== 'ask'; world.redraw();
  }

  for (const p of places) {
    const b = document.createElement('button');
    b.type = 'button'; b.className = 'pin'; b.append(document.createElement('strong'), document.createElement('span'));
    b.firstChild.textContent = p.name; p.pin = b; label(p); pins.append(b);
    b.onclick = () => {
      if (!p.fixed) { p.mode = MODES[(MODES.indexOf(p.mode) + 1) % 3]; label(p); showConfig(p); }
      world.animate(0.4, k => { p.swell = 1 + 0.16 * Math.sin(k * Math.PI); });
      send(p);
    };
  }
  showConfig();

  let view = '';
  function setView(next) {
    if (next === view) return;
    view = next; stage.dataset.view = view;
    for (const p of places) {
      const on = p.views.includes(view);
      p.pin.hidden = !on; p.pin.disabled = view !== 'map';
      p.zone = view === 'map' ? on : p.id === 'keys';
    }
    world.routes.forEach(r => { r.alpha = !!r.map === (view === 'map') ? 1 : 0; });
    world.redraw();
    if (view === 'map' && !world.routes.some(r => r.map)) send(places[0]);
  }
  world.onframe.push(project => {
    setView(world.flat > 0.5 ? 'map' : 'hero');
    for (const p of places) if (!p.pin.hidden) {
      const [x, y] = project(p.x, p.y);
      p.pin.style.transform = `translate(${x.toFixed(1)}px,${y.toFixed(1)}px) translate(-50%,${view === "map" ? "-50%" : "10px"})`;
    }
  });
}
