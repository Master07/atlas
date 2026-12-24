// The employees and the launch film. Choosing someone opens their card; the film marks who is on screen.
// Roles, limits and budgets come from docs/employees/mockups/src/personas. Times come from the film's script.
import { contour, sample } from './terrain.js';

const TEAM = [
  { name: 'Juno', role: 'Software engineer', from: 96.4, to: 126, does: 'Takes a bug from the issue to a tested draft pull request.', asks: 'before pushing a branch', never: 'merges, or pushes to main', cap: 40 },
  { name: 'Rhea', role: 'Program manager', from: 126.3, to: 145.8, does: 'Runs Monday’s status across Jira and GitHub, and finds what’s slipping.', asks: 'before posting the report', never: 'changes dates, estimates or who owns a ticket', cap: 25 },
  { name: 'Kestrel', role: 'Security architect', from: 146, to: 165.6, does: 'Threat-models designs and scans code offline.', asks: 'before posting a serious finding', never: 'approves or merges a pull request', cap: 50 },
  { name: 'Iris', role: 'Accounts payable', from: 165.9, to: 187.8, does: 'Reads supplier invoices, and catches duplicates and changed bank details.', asks: 'before entering a bill of $1,000 or more', never: 'pays anything', cap: 35 },
  { name: 'Sage', role: 'Product owner', from: 188, to: 193, does: 'Turns a week of customer feedback into draft stories.', asks: 'before recommending a sprint order', never: 'promises a customer a date or a feature', cap: 30 },
  { name: 'Finch', role: 'Recruiting coordinator', from: 193.2, to: 198.4, does: 'Screens applications without names, photos or ages.', asks: 'before emailing a candidate', never: 'advances, rejects or makes an offer', cap: 40 },
  { name: 'Hazel', role: 'HR operations', from: 198.6, to: 203.4, does: 'Gets new hires ready, and answers from the handbook.', asks: 'before sending a reminder', never: 'sees pay, bank or health details', cap: 30 },
  { name: 'Wren', role: 'Workday integrations', from: 203.6, to: 209.3, does: 'Builds and tests Workday integrations in a sandbox.', asks: 'before changing sandbox security', never: 'touches production', cap: 60 },
  { name: 'Osprey', role: 'Bug bounty hunter', does: 'Hunts for security bugs, starting with your own product.', asks: 'you to sign the scope of every hunt', never: 'submits a report, or tests outside the scope', cap: 60 },
];
const SCENES = [['Closing the month', 19.6], ['A trip to Berlin', 32.4], ['Overnight work', 59.2], ['On Telegram', 74.2], ['The team in Slack', 209.3], ['The off switch', 245.6]];
const stamp = s => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, '0')}`;

// Everyone gets a small hill of their own, drawn like the big map.
function hill(name) {
  let seed = 7; for (const c of name) seed = (seed * 31 + c.charCodeAt(0)) % 9973;
  const rnd = () => (seed = (seed * 137 + 71) % 9973) / 9973;
  const bumps = Array.from({ length: 3 }, () => [rnd() - 0.5, rnd() - 0.5, 0.2 + rnd() * 0.2, 0.5 + rnd() * 0.6]);
  const n = 34, field = sample((x, y) => {
    const h = 0.1 + bumps.reduce((sum, [cx, cy, r, a]) => sum + a * Math.exp(-((x - cx) ** 2 + (y - cy) ** 2) / (2 * r * r)), 0);
    return h * Math.max(0, 1 - Math.hypot(x, y) ** 4);
  }, n);
  const top = Math.max(...field);
  const d = [0.08, 0.24, 0.42, 0.6, 0.78].map(k => contour(field, n, top * k).map(l => 'M' + l.map(p => p.map(v => (v * 22 + 24).toFixed(1)).join(' ')).join('L') + 'Z').join('')).join('');
  return `<svg viewBox="0 0 48 48" aria-hidden="true"><path d="${d}"/></svg>`;
}

export function startTeam() {
  const film = document.getElementById('film'), list = document.getElementById('roster'), scenes = document.getElementById('scenes');
  const play = from => {
    film.currentTime = from; film.play().catch(() => {});
    const box = film.getBoundingClientRect();
    if (box.top < 60 || box.bottom > innerHeight) film.scrollIntoView({ block: 'center', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
  };
  // Every value below is written in this file, so building it as markup is safe.
  list.innerHTML = TEAM.map((p, i) => `<li>
    <button type="button" class="who" id="who-${i}" aria-expanded="false" aria-controls="about-${i}">${hill(p.name)}<strong>${p.name}</strong><span>${p.role}</span></button>
    <div class="about" id="about-${i}"><div>
      <p>${p.does}</p>
      <dl><dt class="asks">Asks</dt><dd>${p.asks}</dd><dt>Never</dt><dd>${p.never}</dd><dt>Budget</dt><dd>up to $${p.cap} a month</dd></dl>
      ${p.from ? `<button type="button" class="btn watch" data-from="${p.from}">Watch ${p.name} work <span>${stamp(p.from)}</span></button>` : ''}
    </div></div></li>`).join('');
  const rows = [...list.children];
  const open = i => rows.forEach((row, n) => {
    const on = n === i; row.classList.toggle('open', on);
    row.querySelector('.who').setAttribute('aria-expanded', on); row.querySelector('.about').inert = !on;
  });
  rows.forEach((row, i) => { row.querySelector('.who').onclick = () => open(row.classList.contains('open') ? -1 : i); });
  list.addEventListener('click', e => { const b = e.target.closest('.watch'); if (b) play(+b.dataset.from); });
  open(0);

  scenes.innerHTML = SCENES.map(([name, at]) => `<button type="button" data-from="${at}">${name} <span>${stamp(at)}</span></button>`).join('');
  scenes.addEventListener('click', e => { const b = e.target.closest('button'); if (b) play(+b.dataset.from); });

  let seen = -1;
  film.addEventListener('timeupdate', () => {
    const t = film.currentTime, now = film.paused ? -1 : TEAM.findIndex(p => p.from <= t && t < p.to);
    rows.forEach((row, i) => row.classList.toggle('live', i === now));
    if (now !== seen && now >= 0) open(now);
    seen = now;
    [...scenes.children].forEach((b, i) => b.classList.toggle('live', !film.paused && t >= SCENES[i][1] && t < ([32.4, 59.2, 74.2, 88.9, 238, 255.6][i])));
  });
}
