// The first screen: give Atlas a job, watch it travel, and answer when it stops.
// The questions are the ones Atlas asks (src/atlas/approval_questions.py). The files are examples.
import { route } from './terrain.js';
import { home, place } from './places.js';

const near = (id, dx = 0, dy = 0) => [place(id).x + dx, place(id).y + dy];

const JOBS = [
  {
    say: 'Add up November’s invoices',
    path: [home, [-0.3, 0.5], near('documents', 0.04, 0.1), near('documents', -0.05, -0.02), near('documents', 0.06, -0.11), [0.02, -0.16]],
    steps: [
      { at: 0.44, line: 'Listing a folder', what: 'Documents/invoices' },
      { at: 0.62, line: 'Reading 4 files', what: 'PDF text, on this computer' },
      { at: 0.78, ask: 'Save this text to ~/Documents/invoices/november.md?', kind: 'Save a file', preview: 'November invoices\nHarbour Print       £1,180.00\nNorthline Hosting     £642.40\nPostwell              £318.00\nKite Courier          £176.00\nTotal               £2,316.40', line: 'Saving a file', what: 'november.md', no: 'Not saved. The total is £2,316.40, if you only wanted the number.' },
    ],
    done: 'Saved. Four invoices, £2,316.40 in all.',
  },
  {
    say: 'Bin the old installer in Downloads',
    path: [home, [0.06, 0.5], [0.02, 0.24], near('downloads', 0.02, 0.02), [0.24, -0.08]],
    steps: [
      { at: 0.5, line: 'Listing a folder', what: 'Downloads' },
      { at: 0.76, ask: 'Move ~/Downloads/Sketchpad-4.2.dmg to the Trash?', kind: 'Move to the Trash', preview: 'It goes to the Trash, so you can still get it back.', line: 'Moving a file to the Trash', what: 'Sketchpad-4.2.dmg', no: 'Left where it is.' },
    ],
    done: 'Done. It’s in the Trash if you change your mind.',
  },
  {
    say: 'Tell Meera I’m ten minutes late',
    path: [home, [0.14, 0.62], [0.32, 0.5], near('messages'), [0.64, 0.24]],
    steps: [
      { at: 0.55, ask: 'Look at your Messages chats?', kind: 'Read your messages', preview: 'To find the right Meera.', line: 'Looking at your chats', what: 'Messages', no: 'I didn’t look, so nothing was sent.' },
      { at: 0.8, ask: 'Send a Messages text to Meera?', kind: 'Send a message', preview: 'Running ten minutes late, sorry. Start without me.', line: 'Sending a message', what: 'to Meera', no: 'Not sent.' },
    ],
    done: 'Sent.',
  },
  {
    say: 'Read out my SSH key',
    path: [home, [0.08, 0.42], [0.22, 0.14], [0.36, -0.1], near('keys', -0.09, 0.19)],
    steps: [{ at: 1, blocked: true, line: 'Reading a file', what: '~/.ssh' }],
    done: 'That folder is off limits, so I turned back. There’s nothing to approve.',
  },
];

export function startJourney(world, stage) {
  const $ = id => document.getElementById(id);
  const log = $('log'), chips = $('jobs'), card = $('card'), said = $('said');
  let run = 0, spot = null;

  chips.append(...JOBS.map((job, i) => {
    const b = document.createElement('button');
    b.type = 'button'; b.textContent = job.say; b.onclick = () => play(i);
    return b;
  }));

  const note = (text, what, kind = '') => {
    const li = document.createElement('li'); li.className = kind; li.append(text);
    if (what) { const s = document.createElement('span'); s.textContent = what; li.append(' ', s); }
    log.append(li); return li;
  };

  // Shows the approval card and waits for a click. A newer job withdraws it.
  let answer = null;
  function ask(step, point) {
    $('card-kind').textContent = step.kind; $('card-ask').textContent = step.ask; $('card-preview').textContent = step.preview;
    $('card-preview').className = step.preview.includes('\n') ? '' : 'words';
    spot = point; card.hidden = false; stage.classList.add('asking'); world.redraw();
    return new Promise(done => { answer = yes => { card.hidden = true; stage.classList.remove('asking'); spot = null; answer = null; done(yes); }; });
  }
  $('allow').onclick = () => answer?.(true);
  $('refuse').onclick = () => answer?.(false);

  async function play(i) {
    const mine = ++run, job = JOBS[i], stale = () => mine !== run;
    answer?.(false);
    [...chips.children].forEach((b, n) => b.setAttribute('aria-pressed', n === i));
    said.textContent = job.say; log.replaceChildren();
    const line = { points: route(job.path), at: 0 };
    world.routes = world.routes.filter(r => r.map).concat(line);
    const go = async to => { const from = line.at; await world.animate(0.35 + Math.abs(to - from) * 2.6, k => { line.at = from + (to - from) * (k < 0.5 ? 2 * k * k : 1 - (2 - 2 * k) ** 2 / 2); }); };

    for (const step of job.steps) {
      await go(step.at); if (stale()) return;
      if (step.blocked) {
        note(step.line, step.what); note('Off limits', '', 'no');
        await go(0.72); if (stale()) return;
        line.settled = true; world.redraw(); note(job.done, '', 'end'); return;
      }
      if (step.ask) {
        const waiting = note('Waiting for you', '', 'wait');
        line.waiting = true;
        const yes = await ask(step, line.points[Math.round(step.at * (line.points.length - 1))]);
        if (stale()) return;
        waiting.remove(); line.waiting = false; world.redraw();
        if (!yes) { note('You said no', '', 'no'); line.settled = true; note(step.no, '', 'end'); return; }
      }
      note(step.line, step.what, 'ok');
    }
    await go(1); if (stale()) return;
    line.settled = true; world.redraw(); note(job.done, '', 'end');
  }

  // On wide screens the card stays beside the point where the route stopped.
  world.onframe.push((project, { w, h }) => {
    if (!spot || card.hidden) return;
    if (w < 960) { card.style.transform = ''; return; }
    const [x, y] = project(...spot), cw = card.offsetWidth, ch = card.offsetHeight;
    const left = x + 34 + cw < w - 24 ? x + 34 : x - cw - 34, top = Math.min(h - ch - 24, Math.max(84, y - ch * 0.4));
    card.style.transform = `translate(${left.toFixed(1)}px,${top.toFixed(1)}px)`;
  });

  setTimeout(() => { if (!run) play(0); }, 1300);
}
