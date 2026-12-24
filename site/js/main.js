import { createRelief } from './relief.js';
import { places } from './places.js';
import { startJourney } from './journey.js';
import { startBoundary } from './boundary.js';
import { startTeam } from './team.js';
import { startSetup } from './setup.js';
import { startSuspend } from './suspend.js';

startTeam();
startSetup();

const stage = document.getElementById('stage'), bounds = document.getElementById('bounds');
const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
const world = createRelief(document.getElementById('map'), { calm });
world.places = places;

// Scrolling from the first screen to the second lifts the camera until the map is seen from above.
function follow() {
  const k = Math.min(1, Math.max(0, scrollY / Math.max(1, bounds.offsetTop - innerHeight * 0.08)));
  world.flat = calm ? Math.round(k) : k;
  stage.style.setProperty('--gone', Math.min(1, k * 2.4));
  document.querySelector('header').classList.toggle('solid', scrollY > stage.parentElement.offsetHeight - innerHeight + 80);
  world.redraw();
}
function fit() {
  const w = innerWidth;
  world.frame = w < 960
    ? { from: [0.5, 0.58, 0.47], to: [0.5, 0.5, 0.46] }
    : { from: [0.7, 0.57, 0.41], to: [0.29, 0.53, 0.335] };
  follow();
}
addEventListener('scroll', follow, { passive: true });
addEventListener('resize', fit);
startBoundary(world, stage);
startJourney(world, stage);
startSuspend(world);
fit();
