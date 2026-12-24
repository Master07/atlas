// The off switch works on this page the way it does in Atlas: everything stops, and resuming needs a reason.
export function startSuspend(world) {
  const $ = id => document.getElementById(id), root = document.documentElement, film = $('film'), lever = $('lever');
  let wasPlaying = false;
  function set(on) {
    root.classList.toggle('suspended', on); lever.setAttribute('aria-checked', on);
    $('resume').hidden = !on; $('lever-state').textContent = on ? 'Suspended. Nothing on this page is running.' : 'Atlas is running.';
    world.stop(on);
    if (on) { wasPlaying = !film.paused; film.pause(); $('reason').value = ''; $('reason').focus({ preventScroll: true }); }
    else if (wasPlaying) film.play().catch(() => {});
  }
  lever.onclick = () => { root.classList.contains('suspended') ? $('reason').focus() : set(true); };
  $('resume').onsubmit = e => { e.preventDefault(); if ($('reason').value.trim()) { set(false); lever.focus(); } else $('reason').focus(); };
  film.addEventListener('play', () => { if (root.classList.contains('suspended')) film.pause(); });
}
