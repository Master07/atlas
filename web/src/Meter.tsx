// A meter's fill width without an inline style (the cockpit allows no style attributes):
// the width is one of the w0..w100 classes in styles.css, in 5% steps.
export function fillClass(pct: number): string {
  const safe = Number.isFinite(pct) ? Math.min(100, Math.max(0, pct)) : 0;
  return 'w' + String(Math.round(safe / 5) * 5);
}
