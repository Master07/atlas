// The composer's phone layout (finding A and T), read from the shipped stylesheet on disk. This
// lives at the web root, next to security-source.test.ts, because the build's `tsc --noEmit` covers
// `src/**` only and has no Node types for reading files. A `?raw` import to a `.css` file comes
// through empty under the test setup, so the file is read directly.
import { expect, test } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const styles = readFileSync(join(process.cwd(), 'src', 'styles.css'), 'utf8');

function phoneBlock(): string {
  const at = styles.indexOf('@media (max-width: 480px) {');
  return at < 0 ? '' : styles.slice(at);
}

test('the phone layout never hides the voice note', () => {
  // Finding A: a <= 480 px rule once hid `.voice-note`, so every error and "Transcribing…" vanished
  // from a phone (and from the accessibility tree).
  expect(styles).not.toMatch(/\.voice-note\s*\{[^}]*display\s*:\s*none/);
});

test('a long voice error on a phone takes its own full-width line', () => {
  // Finding T: a long error line inside `.voice` widened the composer row and squeezed the message
  // box, because the form did not wrap. On a phone the form must wrap and the note must take a
  // whole row of its own (flex-basis 100%).
  const phone = phoneBlock();
  const form = phone.match(/\.composer form\s*\{([^}]*)\}/);
  const note = phone.match(/\.voice-note\s*\{([^}]*)\}/);
  expect(form?.[1]).toMatch(/flex-wrap\s*:\s*wrap/);
  expect(note?.[1]).toMatch(/flex-basis\s*:\s*100%/);
});
