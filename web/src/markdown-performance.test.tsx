import { cleanup, render } from '@testing-library/preact';
import { afterEach, expect, test } from 'vitest';
import { Markdown } from './Markdown';
afterEach(cleanup);
for (const pattern of ['[', ']', '(', '`', '*', '_', '[](', '[a](']) {
  test(`punctuation ${pattern} renders within 200 ms`, () => {
    const text = pattern.repeat(Math.ceil(200000 / pattern.length)).slice(0, 200000);
    const start = performance.now();
    render(<Markdown text={text} />);
    expect(performance.now() - start).toBeLessThan(200);
  });
}
test('large input caps Markdown and preserves the plain tail within a second', () => {
  const text = '[a](`*_'.repeat(150000);
  const start = performance.now();
  const r = render(<Markdown text={text} />);
  expect(performance.now() - start).toBeLessThan(1000);
  expect(r.getByText('Long text shown as plain text')).toBeTruthy();
  expect(r.container.querySelector('pre')!.textContent!.length).toBeGreaterThan(800000);
});
