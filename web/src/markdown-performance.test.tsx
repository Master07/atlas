import { writeFileSync } from 'node:fs';
import { afterAll } from 'vitest';
const timings: Record<string, number> = {};
afterAll(() => writeFileSync('/tmp/p3b-markdown-timings.json', JSON.stringify(timings, null, 2)));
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

for (const pattern of ['[', ']', '(', ')', '`', '*', '_', '#', '\\', '!', '[](', '[a](', '[a](x y)', '*a ', '**a ', '[`*_]()']) {
  test(`1 MiB ${JSON.stringify(pattern)} remains linear and bounded`, () => {
    const text = pattern.repeat(Math.ceil(1048576 / pattern.length)).slice(0, 1048576);
    const start = performance.now();
    const r = render(<Markdown text={text} />);
    const ms = performance.now() - start;
    timings[pattern] = ms;
    expect(ms).toBeLessThan(1000);
    expect(r.container.textContent!.length).toBeGreaterThan(800000);
  });
}

test('malformed link candidates with late whitespace cannot repeatedly scan one URL suffix', () => {
  const text = '[a]('.repeat(48000) + ' )';
  const start = performance.now();
  const r = render(<Markdown text={text} />);
  expect(performance.now() - start).toBeLessThan(200);
  expect(r.container.textContent).toBe(text);
});
