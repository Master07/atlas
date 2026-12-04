/* After pairing, "Open Atlas" must load the cockpit. Changing only the
   part after # left the pairing page on screen on a real iPad. */
import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, fireEvent, render, waitFor } from '@testing-library/preact';
import { PairPage, openCockpit } from './Phone';
import { api } from './api';

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

test('Open Atlas after pairing opens the cockpit with a fresh load', async () => {
  vi.spyOn(api, 'phonePair').mockResolvedValue({ ok: true });
  const open = vi.fn();
  const r = render(<PairPage open={open} />);
  fireEvent.input(r.getByLabelText('Phone name'), { target: { value: 'iPad' } });
  fireEvent.input(r.getByLabelText('Pairing code'), { target: { value: '123456' } });
  fireEvent.click(r.getByText('Pair this phone'));
  await waitFor(() => expect(r.container.textContent).toContain("You're signed in"));
  fireEvent.click(r.getByText('Open Atlas'));
  expect(open).toHaveBeenCalledTimes(1);
});

test('opening the cockpit goes to the chat and loads the page again', () => {
  const calls: string[] = [];
  openCockpit({ replace: (url: string | URL) => { calls.push('replace ' + url); }, reload: () => { calls.push('reload'); } });
  expect(calls).toEqual(['replace /#chat', 'reload']);
});
