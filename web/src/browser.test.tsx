import { afterEach, expect, test, vi } from 'vitest';
import { act, cleanup, fireEvent, render, waitFor } from '@testing-library/preact';
import { ApprovalCard } from './Chat';
import { BrowserSites } from './ReadScreens';
import { App } from './App';
import { api } from './api';
import { initial, reduce } from './store';
afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

const click = {
  id: 'b1', kind: 'browser_action', tool: 'browser_click', display_name: 'Use supplier.test', operation: 'click',
  target: 'the button "Pay now"', content: '', browser_url: 'http://supplier.test/bill?id=my_bill',
  screenshot: 'a'.repeat(32) + '.jpg', always_ask: 'This looks like a payment.', args: { ref: 'e15' },
  grantable: false
};

test('a browser card shows the outlined screenshot, the element, the page and the warning', () => {
  const r = render(<ApprovalCard approval={click as never} decide={async () => {}} />);
  const text = r.container.textContent || '';
  expect(text).toContain('Atlas wants to click on supplier.test');
  expect(text).toContain('What it will click: the button "Pay now"');
  expect(text).toContain('Page: http://supplier.test/bill?id=my_bill');  // verbatim, underscore and all
  expect(text).toContain('This looks like a payment.');
  expect(text).toContain('Atlas asks before every action in its browser.');
  const img = r.container.querySelector('img.browser-shot') as HTMLImageElement;
  expect(img.getAttribute('src')).toBe('/api/browser/shots/' + 'a'.repeat(32) + '.jpg');
  expect(img.alt).toBe('The page in Atlas\'s browser, with the button "Pay now" outlined');
  expect(r.queryByText('Allow for this conversation')).toBeNull();
  // No raw names in what you read (the collapsed technical details keep the internal name, as on every card).
  const details = r.container.querySelector('.approval-details')?.textContent || '';
  expect(text.replace(details, '')).not.toContain('browser_click');
  expect(text.replace(details, '')).not.toContain('e15');
});

test('a typing card shows exactly what will be typed', () => {
  const r = render(<ApprovalCard approval={{
    ...click, tool: 'browser_type', operation: 'type into', target: 'the field "Project name"',
    content: "Navneet's Portfolio {\"a_b\": 1}", always_ask: ''
  } as never} decide={async () => {}} />);
  const text = r.container.textContent || '';
  expect(text).toContain('Atlas wants to type on supplier.test');
  expect(text).toContain('Where it will type: the field "Project name"');
  expect(r.container.querySelector('pre')?.textContent).toBe("Navneet's Portfolio {\"a_b\": 1}");
  expect(r.container.querySelector('.warning')).toBeNull();
});

test('a site card asks plainly, and warns when the site came from a page', () => {
  const r = render(<ApprovalCard approval={{
    id: 's1', kind: 'browser_site', tool: 'browser_allow_site', args: { site: 'evil.test', level: 'act' },
    preview: 'Let Atlas read and act on evil.test in its browser: open pages, and click, type and choose, '
      + 'with your OK each time.\nIt covers the site\'s subdomains too. You can remove it in Settings.',
    tainted: true, grantable: false
  } as never} decide={async () => {}} />);
  const text = r.container.textContent || '';
  expect(text).toContain('Atlas wants to use a website');
  expect(text).toContain('Let Atlas read and act on evil.test in its browser');
  expect(text).toContain('Part of this came from a file or tool result, not from you');
  expect(r.queryByText('Allow for this conversation')).toBeNull();
});

test('the browser state arrives as an event', () => {
  const s = reduce(initial, { id: 1, kind: 'browser_state', session_id: null,
    data: { open: true, taken_over: false, url: 'https://lovable.dev/projects' } });
  expect(s.browser).toEqual({ open: true, taken_over: false, url: 'https://lovable.dev/projects' });
});

test('the sites list shows levels in words and removes a site', async () => {
  let sites = [{ site: 'lovable.dev', level: 'act' }, { site: 'supplier.test', level: 'read' }];
  vi.spyOn(api, 'browserSites').mockImplementation(async () => ({ sites: sites as never }));
  const remove = vi.spyOn(api, 'removeSite').mockImplementation(async (site: string) => {
    sites = sites.filter(s => s.site !== site);
    return {};
  });
  const r = render(<BrowserSites />);
  await waitFor(() => expect(r.container.textContent).toContain('lovable.dev · Read and act'));
  expect(r.container.textContent).toContain('supplier.test · Read');
  fireEvent.click(r.getByLabelText('Remove lovable.dev'));
  expect(remove).not.toHaveBeenCalled();
  fireEvent.click(r.getByRole('button', { name: 'Remove lovable.dev' }));
  await waitFor(() => expect(r.container.textContent).not.toContain('lovable.dev'));
  expect(remove).toHaveBeenCalledWith('lovable.dev');
});

test('an empty sites list says so', async () => {
  vi.spyOn(api, 'browserSites').mockResolvedValue({ sites: [] });
  const r = render(<BrowserSites />);
  await waitFor(() => expect(r.container.textContent).toContain('None yet.'));
});

class Stream extends EventTarget {
  static instances: Stream[] = [];
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  close = vi.fn();
  constructor(public url: string) {
    super();
    Stream.instances.push(this);
  }
}

test('the banner offers Take over and Close, then Hand back', async () => {
  history.replaceState(null, '', '#chat/s');
  Stream.instances = [];
  vi.stubGlobal('EventSource', Stream);
  vi.spyOn(api, 'sessions').mockResolvedValue({ sessions: [] });
  vi.spyOn(api, 'health').mockResolvedValue({});
  vi.spyOn(api, 'policy').mockResolvedValue({});
  vi.spyOn(api, 'approvals').mockResolvedValue({ live: [], jobs: [], memory: [] });
  vi.spyOn(api, 'session').mockResolvedValue({ id: 's', messages: [] });
  vi.spyOn(api, 'browserState').mockResolvedValue({ open: false, taken_over: false, url: null });
  const takeOver = vi.spyOn(api, 'takeOver').mockResolvedValue(
    { open: true, taken_over: true, url: 'https://lovable.dev/' });
  const handBack = vi.spyOn(api, 'handBack').mockResolvedValue(
    { open: true, taken_over: false, url: 'https://lovable.dev/' });
  const r = render(<App />);
  await waitFor(() => expect(api.browserState).toHaveBeenCalled());
  expect(r.container.querySelector('.browser-banner')).toBeNull();
  act(() => {
    Stream.instances[0].dispatchEvent(new MessageEvent('browser_state', { data: JSON.stringify({
      id: 1, kind: 'browser_state', session_id: null,
      data: { open: true, taken_over: false, url: 'https://lovable.dev/projects' } }) }));
  });
  const banner = () => r.container.querySelector('.browser-banner') as HTMLElement;
  expect(banner().textContent).toContain('Atlas\'s browser is open · https://lovable.dev/projects');
  fireEvent.click(r.getByText('Take over'));
  expect(takeOver).toHaveBeenCalledTimes(1);
  act(() => {
    Stream.instances[0].dispatchEvent(new MessageEvent('browser_state', { data: JSON.stringify({
      id: 2, kind: 'browser_state', session_id: null,
      data: { open: true, taken_over: true, url: 'https://lovable.dev/projects' } }) }));
  });
  expect(banner().textContent).toContain('You\'re using Atlas\'s browser. Atlas waits until you hand it back.');
  fireEvent.click(r.getByText('Hand back'));
  expect(handBack).toHaveBeenCalledTimes(1);
});

test('activity chips say Not allowed, hide element references, and name the level in words', async () => {
  const { ToolChip } = await import('./Chat');
  const denied = render(<ToolChip tool={{ call_id: 'a', tool: 'browser_open', args: { url: 'https://x.test/' },
    ok: false, output: "DENIED by policy: Atlas hasn't been allowed to use x.test in its browser." }} />);
  expect(denied.container.querySelector('.step-status')?.textContent?.trim()).toBe('not allowed');
  cleanup();
  const clicked = render(<ToolChip tool={{ call_id: 'b', tool: 'browser_click', args: { ref: 'e13' } }} />);
  expect(clicked.container.querySelector('summary')?.textContent).not.toContain('e13');
  cleanup();
  const site = render(<ToolChip tool={{ call_id: 'c', tool: 'browser_allow_site',
    args: { site: 'supplier.test', level: 'act' } }} />);
  const summary = site.container.querySelector('summary')?.textContent || '';
  expect(summary).toContain('supplier.test');
  expect(summary).toContain('Read and act');
  expect(summary).not.toContain('level: act');
});

test('a search card names DuckDuckGo and the words searched', () => {
  const r = render(<ApprovalCard approval={{ id: 'w', tool: 'web_search', args: { query: 'Zscaler acquisition' },
    reason: 'requires confirmation' } as never} decide={async () => {}} />);
  const text = r.container.textContent || '';
  expect(text).toContain('Atlas wants to search DuckDuckGo for "Zscaler acquisition".');
  expect(text).toContain('The search words are sent to DuckDuckGo.');
});

test('a human check on screen shows "Your turn" in the banner', async () => {
  history.replaceState(null, '', '#chat/s');
  Stream.instances = [];
  vi.stubGlobal('EventSource', Stream);
  vi.spyOn(api, 'sessions').mockResolvedValue({ sessions: [] });
  vi.spyOn(api, 'health').mockResolvedValue({});
  vi.spyOn(api, 'policy').mockResolvedValue({});
  vi.spyOn(api, 'approvals').mockResolvedValue({ live: [], jobs: [], memory: [] });
  vi.spyOn(api, 'session').mockResolvedValue({ id: 's', messages: [] });
  vi.spyOn(api, 'browserState').mockResolvedValue({ open: true, taken_over: false, url: 'https://www.google.com/sorry/',
    waiting_for_you: true });
  const r = render(<App />);
  await waitFor(() => expect(r.container.querySelector('.browser-banner')?.textContent)
    .toContain("Your turn: complete the check in Atlas's window. Atlas carries on by itself."));
});
