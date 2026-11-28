import { render, fireEvent, cleanup } from '@testing-library/preact';
import { test, expect, afterEach, vi } from 'vitest';
import { Markdown } from './Markdown';
import { ApprovalCard, ToolChip, MessageView } from './Chat';
const payload = '<img src=x onerror=alert(1)><script>bad()</script>';
afterEach(() => {
  cleanup();
  vi.useRealTimers();
});
test('Markdown rejects unsafe links and leaves HTML literal', () => {
  const {
    container
  } = render(<Markdown text={payload
    + '\n\n[a](javascript:bad) [b](data:text/html,bad) [c](vbscript:bad)'
    + ' [ok](https://example.com)\n\n**bold *nested***'} />);
  expect(container.querySelector('img,script')).toBeNull();
  expect(container.textContent).toContain(payload);
  expect(container.querySelectorAll('a').length).toBe(1);
  expect(container.querySelector('a')?.rel).toBe('noopener noreferrer');
  expect(container.querySelector('strong em')?.textContent).toBe('nested');
});
test('message, tool arguments, output, approval arguments and preview escape text', () => {
  const {
    container
  } = render(<>
    <MessageView message={{
      role: 'assistant',
      text: payload
    }} />
    <ToolChip tool={{
      call_id: 'c',
      tool: payload,
      args: {
        x: payload
      },
      output: payload,
      ok: true,
      truncated: true
    }} />
    <ApprovalCard
      approval={{
        id: 'a',
        tool: payload,
        args: {
          x: payload
        },
        preview: payload,
        question: payload,
        reason: payload
      }}
      decide={async () => {}}
    />
  </>);
  expect(container.querySelector('img,script')).toBeNull();
  expect(container.textContent).toContain(payload);
  expect(container.textContent).toContain('output truncated');
});
test('taint is advisory, grants conditional, full query highlighted', () => {
  const {
    container,
    rerender
  } = render(<ApprovalCard
    approval={{
      id: 'a',
      tainted: true,
      grantable: true,
      url_parts: {
        url: {
          scheme: 'https',
          host: 'a',
          path: '/',
          port: null,
          query: [['q', payload]]
        }
      }
    }}
    decide={async () => {}}
  />);
  expect(container.textContent).toContain('Part of this came from a file or tool result, not from you');
  expect(container.querySelector('mark')?.textContent).toContain(payload);
  expect(container.textContent).toContain('Allow for this conversation');
  rerender(<ApprovalCard
    approval={{
      id: 'a',
      tainted: false,
      grantable: false
    }}
    decide={async () => {}}
  />);
  expect(container.textContent?.toLowerCase()).not.toContain('safe');
  expect(container.querySelector('mark')).toBeNull();
  expect(container.textContent).not.toContain('Allow for this conversation');
});
test('countdown, initial focus and keyboard choices', async () => {
  vi.useFakeTimers();
  vi.setSystemTime(100000);
  const decide = vi.fn(async () => {});
  const {
    container
  } = render(<ApprovalCard
    approval={{
      id: 'a',
      created_at: 100,
      expires_at: 110
    }}
    decide={decide}
  />);
  expect(document.activeElement).toBe(container.firstElementChild);
  expect(container.textContent).toContain('10s');
  fireEvent.keyDown(container.firstElementChild!, {
    key: 'Enter',
    ctrlKey: true
  });
  expect(decide).toHaveBeenCalledWith('a', 'allow');
  cleanup();
  const deny = vi.fn(async () => {});
  const r = render(<ApprovalCard
    approval={{
      id: 'b'
    }}
    decide={deny}
  />);
  fireEvent.keyDown(r.container.firstElementChild!, {
    key: 'Escape'
  });
  expect(deny).toHaveBeenCalledWith('b', 'deny');
});
test('approval expiry disables decisions and reports resolved choice', async () => {
  vi.useFakeTimers();
  vi.setSystemTime(100000);
  const decide = vi.fn(async () => {});
  const {
    container,
    rerender
  } = render(<ApprovalCard
    approval={{
      id: 'expiry',
      created_at: 100,
      expires_at: 102
    }}
    decide={decide}
  />);
  const {
    act
  } = await import('@testing-library/preact');
  await act(async () => {
    await vi.advanceTimersByTimeAsync(2000);
  });
  expect(container.textContent).toContain('Expired');
  expect(container.querySelector('button')).toBeNull();
  rerender(<ApprovalCard
    approval={{
      id: 'expiry'
    }}
    decision="deny"
    decide={decide}
  />);
  expect(container.textContent).toContain('Decision: Not allowed');
});
test('decided approval stops its timer, dims the card and preserves the choice', async () => {
  vi.useFakeTimers();
  vi.setSystemTime(100000);
  const interval = vi.spyOn(globalThis, 'setInterval');
  const clear = vi.spyOn(globalThis, 'clearInterval');
  const r = render(<ApprovalCard
    approval={{
      id: 'stopped',
      created_at: 100,
      expires_at: 110
    }}
    decide={async () => {}}
  />);
  r.rerender(<ApprovalCard
    approval={{
      id: 'stopped',
      created_at: 100,
      expires_at: 110
    }}
    decision="allow"
    decide={async () => {}}
  />);
  expect(r.container.querySelector('.approval')?.classList.contains('resolved')).toBe(true);
  expect(r.container.querySelector('.approval-kicker')).toBeNull();
  expect(r.container.querySelector('.countdown')).toBeNull();
  expect(clear).toHaveBeenCalledWith(interval.mock.results.at(-1)!.value);
  const before = r.container.textContent;
  const {
    act
  } = await import('@testing-library/preact');
  await act(async () => {
    await vi.advanceTimersByTimeAsync(20000);
  });
  expect(r.container.textContent).toBe(before);
  expect(r.getByText('Decision: Allowed this time')).toBeTruthy();
});
test('Markdown nests indented lists once and separates ordered from bulleted lists', () => {
  const r = render(<Markdown text={'- first\n  - nested\n    - deeper\n- second\n1. numbered\n2. again'} />);
  const markdown = r.container.querySelector('.markdown')!;
  expect(markdown.querySelector('ul > li > ul > li')?.textContent).toBe('nested');
  expect(markdown.querySelector('ul ul ul')).toBeNull();
  expect(markdown.children[0].tagName).toBe('UL');
  expect(markdown.children[1].tagName).toBe('OL');
  expect(markdown.children[1].querySelectorAll('li')).toHaveLength(2);
});
