import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, render } from '@testing-library/preact';
import { ApprovalCard } from './Chat';
afterEach(cleanup);
const literal = '<img src=x onerror=window.__pwned=1> [link](https://evil.test)';
for (const kind of ['tool_propose', 'learned_call'] as const) {
  test(kind + ' leads with permissions, renders plain content and offers only one-time decisions', () => {
    const decide = vi.fn().mockResolvedValue(undefined);
    const r = render(<ApprovalCard approval={{id: 'tool', kind, tool: kind === 'tool_propose'
      ? 'tool_propose' : 'learned_spending', grantable: true, question: 'DO NOT PARSE THIS QUESTION',
      args: kind === 'tool_propose' ? {name: 'spending', code: literal, description: literal} : {period: literal},
      description: literal, code: literal,
      manifest: {hosts: [], programs: [], read_paths: ['statements'], write_paths: ['reports']},
      os_sandbox: {state: 'off', reason: 'Windows Job object; no file sandbox'}}} decide={decide} />);
    expect(r.getByRole('heading', {name: kind === 'tool_propose'
      ? 'Add a new tool: spending' : 'Use your spending tool'})).toBeTruthy();
    expect(r.getByText('What it may touch')).toBeTruthy();
    const content = r.container.textContent!;
    expect(content.indexOf('statements')).toBeLessThan(content.indexOf("Atlas's summary"));
    expect(r.queryByText('DO NOT PARSE THIS QUESTION')).toBeNull();
    expect(r.getByRole('button', {name: kind === 'tool_propose' ? 'Save this tool' : 'Allow this time'})).toBeTruthy();
    expect(r.getByRole('button', {name: kind === 'tool_propose' ? "Don't save" : "Don't allow"})).toBeTruthy();
    expect(r.queryByRole('button', {name: 'Allow for this conversation'})).toBeNull();
    expect(r.container.querySelectorAll('img, a')).toHaveLength(0);
    expect(r.container.textContent).toContain(literal);
    expect(content.indexOf("Atlas's summary")).toBeGreaterThan(content.indexOf('What it may touch'));
    expect(r.getByText(literal, {selector: '.plain-text'}).previousElementSibling?.textContent)
      .toBe("Atlas's summary (written by the model, not the permissions)");
    if (kind === 'learned_call') {
      expect(content.indexOf('Arguments')).toBeLessThan(content.indexOf('What it may touch'));
      expect(r.getByText('Tools Atlas wrote ask every time.')).toBeTruthy();
      expect(r.getByText(/Extra protection: not available/)).toBeTruthy();
      expect(content.indexOf('What it may touch')).toBeLessThan(content.indexOf('Extra protection:'));
      expect(content.indexOf('Extra protection:')).toBeLessThan(content.indexOf('Tools Atlas wrote ask every time.'));
      expect(content.indexOf('Tools Atlas wrote ask every time.')).toBeLessThan(content.indexOf("Atlas's summary"));
    } else {
      expect(r.container.querySelector('pre.tool-code')?.textContent).toBe(literal);
      expect(r.getByText(/You are the safety check/)).toBeTruthy();
      expect(content.indexOf('What it may touch')).toBeLessThan(content.indexOf('You are the safety check'));
      expect(content.indexOf('You are the safety check')).toBeLessThan(content.indexOf('Code'));
      const code = r.container.querySelector('pre.tool-code')!;
      expect(code.nextElementSibling?.textContent).toBe("Atlas's summary (written by the model, not the permissions)");
    }
  });
}
