import { render, fireEvent, cleanup } from '@testing-library/preact';
import { test, expect, afterEach } from 'vitest';
import { SettingsBody } from './ReadScreens';

afterEach(cleanup);

const policy = {
  workspace: '/Users/sam/Atlas/workspace',
  workspace_display: '~/Atlas/workspace',
  mode: 'normal',
  sandbox: { mode: 'standard', wrapped: false, kind: null,
    sentence: 'Standard is set, but this computer has no sandbox Atlas can use, so programs run without a sandbox' },
  allowed_roots: ['/Users/sam/Atlas/workspace'],
  deny_paths: ['/Users/sam/.ssh', '/Users/sam/.aws', '/Users/sam/Library/Mail', '/Users/sam/.ssh2'],
  protected_paths: ['/Users/sam/Atlas/workspace/MEMORY.md'],
  groups: {
    allowed: [{ title: 'Folders Atlas may work in', count: 1, entries: [
      { path: '/Users/sam/Atlas/workspace', display: '~/Atlas/workspace', label: '' }] }],
    denied: [
      { title: 'Your keys and sign-ins', count: 2, entries: [
        { path: '/Users/sam/.ssh', display: '~/.ssh', label: '' },
        { path: '/Users/sam/.aws', display: '~/.aws', label: '' }] },
      { title: 'Mail, Messages, Calendar and Contacts', count: 1, entries: [
        { path: '/Users/sam/Library/Mail', display: '~/Library/Mail', label: '' }] },
      { title: 'Places you added', count: 1, entries: [
        { path: '/Users/sam/.ssh2', display: '~/.ssh2', label: '' }] }
    ],
    protected: [{ title: "Atlas's protected files", count: 1, entries: [
      { path: '/Users/sam/Atlas/workspace/MEMORY.md', display: '~/Atlas/workspace/MEMORY.md',
        label: 'what Atlas remembers' }] }]
  },
  shell_allowlist: [], app_allowlist: [], security_enabled: false,
  secrets: {}, provider: 'ollama', model: 'test-model', platform: 'darwin', version: '1',
  config_file: '/Users/sam/.config/atlas/config.toml'
};

test('settings opens with plain sentences naming the workspace and the sandbox truth', () => {
  const r = render(<SettingsBody policy={policy} summary={undefined} />);
  expect(r.container.textContent).toContain('Atlas works in ~/Atlas/workspace');
  expect(r.container.textContent).toContain('programs run without a sandbox');
  expect(r.container.querySelector('.settings-cards')).toBeTruthy();
});

test('long lists show a plain count and Show all opens the exact list', () => {
  const big = { ...policy, groups: { ...policy.groups, denied: [
    { title: 'Your keys and sign-ins', count: 5, entries: [1, 2, 3, 4, 5].map(i => ({
      path: `/Users/sam/.key${i}_file.txt`, display: `~/.key${i}_file.txt`, label: '' })) }] } };
  const r = render(<SettingsBody policy={big} summary={undefined} />);
  expect(r.container.textContent).toContain('Your keys and sign-ins: 5 places');
  fireEvent.click(r.getByRole('button', { name: 'Show all' }));
  expect(r.container.textContent).toContain('/Users/sam/.key1_file.txt');
  expect(r.container.textContent).toContain('~/.key1_file.txt');
});

test('budget shows the warning level and amount', () => {
  const r = render(<SettingsBody policy={policy} summary={undefined}
    budget={{ budget_usd: 50, spend_usd: 10, complete: true, warn: false, reached: false,
      warn_at: 0.8, warn_usd: 40 }} />);
  expect(r.container.textContent).toContain('$50.00 a month');
  expect(r.container.textContent).toContain('warns you at 80% ($40.00)');
});

test('raw names stay under Technical details', () => {
  const r = render(<SettingsBody policy={policy} summary={undefined} />);
  const details = [...r.container.querySelectorAll('details')].map(d => d.textContent || '');
  expect(details.join(' ')).toContain('Policy mode');
  const intro = r.container.querySelector('.settings-intro')?.textContent || '';
  expect(intro).not.toContain('shell_sandbox');
});
