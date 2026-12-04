import { render, fireEvent, cleanup } from '@testing-library/preact';
import { test, expect, afterEach } from 'vitest';
import { Home } from './Home';
import { PathText, SettingsBody, secretLabel } from './Settings';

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
  expect(intro).toContain('Atlas works in');
  expect(intro).not.toContain('shell_sandbox');
  expect(intro).not.toContain('config.toml');
});

test('Home renders the workspace path from the feed and does not rewrite it', () => {
  const r = render(<Home
    policy={{ workspace: '/Users/sam/Atlas/my_workspace.v2',
      workspace_display: '~/Atlas/my_workspace.v2' }}
    sessions={[]} runningSessions={{}} suspended={false} onFill={() => {}} onTeach={() => {}} />);
  expect(r.container.textContent).toContain('Atlas works in ~/Atlas/my_workspace.v2');
  expect(r.container.textContent).not.toContain('my workspace');
});

test('a missing sandbox sentence never claims programs are sandboxed', () => {
  const bare = { ...policy, sandbox: { mode: 'standard', wrapped: false } };
  const r = render(<SettingsBody policy={bare} summary={undefined} />);
  expect(r.container.textContent).toContain('programs run without a sandbox');
  expect(r.container.textContent).not.toContain('Programs run in a sandbox');
});

test('no monthly cap does not invent a warning amount', () => {
  const r = render(<SettingsBody policy={policy} summary={undefined}
    budget={{ budget_usd: 0, spend_usd: 0, complete: true, warn: false, reached: false,
      warn_at: 0.8, warn_usd: 0 }} />);
  expect(r.container.textContent).toContain('No monthly cap set');
  expect(r.container.textContent).not.toContain('warns you at');
});

test('protected files are counted as files and the work folders are not named twice', () => {
  const many = {
    ...policy,
    groups: {
      ...policy.groups,
      protected: [{ title: "Atlas's protected files", count: 2, entries: [
        { path: '/Users/sam/Atlas/workspace/MEMORY.md', display: '~/Atlas/workspace/MEMORY.md', label: 'what Atlas remembers' },
        { path: '/Users/sam/Atlas/workspace/USER.md', display: '~/Atlas/workspace/USER.md', label: 'what Atlas knows about you' }
      ] }]
    }
  };
  const r = render(<SettingsBody policy={many} summary={undefined} />);
  const text = r.container.textContent || '';
  expect(text).toContain("Atlas's protected files: 2 files");
  expect(text).not.toContain("Atlas's protected files: 2 places");
  expect(text).toContain('Folders it may work in');
  expect(text).not.toContain('Folders Atlas may work in');
});

const knownKeys = [
  'OPENAI_API_KEY', 'XAI_API_KEY', 'GEMINI_API_KEY', 'ANTHROPIC_API_KEY',
  'TELEGRAM_BOT_TOKEN', 'ATLAS_WEB_TOKEN'
];

test('every known key has a plain label', () => {
  const secrets = Object.fromEntries(knownKeys.map(name => [name, 'unset']));
  const r = render(<SettingsBody policy={{ ...policy, secrets }} summary={undefined} />);
  for (const name of knownKeys) {
    const label = secretLabel(name);
    expect(label.toLowerCase(), `${name} -> ${label}`).not.toContain('api');
    expect(label, `${name} -> ${label}`).not.toContain('_');
    expect(r.container.textContent).toContain(label);
  }
  expect(r.container.textContent).toContain('xAI key');
});

test('a path keeps repeated spaces and still breaks at a slash', () => {
  const value = '/work/my  file.txt';
  const r = render(<PathText value={value} />);
  const code = r.container.querySelector('code.path') as HTMLElement;
  expect(code.textContent).toBe(value);
  expect(code.textContent).toContain('my  file');
  // The spacing rule lives in the stylesheet (code.path), never inline: the cockpit's CSP forbids style
  // attributes (tests/e2e/test_safety.py). The browser test checks the computed style.
  expect(code.hasAttribute('style')).toBe(false);
  expect(code.querySelectorAll('wbr')).toHaveLength(value.split('/').length - 1);
  r.unmount();
  const tabbed = render(<PathText value={'/work/my\tfile.txt'} />);
  expect(tabbed.container.querySelector('code.path')?.textContent).toBe('/work/my\tfile.txt');
});

test('paths break only at a slash and a name with _ and . stays exact', () => {
  const value = '~/Atlas/my_file.v2.txt';
  const r = render(<PathText value={value} />);
  expect(r.container.textContent).toBe(value);
  expect(r.container.querySelectorAll('wbr')).toHaveLength(value.split('/').length - 1);
  expect(r.container.querySelector('code.path')?.textContent).toContain('my_file.v2.txt');
});

test('Settings own words have no internal names and values stay exact', () => {
  const value = '/Users/sam/my_file.v2.txt';
  const r = render(<SettingsBody policy={{ ...policy, groups: { ...policy.groups, denied: [
    { title: 'Places you added', count: 1, entries: [{ path: value, display: value, label: '' }] }
  ] } }} summary={undefined} />);
  const own = [...r.container.querySelectorAll(
    '.settings-intro p, .settings-cards h3, .settings-cards dt, .settings-cards summary, .settings-cards button'
  )].map(el => (el.textContent || '').trim()).filter(Boolean);
  expect(own.length).toBeGreaterThan(3);
  for (const line of own) expect(line, line).not.toMatch(/\b[a-z]+_[a-z0-9]+\b/);
  expect(r.container.textContent).toContain('my_file.v2.txt');
  const intro = r.container.querySelector('.settings-intro')?.textContent || '';
  expect(intro).not.toContain('config.toml');
  expect(intro).not.toContain(value);
});
