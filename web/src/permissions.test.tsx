import { afterEach, expect, test, vi } from 'vitest';
import { cleanup, render } from '@testing-library/preact';
import { ApprovalCard } from './Chat';
import { toolName } from './ToolLanguage';
afterEach(cleanup);
test('the settings and screenshot tools have plain names', () => {
  expect(toolName('privacy_settings_open')).toBe('Opening privacy settings');
  expect(toolName('screen_capture')).toBe('Taking a screenshot');
});
test('the settings approval says what opens and that nothing changes by itself', () => {
  const r = render(<ApprovalCard approval={{id: 'a', tool: 'privacy_settings_open', grantable: true,
    args: {section: 'accessibility'}, reason: 'requires confirmation'}} decide={vi.fn()} />);
  expect(r.getByRole('heading', {name: 'Atlas needs your approval to open privacy settings.'})).toBeTruthy();
  expect(r.getByText('System Settings opens at Privacy & Security → Accessibility. Nothing changes unless you '
    + 'switch something on or off yourself.')).toBeTruthy();
});
test('the screenshot approval says the text on screen goes to the model', () => {
  const r = render(<ApprovalCard approval={{id: 'b', tool: 'screen_capture', grantable: true,
    args: {path: '/w/my_file.png'}, reason: 'requires confirmation'}} decide={vi.fn()} />);
  expect(r.getByRole('heading', {name: 'Atlas needs your approval to take a screenshot.'})).toBeTruthy();
  expect(r.getByText(/reads the text on it, which is sent to the AI model/)).toBeTruthy();
  // The user's value stays verbatim.
  expect(r.container.textContent).toContain('/w/my_file.png');
});
test('the old screenshot name gets the same plain wording', () => {
  expect(toolName('peekaboo_screenshot')).toBe('Taking a screenshot');
  const r = render(<ApprovalCard approval={{id: 'c', tool: 'peekaboo_screenshot', grantable: true,
    args: {path: '/w/shot.png'}, reason: 'requires confirmation'}} decide={vi.fn()} />);
  expect(r.getByRole('heading', {name: 'Atlas needs your approval to take a screenshot.'})).toBeTruthy();
  expect(r.getByText(/reads the text on it, which is sent to the AI model/)).toBeTruthy();
});
