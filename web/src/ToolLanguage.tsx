import type { Data } from './types';
export function words(value: string) {
  return value.replaceAll('_', ' ').replaceAll('-', ' ');
}
export function capital(value: string) { return value.charAt(0).toUpperCase() + value.slice(1); }
export function toolName(value = '') {
  if (value.startsWith('learned_')) return capital(words(value.slice(8))) + ' tool';
  const labels: Record<string, string> = {tool_propose: 'Saving a new tool', fs_write: 'Saving a file',
    fs_read: 'Reading a file', fs_list: 'Listing a folder', shell_run: 'Running a program',
    web_fetch: 'Contacting a website', browser_open: 'Opening a website', browser_read: 'Reading a website',
    browser_click: 'Clicking on a website', browser_type: 'Typing on a website',
    browser_select: 'Choosing on a website', browser_screenshot: 'Saving a picture of a website',
    browser_allow_site: 'Asking to use a website', privacy_settings_open: 'Opening privacy settings',
    screen_capture: 'Taking a screenshot', peekaboo_screenshot: 'Taking a screenshot',
    fs_search: 'Searching for files', fs_mkdir: 'Making a folder', fs_move: 'Moving a file',
    fs_delete: 'Moving a file to the Trash', web_search: 'Searching the web', skill_propose: 'Saving a routine',
    skill_forget: 'Forgetting a routine', skill_use: 'Using a routine', task_propose: 'Suggesting a background task'};
  return labels[value] || capital(words(value)) || 'Review a proposal';
}
export function toolTitle(value: string) { return capital(words(value.replace(/^learned_/, ''))) + ' tool'; }
export function englishValue(value: unknown): string {
  if (value == null) return 'Not supplied';
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (Array.isArray(value)) return value.length ? value.map(englishValue).join(', ') : 'None';
  if (typeof value === 'object') return Object.entries(value).map(([key, v]) =>
    `${capital(words(key))}: ${englishValue(v)}`).join('\n');
  return String(value);
}
export function Inputs({args, descriptions = {}}: {args?: Data; descriptions?: Record<string, string>}) {
  return <div class="tool-inputs">{Object.keys(args || {}).length ? Object.entries(args || {}).map(([key, v]) =>
    <div><p class="plain-text">{capital(words(key))}: {englishValue(v)}</p>
      {descriptions[key] && <p class="muted plain-text">{descriptions[key]}</p>}</div>) : <p>No inputs</p>}</div>;
}
export function ActivityLine({tool, pending, ok}: {tool?: string; pending?: boolean; ok?: boolean}) {
  return <>{toolName(tool)} · {pending ? 'waiting for your OK' : ok === undefined
    ? 'in progress' : ok ? 'complete' : 'could not finish'}</>;
}
export function toolError(value: string) {
  // Translate only Atlas's own internal names. Never reword other text: it can carry the user's
  // values (file names, variables, URLs), and changing those would misreport what happened.
  return value.replace(/\blearned_([a-z0-9_]+)\b/gi, (_, name: string) => 'your ' + words(name) + ' tool')
    .replace(/\btool_propose\b/g, 'saving a new tool');
}
export function savedDate(value?: string) {
  const date = new Date(value || '');
  if (Number.isNaN(date.getTime())) return 'date not available';
  return 'saved ' + new Intl.DateTimeFormat(undefined, {
    day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false
  }).format(date);
}
