import type { ComponentChildren } from 'preact';

// Searches only move forward. Failed delimiter searches are cached as well.
function inline(s: string, depth = 0): ComponentChildren[] {
  const out: ComponentChildren[] = [];
  const next = new Map<string, number>();
  function find(delimiter: string, from: number) {
    const cached = next.get(delimiter);
    if (cached === -1 || cached !== undefined && cached >= from) {
      return cached;
    }
    const end = s.indexOf(delimiter, from);
    next.set(delimiter, end);
    return end;
  }
  let i = 0;
  let plain = 0;
  function emit(node: ComponentChildren, end: number) {
    if (plain < i) {
      out.push(s.slice(plain, i));
    }
    out.push(node);
    i = end;
    plain = end;
  }
  while (i < s.length) {
    if (s[i] === '[') {
      const close = find(']', i + 1);
      if (close > i + 1 && s[close + 1] === '(') {
        const end = find(')', close + 2);
        if (end > close + 2) {
          // The candidate is consumed even for an unsupported URL scheme.
          const url = s.slice(close + 2, end);
          if (!/\s/.test(url)) {
            const label = s.slice(i + 1, close);
            emit(/^https?:\/\//i.test(url) ? <a
              href={url}
              rel="noopener noreferrer"
              target="_blank"
            >
              {label}
            </a> : s.slice(i, end + 1), end + 1);
            continue;
          }
          // Consume malformed URLs too: retrying their nested '[' characters
          // would scan the same suffix for whitespace at every position.
          i = end + 1;
          continue;
        }
      }
    }
    if (s[i] === '`' || s[i] === '*') {
      const char = s[i];
      let run = i + 1;
      while (s[run] === char) run++;
      const count = run - i;
      if (count > (char === '*' ? 2 : 1)) {
        i = run;
        continue;
      }
      const delimiter = s.slice(i, run);
      let end = find(delimiter, run);
      if (delimiter === '**' && end >= 0 && s.startsWith('***', end)) {
        end++;
      }
      if (end > run && (char === '`' || depth < 2)) {
        const body = s.slice(run, end);
        emit(char === '`' ? <code>
          {body}
        </code> : count === 2 ? <strong>
          {inline(body, depth + 1)}
        </strong> : <em>
          {inline(body, depth + 1)}
        </em>, end + delimiter.length);
        continue;
      }
      i = run;
      continue;
    }
    i++;
  }
  if (plain < s.length) {
    out.push(s.slice(plain));
  }
  return out;
}

// Count UTF-8 bytes without allocating a copy of an arbitrarily large input.
function markdownEnd(text: string) {
  let bytes = 0;
  let end = 0;
  for (const char of text) {
    const code = char.codePointAt(0)!;
    bytes += code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4;
    if (bytes > 200 * 1024) {
      break;
    }
    end += char.length;
  }
  return end;
}
function listLine(line: string) {
  const match = /^( *)([-*]|\d+\.)\s+(.*)$/.exec(line);
  return match && {
    indent: match[1].length,
    ordered: /\d/.test(match[2]),
    body: match[3]
  };
}
function list(lines: string[], start: number, nested = false): {
  node: ComponentChildren;
  end: number;
} {
  const first = listLine(lines[start])!;
  const items: ComponentChildren[] = [];
  let i = start;
  while (i < lines.length) {
    const current = listLine(lines[i]);
    if (!current || current.indent < first.indent || current.ordered !== first.ordered) {
      break;
    }
    const body: ComponentChildren[] = inline(current.body);
    i++;
    if (!nested) {
      while (i < lines.length) {
        const child = listLine(lines[i]);
        if (!child || child.indent < first.indent + 2) {
          break;
        }
        const result = list(lines, i, true);
        body.push(result.node);
        i = result.end;
      }
    }
    items.push(<li>
      {body}
    </li>);
  }
  return {
    node: first.ordered ? <ol>
      {items}
    </ol> : <ul>
      {items}
    </ul>,
    end: i
  };
}
export function Markdown({
  text
}: {
  text: string;
}) {
  const end = markdownEnd(text);
  const tail = text.slice(end);
  text = text.slice(0, end);
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  const out: ComponentChildren[] = [];
  for (let i = 0; i < lines.length;) {
    const line = lines[i];
    if (line.startsWith('```')) {
      const code: string[] = [];
      i++;
      while (i < lines.length && !lines[i].startsWith('```')) code.push(lines[i++]);
      i++;
      out.push(<pre>
        <code>
          {code.join('\n')}
        </code>
      </pre>);
      continue;
    }
    const heading = line.match(/^(#{1,6})\s+(.*)/);
    if (heading) {
      const content = inline(heading[2]);
      out.push(heading[1].length === 1 ? <h2>
        {content}
      </h2> : heading[1].length === 2 ? <h3>
        {content}
      </h3> : <h4>
        {content}
      </h4>);
      i++;
      continue;
    }
    if (listLine(line)) {
      const result = list(lines, i);
      out.push(result.node);
      i = result.end;
      continue;
    }
    if (!line.trim()) {
      i++;
      continue;
    }
    const paragraph = [lines[i++]];
    while (i < lines.length && lines[i].trim() && !/^(#|```|[-*] |\d+\. )/.test(lines[i])) paragraph.push(lines[i++]);
    out.push(<p>
      {inline(paragraph.join('\n'))}
    </p>);
  }
  return <div class="markdown">
    {out}
    {tail && <>
      <p>Long text shown as plain text</p>
      <pre>
        {tail}
      </pre>
    </>}
  </div>;
}
