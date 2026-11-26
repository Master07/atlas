import type {ComponentChildren} from 'preact';
// A text parser: HTML is never interpreted. Only these delimiters create elements.
function inline(s:string):ComponentChildren[] {
 const out:ComponentChildren[]=[];let i=0;
 while(i<s.length){
  if(s[i]==='`'){const end=s.indexOf('`',i+1);if(end>i){out.push(<code>{s.slice(i+1,end)}</code>);i=end+1;continue}}
  if(s[i]==='['){const m=s.slice(i).match(/^\[([^\]]+)\]\(([^\s)]+)\)/);if(m){if(/^https?:\/\//i.test(m[2]))out.push(<a href={m[2]} rel="noopener noreferrer" target="_blank">{m[1]}</a>);else out.push(m[0]);i+=m[0].length;continue}}
  const double=s.startsWith('**',i),single=s[i]==='*';
  if(double||single){const delimiter=double?'**':'*';let end=s.indexOf(delimiter,i+delimiter.length);if(double&&s.slice(end,end+3)==='***')end++;if(end>i){const body=inline(s.slice(i+delimiter.length,end));out.push(double?<strong>{body}</strong>:<em>{body}</em>);i=end+delimiter.length;continue}}
  let end=i+1;while(end<s.length&&!['`','[','*'].includes(s[end]))end++;out.push(s.slice(i,end));i=end;
 }
 return out;
}
export function Markdown({text}:{text:string}){
 const lines=text.replace(/\r\n/g,'\n').split('\n'),out:ComponentChildren[]=[];
 for(let i=0;i<lines.length;){const line=lines[i];if(line.startsWith('```')){const code:string[]=[];i++;while(i<lines.length&&!lines[i].startsWith('```'))code.push(lines[i++]);i++;out.push(<pre><code>{code.join('\n')}</code></pre>);continue}
 const heading=line.match(/^(#{1,6})\s+(.*)/);if(heading){const content=inline(heading[2]);out.push(heading[1].length===1?<h2>{content}</h2>:heading[1].length===2?<h3>{content}</h3>:<h4>{content}</h4>);i++;continue}
 if(/^\s*([-*]|\d+\.)\s+/.test(line)){const ordered=/^\s*\d/.test(line),items:ComponentChildren[]=[];while(i<lines.length&&/^\s*([-*]|\d+\.)\s+/.test(lines[i]))items.push(<li>{inline(lines[i++].replace(/^\s*([-*]|\d+\.)\s+/,''))}</li>);out.push(ordered?<ol>{items}</ol>:<ul>{items}</ul>);continue}
 if(!line.trim()){i++;continue}const paragraph=[lines[i++]];while(i<lines.length&&lines[i].trim()&&!/^(#|```|[-*] |\d+\. )/.test(lines[i]))paragraph.push(lines[i++]);out.push(<p>{inline(paragraph.join('\n'))}</p>);
 }
 return <div class="markdown">{out}</div>;
}
