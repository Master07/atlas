import {render,cleanup,fireEvent} from '@testing-library/preact';
import {test,expect,afterEach} from 'vitest';
import {History,Approvals} from './Queues';
const payload='<img src=x onerror=bad()><script>bad()</script>';
afterEach(cleanup);
test('session title and queued preview are literal; memory has no session grant',()=>{
 const a={id:'x',tool:payload,preview:payload,args:{text:payload},grantable:true};
 const {container,getByRole}=render(<><History sessions={[{id:'s',title:payload,updated:1,message_count:2}]} remove={async()=>{}}/><Approvals queues={{live:[],jobs:[],memory:[a]}} decide={async()=>{}}/></>);
 fireEvent.click(getByRole('tab',{name:/Memory/}));expect(container.querySelector('img,script')).toBeNull();expect(container.textContent).toContain(payload);expect(container.textContent).not.toContain('Allow for this session');expect(getByRole('button',{name:'Allow'})).toBeTruthy();
});

import {SkillBody} from './Skills';
test('skill body and dry run fields are escaped',()=>{
 const {container}=render(<SkillBody body={payload} steps={[{tool:payload,args:{x:payload},verdict:'ask',reason:payload}]}/>);
 expect(container.querySelector('img,script')).toBeNull();expect(container.textContent).toContain(payload);expect(container.textContent).toContain('Dry run: nothing was executed');
});

import {MemoryBody,AuditTable,SettingsBody} from './ReadScreens';
test('memory, audit fields, settings and argument shapes stay text',()=>{
 const {container}=render(<><MemoryBody memory={{text:payload,size:123,proposal_pending:true}}/><AuditTable records={[{ts:1,session_id:payload,surface:payload,tool:payload,verdict:payload,approval:payload,error:payload,args:{x:payload}}]}/><SettingsBody policy={{mode:payload,secrets:{web_token:payload}}} summary={{summary:{x:payload},no_results:false}}/></>);
 expect(container.querySelector('img,script')).toBeNull();expect(container.textContent).toContain(payload);
});
