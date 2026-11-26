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

import {vi} from 'vitest';
import {waitFor} from '@testing-library/preact';
import {Skills} from './Skills';
import {api} from './api';
afterEach(()=>vi.restoreAllMocks());
test('skill metadata including validation errors stays literal',async()=>{
 vi.spyOn(api,'skills').mockResolvedValue({skills:[{name:payload,description:payload,version:1,enabled:false,available:false,reason:payload,triggers:[payload],allowed_tools:[payload],error:payload}]});
 const r=render(<Skills teach={()=>{}}/>);await waitFor(()=>expect(r.getAllByText(payload).length).toBeGreaterThan(2));expect(r.container.querySelector('img,script')).toBeNull();
});
test('stale approval reason is shown inline',async()=>{
 const {ApiError}=await import('./api');const r=render(<Approvals queues={{live:[],jobs:[{id:'stale',preview:payload}],memory:[]}} decide={async()=>{throw new ApiError(409,'The proposal changed. Review it again.')}}/>);
 fireEvent.click(r.getByRole('tab',{name:/Jobs/}));fireEvent.click(r.getByRole('button',{name:'Allow'}));await waitFor(()=>expect(r.getByRole('alert').textContent).toContain('The proposal changed. Review it again.'));
});
