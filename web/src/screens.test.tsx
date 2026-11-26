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
