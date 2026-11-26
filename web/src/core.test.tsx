import {expect,test,vi,afterEach} from 'vitest';
import {consumeFragment,api} from './api';
import {initial,reduce} from './store';
afterEach(()=>vi.restoreAllMocks());
test('fragment is removed before login and never persisted',async()=>{
 history.replaceState(null,'','/#token=private');
 const spy=vi.spyOn(api,'login').mockImplementation(async()=>{expect(location.hash).toBe('');return {}});
 const local=vi.spyOn(Storage.prototype,'setItem');await consumeFragment();expect(spy).toHaveBeenCalledWith('private');expect(local).not.toHaveBeenCalled();
});
test('ordered events pair tools, resolve approvals and reload on lag',()=>{
 const event=(id:number,kind:string,data={})=>({id,kind,data,session_id:'s'});
 let s=reduce(initial,event(1,'tool_start',{call_id:'c',tool:'read',args:{}}));
 expect(reduce(s,event(1,'tool_start'))).toBe(s);
 s=reduce(s,event(2,'tool_end',{call_id:'c',ok:true,output:'done'}));expect(s.tools.s[0].output).toBe('done');
 s=reduce(s,event(3,'approval',{id:'a'}));s=reduce(s,event(4,'approval_resolved',{id:'a',decision:'deny'}));expect(s.approvals).toEqual([]);expect(s.decisions.a).toBe('deny');expect(reduce(s,event(0,'lagged')).reload).toBe(s.reload+1);
});
