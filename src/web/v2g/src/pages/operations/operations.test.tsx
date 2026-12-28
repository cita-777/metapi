import { taskSnapshot } from '../../../../test-utils/taskEvents';
import { act, create } from 'react-test-renderer';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api, ApiError } from '../../../../api';
import { clearAuthSession, persistAuthSession } from '../../../../authSession';
import { useOperationsAction } from './useOperations';
const invalidated=vi.hoisted(()=>vi.fn());
vi.mock('@/app/domainResources',()=>({invalidateDomains:invalidated,useDomainResource:vi.fn()}));
let root:ReturnType<typeof create>|undefined;let action:ReturnType<typeof useOperationsAction>;
function Harness(){action=useOperationsAction();return null;}
beforeEach(()=>{vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT',true);vi.stubGlobal('document',{visibilityState:'visible'});const values=new Map<string,string>();vi.stubGlobal('localStorage',{getItem:(key:string)=>values.get(key)??null,setItem:(key:string,value:string)=>values.set(key,value),removeItem:(key:string)=>values.delete(key)});persistAuthSession(undefined,'admin-a');invalidated.mockClear();});
afterEach(async()=>{await act(async()=>{root?.unmount();});root=undefined;clearAuthSession();vi.restoreAllMocks();vi.unstubAllGlobals();});

describe('operations action lifecycle',()=>{
  it('preserves non-2xx structured partial imports and invalidates affected domains',async()=>{
    await act(async()=>{root=create(<Harness/>);});
    const partial={success:false,outcome:'partial',committedSections:['accounts'],message:'accounts committed; preferences failed'};
    const returned:{value?:unknown}={};
    await act(async()=>{returned.value=await action.run(async()=>{throw new ApiError(500,'partial',partial);},['accounts','settings']);});
    expect(returned.value).toBe(partial);expect(action.error).toBe('partial');expect(action.notice).toBe('');expect(invalidated).toHaveBeenCalledWith(['accounts','settings'],expect.any(Object));
  });
  it('waits for announcement taskId and reports failed items from successful task termination',async()=>{
    vi.spyOn(api,'watchTask').mockResolvedValue(taskSnapshot('sync-task', { result: { failed: 2 } }));await act(async()=>{root=create(<Harness/>);});
    await act(async()=>{await action.run(async()=>({success:true,queued:true,taskId:'sync-task'}),['announcements'],'synced');});
    expect(invalidated).toHaveBeenCalledOnce();expect(api.watchTask).toHaveBeenCalledWith('sync-task',expect.objectContaining({signal:expect.any(AbortSignal)}));expect(action.error).toContain('2');expect(action.notice).not.toBe('synced');
  });
  it('keeps HTTP 200 business failures visible',async()=>{
    await act(async()=>{root=create(<Harness/>);});await act(async()=>{await action.run(async()=>({success:false,message:'check-in failed'}),['checkin']);});expect(action.error).toBe('check-in failed');expect(action.notice).toBe('');
  });
  it('ignores stale mutations after replacing the admin identity',async()=>{
    const deferred:{resolve?:(value:unknown)=>void}={};const pending=new Promise<unknown>((resolve)=>{deferred.resolve=resolve;});await act(async()=>{root=create(<Harness/>);});
    const running:{promise?:Promise<unknown>}={};await act(async()=>{running.promise=action.run(()=>pending,['settings']);});persistAuthSession(undefined,'admin-b');
    await act(async()=>{deferred.resolve?.({success:true,message:'old result'});await running.promise;});expect(action.notice).toBe('');expect(invalidated).not.toHaveBeenCalled();
  });
  it('aborts an in-flight action on unmount',async()=>{
    const captured:{signal?:AbortSignal}={};await act(async()=>{root=create(<Harness/>);});await act(async()=>{void action.run((options)=>{captured.signal=options.signal ?? undefined;return new Promise(()=>{});});});await act(async()=>{root?.unmount();root=undefined;});expect(captured.signal?.aborted).toBe(true);
  });
});
