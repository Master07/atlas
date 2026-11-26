from atlas.interfaces.events import EventBus


def test_replay_filter_bounds():
    bus = EventBus(queue_size=2)
    q, _ = bus.subscribe(session='one')
    for n in range(600):
        bus.publish('message', {'n': n}, 'one')
    assert len(bus.ring) == 500
    assert q.get_nowait()['kind'] == 'lagged'
    assert q.get_nowait()['data'] == {'n': 599}
    other, replay = bus.subscribe(598, 'one')
    assert [e['id'] for e in replay] == [599, 600]
    _, replay = bus.subscribe(598, 'two')
    assert replay == []
    bus.unsubscribe(q)
    bus.unsubscribe(other)


def test_agent_event_order_and_callback_isolation(tmp_path):
    from atlas.agent import Agent
    from atlas.agent.session import SessionStore
    from atlas.config import Settings
    from atlas.providers.base import LLMResponse, ToolCall
    from atlas.tools.base import Tool
    class Client:
        def __init__(self): self.n=0
        def chat(self, messages, tools):
            self.n += 1
            return LLMResponse(text='answer', tool_calls=[] if self.n == 2 else [ToolCall('1','echo',{'text':'x'})])
    settings = Settings(workspace=tmp_path, state_dir=tmp_path/'state')
    received=[]
    a=Agent(Client(), settings, SessionStore(settings.db_path), [Tool('echo','echo',{},'safe',lambda text:'x'*20000)], echo=lambda _:None, on_event=lambda kind,data:received.append((kind,data)))
    assert a.run('hi') == 'answer'
    assert [k for k,d in received] == ['run_started','message','tool_start','tool_end','message','done']
    assert received[2][1]['call_id'] == '1'
    assert received[3][1]['truncated'] and len(received[3][1]['output'].encode()) == 16384
    a.client=Client()
    def broken(*a): raise RuntimeError('callback')
    a.on_event=broken
    assert a.run('again') == 'answer'
