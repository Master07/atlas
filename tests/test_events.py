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
