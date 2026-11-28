"""P4b L3: live output reaches watchers now, but never pushes other events out of replay."""
from atlas.interfaces.events import EventBus


def test_live_output_does_not_evict_replayable_events():
    bus = EventBus()
    bus.publish('message', {'text': 'keep me'}, 's')
    for n in range(1000):
        bus.publish('tool_output', {'call_id': 'c', 'seq': n, 'text': 'x'}, 's')
    _, replay = bus.subscribe(0, 's')
    assert [e['kind'] for e in replay] == ['message']
    assert len(bus.ring) == 1


def test_live_subscribers_still_get_live_output():
    bus = EventBus(queue_size=8)
    q, _ = bus.subscribe(session='s')
    bus.publish('tool_output', {'seq': 1}, 's')
    event = q.get_nowait()
    assert event['kind'] == 'tool_output' and event['data'] == {'seq': 1}
    bus.unsubscribe(q)


def test_reconnecting_after_live_output_is_not_reported_as_lag():
    bus = EventBus(capacity=5)
    for n in range(3):
        bus.publish('message', {'n': n}, 's')
    last = None
    for n in range(50):
        last = bus.publish('tool_output', {'seq': n}, 's')['id']
    _, replay = bus.subscribe(last, 's')
    assert replay == []
    bus.publish('done', {}, 's')
    _, replay = bus.subscribe(last, 's')
    assert [e['kind'] for e in replay] == ['done']


def test_real_eviction_is_still_reported_as_lag():
    bus = EventBus(capacity=5)
    for n in range(10):
        bus.publish('message', {'n': n}, 's')
    _, replay = bus.subscribe(2, 's')
    assert replay[0]['kind'] == 'lagged'
    assert [e['data']['n'] for e in replay[1:]] == [5, 6, 7, 8, 9]
    # Live-only events in between don't change that.
    bus2 = EventBus(capacity=3)
    ids = []
    for n in range(6):
        ids.append(bus2.publish('message', {'n': n}, 's')['id'])
        bus2.publish('tool_output', {'seq': n}, 's')
    _, replay = bus2.subscribe(ids[1], 's')
    assert replay[0]['kind'] == 'lagged'
    _, replay = bus2.subscribe(ids[2], 's')
    assert [e['kind'] for e in replay] == ['message', 'message', 'message']


def test_an_explicit_replay_choice_wins():
    bus = EventBus()
    bus.publish('message', {'n': 1}, 's', replay=False)
    bus.publish('tool_output', {'n': 2}, 's', replay=True)
    assert [e['kind'] for e in bus.ring] == ['tool_output']
