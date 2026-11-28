from ..providers.errors import redact_payload
"""Thread-safe bounded event fanout and replay."""
from collections import deque
import threading
import queue


#: Events sent to whoever is watching now, but never replayed: live command output would
#: otherwise push approvals and messages out of the replay buffer within a minute.
LIVE_ONLY = frozenset({'tool_output'})


class EventBus:
    def __init__(self, capacity=500, queue_size=64):
        self.ring = deque(maxlen=capacity)
        self.queue_size = max(2, queue_size)
        self.lock = threading.Lock()
        self.sequence = 0
        self.subscribers = {}
        # The newest id pushed out of the ring. Live-only ids were never in it, so
        # "the ring's first id minus one" would report lag that didn't happen.
        self.evicted_through = 0

    def publish(self, kind, data, session_id=None, replay=None):
        data = redact_payload(data)
        if replay is None:
            replay = kind not in LIVE_ONLY
        with self.lock:
            self.sequence += 1
            event = {'id': self.sequence, 'kind': kind, 'session_id': session_id, 'data': data}
            if replay:
                if len(self.ring) == self.ring.maxlen:
                    self.evicted_through = self.ring[0]['id']
                self.ring.append(event)
            for q, session in self.subscribers.items():
                if session is not None and session != session_id:
                    continue
                if q.full():
                    # One marker per overflow burst, followed by the newest event.
                    retained = []
                    while True:
                        try:
                            old = q.get_nowait()
                        except queue.Empty:
                            break
                        if old["kind"] != "lagged":
                            retained.append(old)
                    keep = retained[-(self.queue_size - 2):] if self.queue_size > 2 else []
                    dropped = retained[:len(retained) - len(keep)]
                    marker_id = dropped[-1]['id'] if dropped else event['id'] - 1
                    q.put_nowait({'id': marker_id, 'kind': 'lagged', 'session_id': session_id, 'data': {}})
                    for old in keep:
                        q.put_nowait(old)
                q.put_nowait(event)
            return event

    def subscribe(self, after=None, session=None):
        with self.lock:
            q = queue.Queue(self.queue_size)
            replay = [e for e in self.ring if (after is not None and e['id'] > after)
                      and (session is None or e['session_id'] == session)]
            if after is not None and after < self.evicted_through:
                replay.insert(0, {'id': self.evicted_through, 'kind': 'lagged', 'session_id': session, 'data': {}})
            self.subscribers[q] = session
            return q, replay

    def unsubscribe(self, q):
        with self.lock:
            self.subscribers.pop(q, None)
