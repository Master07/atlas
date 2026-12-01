"""Bounded runner ownership; reservations precede worker creation."""
import re
import threading
import time
import uuid
from .runner import AgentBusy


class SessionManager:
    def __init__(self, store, factory, cap=4):
        self.store, self.factory, self.cap = store, factory, max(1, cap)
        self.runners = {}
        self.lock = threading.Lock()

    def validate(self, sid):
        if not re.fullmatch(r'[a-f0-9]{12}', sid):
            raise KeyError(sid)
        if not self.store.exists(sid):
            raise KeyError(sid)

    def reserve(self, sid):
        with self.lock:
            self.validate(sid)
            entry = self.runners.get(sid)
            if entry and entry['busy']:
                raise AgentBusy('session busy')
            if entry is None:
                if len(self.runners) >= self.cap:
                    idle = [(e['used'], key) for key, e in self.runners.items() if not e['busy']]
                    if not idle:
                        raise AgentBusy('all runners busy')
                    del self.runners[min(idle)[1]]
                entry = {'runner': self.factory(sid), 'busy': False, 'used': time.monotonic()}
                self.runners[sid] = entry
            entry['busy'] = True
            # A fresh stop signal for this run, in place before its thread starts, so a
            # Stop can never reach the run after it (or be lost before it begins).
            entry['stop'] = threading.Event()
            agent = getattr(entry['runner'], 'agent', None)
            if agent is not None:
                agent.stop_event = entry['stop']
                agent.stop_reason = None  # a reason from an earlier run (a suspension) mustn't label this one
            return entry['runner']

    def stop(self, sid):
        """Ask the session's current run to stop. False when nothing is running."""
        with self.lock:
            self.validate(sid)
            entry = self.runners.get(sid)
            if not entry or not entry['busy']:
                return False
            entry['stop'].set()
            return True

    def release(self, sid):
        with self.lock:
            self.runners[sid].update(busy=False, used=time.monotonic())

    def delete(self, sid):
        with self.lock:
            self.validate(sid)
            if sid in self.runners and self.runners[sid]['busy']:
                raise AgentBusy('session busy')
            self.runners.pop(sid, None)
            self.store.delete(sid)

    def start(self, sid, text, execute):
        runner = self.reserve(sid)
        run_id = uuid.uuid4().hex
        def work():
            try:
                execute(runner, sid, text)
            finally:
                self.release(sid)
        threading.Thread(target=work, daemon=True).start()
        return run_id
