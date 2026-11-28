"""Deterministic provider protocol; unexpected model turns fail loudly."""
from collections import deque
from threading import Event, Lock

from atlas.providers.base import LLMResponse, ToolCall


class ScriptedModel:
    def __init__(self):
        self.turns = deque()
        self.lock = Lock()
        self.gates = []
        self.messages = []

    def script(self, *turns):
        """Turns are final strings, ToolCalls, lists of calls, blocking Events, or functions of the messages."""
        with self.lock:
            self.turns.extend(turns)
            self.gates.extend(t for t in turns if isinstance(t, Event))

    def chat(self, messages, tools):
        self.messages = list(messages)
        with self.lock:
            assert self.turns, 'Unexpected model request: script exhausted'
            turn = self.turns.popleft()
        if isinstance(turn, Event):
            assert turn.wait(20), 'Scripted model gate timed out'
            return self.chat(messages, tools)
        if callable(turn) and not isinstance(turn, ToolCall):
            turn = turn(messages)  # a turn that depends on what Atlas saw (e.g. an element reference)
        if isinstance(turn, BaseException):
            raise turn
        if isinstance(turn, str):
            return LLMResponse(text=turn)
        return LLMResponse(text=None, tool_calls=turn if isinstance(turn, list) else [turn])

    def release(self):
        for gate in self.gates:
            gate.set()


def call(name, /, **args):
    import uuid
    return ToolCall(uuid.uuid4().hex, name, args)
