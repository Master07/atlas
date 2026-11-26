"""Exercise the fake server's arrival/release gate without binding a socket."""
import io
import json
import threading
from test_temperature import _TemperatureGatedServer

def test_both_first_requests_wait_for_release(monkeypatch):
    import http.server
    class Server:
        def __init__(self, addr, handler):
            self.handler = handler
        def serve_forever(self): pass
        def shutdown(self): pass
    monkeypatch.setattr(http.server, 'HTTPServer', Server)
    monkeypatch.setattr(http.server, 'ThreadingHTTPServer', Server)
    server = _TemperatureGatedServer()
    assert len(server.first_arrived) == len(server.release_first) == 2
    handlers = []
    for _ in range(2):
        handler = object.__new__(server.server.handler)
        body = json.dumps({'temperature':.7}).encode()
        handler.headers = {'Content-Length': str(len(body))}
        handler.rfile, handler.wfile = io.BytesIO(body), io.BytesIO()
        handler.send_response = lambda *a: None
        handler.send_header = lambda *a: None
        handler.end_headers = lambda: None
        handlers.append(handler)
    threads = [threading.Thread(target=h.do_POST) for h in handlers]
    try:
        for thread in threads: thread.start()
        assert all(event.wait(2) for event in server.first_arrived)
        assert all(h.wfile.getvalue() == b'' for h in handlers)
        for event in server.release_first: event.set()
        for thread in threads: thread.join(2)
        assert all(not thread.is_alive() for thread in threads)
        assert all(h.wfile.getvalue() for h in handlers)
    finally:
        for event in server.release_first: event.set()
        server.stop()
