import asyncio
import json
from test_web_security import client


def test_sse_resume_filter_and_disconnect(client):
    app = client.app
    app.state.bus.publish('message', {'text':'old'}, 'a')
    app.state.bus.publish('message', {'text':'other'}, 'b')
    app.state.bus.publish('done', {'reply':'new'}, 'a')
    async def drive():
        scope = {'type':'http','asgi':{'version':'3.0'},'http_version':'1.1',
                 'method':'GET','scheme':'http','path':'/api/events','raw_path':b'/api/events',
                 'query_string':b'session=a', 'headers':[(b'host',b'127.0.0.1:8765'),
                 (b'authorization',b'Bearer test-secret'),(b'last-event-id',b'1')],
                 'client':('127.0.0.1',1),'server':('127.0.0.1',8765)}
        finished = asyncio.Event()
        initial = True
        chunks=[]
        async def receive():
            nonlocal initial
            if initial:
                initial=False
                return {'type':'http.request','body':b'', 'more_body':False}
            await finished.wait()
            return {'type':'http.disconnect'}
        async def send(message):
            if message['type'] == 'http.response.start':
                assert message['status'] == 200
                assert (b'content-type', b'text/event-stream; charset=utf-8') in message['headers']
            if message['type'] == 'http.response.body':
                body=message.get('body',b'').decode()
                chunks.append(body)
                if 'event: done' in body: finished.set()
        await asyncio.wait_for(app(scope,receive,send),3)
        return ''.join(chunks)
    text=asyncio.run(drive())
    envelopes=[json.loads(line[6:]) for line in text.splitlines() if line.startswith('data: ')]
    assert [e['id'] for e in envelopes] == [3]
    assert envelopes[0]['session_id'] == 'a'
    assert not app.state.bus.subscribers


def _events_status(app, headers):
    """Open /api/events over raw ASGI and return the response status, then disconnect."""
    async def drive():
        scope = {'type': 'http', 'asgi': {'version': '3.0'}, 'http_version': '1.1',
                 'method': 'GET', 'scheme': 'http', 'path': '/api/events', 'raw_path': b'/api/events',
                 'query_string': b'', 'headers': [(b'host', b'127.0.0.1:8765'), *headers],
                 'client': ('127.0.0.1', 1), 'server': ('127.0.0.1', 8765)}
        status = {}
        started = asyncio.Event()
        async def receive():
            await started.wait()
            return {'type': 'http.disconnect'}
        async def send(message):
            if message['type'] == 'http.response.start':
                status['code'] = message['status']
                started.set()
        await asyncio.wait_for(app(scope, receive, send), 3)
        return status['code']
    return asyncio.run(drive())


def test_browser_event_stream_with_cookie_and_no_origin(client):
    # A real browser's EventSource is a same-origin GET: it sends the cookie and
    # `Sec-Fetch-Site: same-origin`, but no Origin header. It must be accepted;
    # anything that looks cross-site must not.
    assert client.post('/api/login', json={'token': 'test-secret'}).status_code == 200
    cookie = ('atlas_session=' + client.cookies.get('atlas_session')).encode()
    app = client.app
    same = (b'sec-fetch-site', b'same-origin')
    assert _events_status(app, [(b'cookie', cookie), same]) == 200
    assert _events_status(app, [(b'cookie', cookie), (b'origin', b'http://127.0.0.1:8765')]) == 200
    assert _events_status(app, [(b'cookie', cookie)]) == 403
    assert _events_status(app, [(b'cookie', cookie), (b'sec-fetch-site', b'cross-site')]) == 403
    assert _events_status(app, [(b'cookie', cookie), (b'sec-fetch-site', b'same-site')]) == 403
    assert _events_status(app, [(b'cookie', cookie), (b'sec-fetch-site', b'none')]) == 403
    assert _events_status(app, [(b'cookie', cookie), same, (b'origin', b'https://evil.example')]) == 403
    assert _events_status(app, [(b'cookie', cookie), same, (b'origin', b'null')]) == 403
    assert _events_status(app, [same]) == 401
    assert not app.state.bus.subscribers
