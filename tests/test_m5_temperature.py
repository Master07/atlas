import json
import httpx
import pytest
from atlas.providers.errors import ModelError, reset_temperature_memory
from atlas.providers.openai_compat import OpenAICompatClient
from atlas.providers.anthropic import AnthropicClient

BODIES = [
{'message':'temperature must be between 0 and 2', 'param':'temperature', 'code':'invalid_value'},
{'message':'Unsupported top_p; temperature is 0.7', 'param':'top_p', 'code':'unsupported_parameter'},
]
@pytest.mark.parametrize('factory', [OpenAICompatClient, AnthropicClient])
@pytest.mark.parametrize('body', BODIES)
def test_unrelated_400_keeps_temperature(factory, body):
    reset_temperature_memory()
    requests = []
    def handler(request):
        requests.append(json.loads(request.content))
        return httpx.Response(400, json={'error':body})
    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        client = factory(model='demo', base_url='http://fake.invalid', api_key='fake', temperature=.7, client=http)
        for _ in range(2):
            with pytest.raises(ModelError): client.chat([{'role':'user','content':'hi'}], [])
        assert len(requests) == 2
        assert all(r['temperature'] == .7 for r in requests)

@pytest.mark.parametrize('factory', [OpenAICompatClient, AnthropicClient])
def test_structured_only_signal_retries(factory):
    """Positive control that passes on old code; the negative tests establish M5."""
    reset_temperature_memory()
    requests = []
    def handler(request):
        requests.append(json.loads(request.content))
        if len(requests) == 1:
            return httpx.Response(400, json={'error':{'message':'Please adjust the request.', 'param':'temperature','code':'unsupported_value'}})
        return httpx.Response(200, json={'choices':[{'message':{'content':'ok'}}], 'content':[{'type':'text','text':'ok'}]})
    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        client = factory(model='demo',base_url='http://fake.invalid',api_key='fake',temperature=.7,client=http)
        assert client.chat([{'role':'user','content':'hi'}], []).text == 'ok'
        assert len(requests) == 2
        assert 'temperature' in requests[0] and 'temperature' not in requests[1]
