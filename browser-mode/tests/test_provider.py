import copy
import json
import sys
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from provider import parse_submission, route


def fixture():
    return {'action':'next','messages':[{'id':'12345678-1234-1234-1234-123456789012','author':{'role':'user'},'content':{'content_type':'text','parts':['가상 문장입니다.']}}], 'model':'auto'}


def raw(p): return json.dumps(p,ensure_ascii=False).encode()


def test_korean_and_mask():
    p=fixture(); s=parse_submission(raw(p)); assert s.prompt=='가상 문장입니다.'
    replacement=json.loads(s.replacement('안내 문장입니다.'))
    p['messages'][0]['content']['parts'][0]='안내 문장입니다.'
    assert replacement==p


@pytest.mark.parametrize('mutation',[
    lambda p:p.update(extra='secret'),
    lambda p:p['messages'].append(copy.deepcopy(p['messages'][0])),
    lambda p:p['messages'][0].update(metadata={'secret':'x'}),
    lambda p:p['messages'][0]['content']['parts'].append('unseen'),
    lambda p:p['messages'][0]['content'].update(content_type='image'),
    lambda p:p['messages'][0]['content']['parts'].__setitem__(0,' '),
    lambda p:p['messages'][0]['content']['parts'].__setitem__(0,'x'*8193),
    lambda p:p.update(model='arbitrary string'),
    lambda p:p.update(conversation_id='secret'),
])
def test_reject_unknown_content(mutation):
    p=fixture();mutation(p)
    with pytest.raises(ValueError):parse_submission(raw(p))


@pytest.mark.parametrize('data',[b'{"action":"next","action":"next"}',b'{"bad":NaN}',b'null',b'\xff',b'x'*65537])
def test_reject_invalid(data):
    with pytest.raises(ValueError):parse_submission(data)


@pytest.mark.parametrize('method,path,expected', [('POST','/backend-api/conversation','inspect'),('POST','/backend-api/conversation?x=1','deny'),('POST','/upload','deny'),('GET','/','read'),('GET','/?secret=1','deny'),('GET','/assets/a.js','read'),('GET','/assets/../b','deny'),('GET','/unknown','deny'),('PUT','/','deny')])
def test_routes(method,path,expected): assert route(method,path)==expected
