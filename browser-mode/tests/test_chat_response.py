"""The proxy may keep final answer text but must pass every upstream byte through."""
import json
from types import SimpleNamespace

import pytest

from response_text import ChatGPTReply
from test_audit_console import ADMIN, registered
from test_proxy import addon, flow


def message(text, **fields):
    return dict({'author':{'role':'assistant'}, 'recipient':'all', 'channel':'final',
                 'content':{'content_type':'text', 'parts':[text]}}, **fields)


def frame(obj):
    return ('event: delta\r\ndata: '+json.dumps(obj, ensure_ascii=False)+'\r\n\r\n').encode()


DONE = b'data: [DONE]\r\n\r\n'


def test_final_answer_survives_interleaved_channels_and_implicit_patch():
    reply = ChatGPTReply()
    other = {'author':{'role':'assistant'}, 'content':{'content_type':'thoughts'}}
    body = (frame({'o':'add','p':'','c':0,'v':{'message':message('질문', author={'role':'user'})}})
            + frame({'c':1,'v':{'message':other}})
            + frame({'c':2,'v':{'message':message('', status='in_progress')}})
            + frame({'o':'patch','c':1,'v':[{'p':'/message/metadata/flag','o':'replace','v':True}]})
            + frame({'type':'message_marker'})
            + frame({'c':2,'v':[{'p':'/message/content/parts/0','o':'append','v':'최종'}]})
            + frame({'v':[{'p':'/message/content/parts/0','o':'append','v':' 답변'}]})
            + frame({'o':'add','c':3,'v':{'message':other}})
            + frame({'o':'patch','v':[{'p':'/message/content/parts/0','o':'append','v':'저장 금지'}]})
            + frame({'c':2,'v':[{'p':'/message/status','o':'replace','v':'finished_successfully'},
                                  {'p':'/message/end_turn','o':'replace','v':True}]})
            + frame({'c':3,'v':[{'p':'/message/status','o':'replace','v':'finished_successfully'}]})
            + frame({'type':'message_stream_complete'}) + DONE)
    for i in range(0, len(body), 7):
        reply.feed(body[i:i+7])
    assert reply.text() == '최종 답변'


def test_split_deltas_snapshots_and_completion():
    reply = ChatGPTReply()
    body = (b': keep-alive\r\n\r\n' + frame({'message':message('숨김', channel='analysis')})
            + frame({'o':'add','p':'','c':0,'v':{'message':message('', status='in_progress')}})
            + frame({'p':'/message/content/parts/0','o':'append','v':'첫줄'})
            + frame({'v':'\n다음줄'})
            + frame({'o':'patch','p':'','v':[
                {'p':'/message/content/parts/1','o':'add','v':'입니다.'},
                {'p':'/message/status','o':'replace','v':'finished_successfully'},
                {'p':'/message/end_turn','o':'replace','v':True}]})
            + frame({'type':'message_marker','title':'제외'}))
    for byte in body:
        reply.feed(bytes([byte]))
    assert reply.text() == '첫줄\n다음줄입니다.'
    reply.feed(DONE)
    assert reply.text() == '첫줄\n다음줄입니다.'


@pytest.mark.parametrize('fields', [
    {'author':{'role':'user'}}, {'author':{'role':'tool'}}, {'recipient':'python'},
    {'metadata':{'is_visually_hidden_from_conversation':True}},
    {'channel':'analysis'}, {'channel':'commentary'}, {'end_turn':False},
    {'content':{'content_type':'reasoning_recap','parts':['제외']}}, {'status':'interrupted'}
])
def test_only_visible_final_assistant_text(fields):
    reply = ChatGPTReply()
    reply.feed(frame({'message':message('미표시', **fields)}) +
               frame({'p':'/message/content/parts/0','o':'append','v':'추가'}) + DONE)
    assert reply.text() is None


@pytest.mark.parametrize('ending,aborted,save', [
    (DONE, False, True), (DONE, True, True), (b'', True, False), (b'', False, False),
    (b'data: {bad}\n\n'+DONE, False, False), (frame({'error':'failed'})+DONE, False, False)
])
def test_only_complete_streams_saved(addon, registered, ending, aborted, save):
    store, _, auth = registered
    rid = store.begin('가상 질문', [])
    store.finish(rid, dict(action='ALLOW', reason_code='admin_approved'), '가상 질문', [])
    f = flow()
    f.metadata['n2sf_browser_event'] = dict(stage='conversation', request_id=rid, destination='chatgpt.com',
                                            action='ALLOW', reason_code='pilot_allow_authorized')
    f.response = SimpleNamespace(headers={'content-type':'text/event-stream'}, status_code=200, stream=False)
    addon.responseheaders(f)
    body = frame({'message':message('첫')}) + frame({'message':message('최종 답변')}) + ending
    stream = f.response.stream
    assert stream(body[:41]) + stream(body[41:]) + stream(b'') == body
    (addon.error if aborted else addon.response)(f)
    saved = store.reveal(rid, ADMIN, '전송 결과 확인', auth, response=True)
    assert saved == ({'request_id':rid, 'text':'최종 답변'} if save else None)
    assert stream.reply is None
    assert '최종 답변' not in (addon.state/'proxy-events.jsonl').read_text()


def test_json_requires_completed_message():
    complete = message('답변', status='finished_successfully')
    assert ChatGPTReply.from_json(json.dumps({'message':complete}).encode()) == '답변'
    for item in ({'message':message('진행 중')}, {'error':'오류', 'message':complete}, {'mapping':complete}):
        assert ChatGPTReply.from_json(json.dumps(item).encode()) is None
