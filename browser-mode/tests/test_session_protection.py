"""Local browser protection tests. Never launch Chrome, trust a CA or contact a website."""
import asyncio
from contextlib import closing
from io import BytesIO
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE))
from integration_dashboard import install_dashboard
from live_pilot import install_live_pilot
from protection_gateway import CONNECT, PROBE, START, ProtectionGateway, receive
from session_guard import (ALERT_SECONDS, GUARD_ID, LEASE_SECONDS,
                           SessionGuard, active_lease, read_incidents)
from test_proxy import addon, flow
from test_track_b_integration import NEW, OP, setup
from ui_preflight import install_ui_preflight
from windows.session_host import check_origin, relay, read_message, write_message


def arm(guard):
    return guard.heartbeat('ready')


def test_detection_recovery_privacy_and_restart(tmp_path):
    changes = []
    with closing(SessionGuard(tmp_path, lambda: changes.append(1))) as guard:
        assert not guard.refresh() and not active_lease(tmp_path)
        key = arm(guard)
        assert key and active_lease(tmp_path) == key
        for _ in range(3):
            assert not guard.heartbeat('route_failed')
            assert not active_lease(tmp_path)
        assert changes == [1]
        event = read_incidents(tmp_path)['active']
        assert event['reason_code'] == 'proxy_route_unverified'
        assert set(event) == {'id','reason_code','blocked','session_id','detected_at','resolved_at'}
        assert key not in json.dumps(event)
    with closing(SessionGuard(tmp_path, lambda: None)) as guard:
        assert read_incidents(tmp_path)['active'] == event
        assert arm(guard) != key
        data = read_incidents(tmp_path)
        assert not data['active'] and len(data['recent']) == 1 and data['recent'][0]['resolved_at']
    assert not active_lease(tmp_path)


@pytest.mark.parametrize('loss', ['disconnect', 'no_response'])
def test_signal_loss_alerts_at_five_seconds_without_claiming_deletion(tmp_path, loss):
    revoked = []
    now = [100]
    with closing(SessionGuard(tmp_path, lambda: revoked.append(True), lambda: now[0])) as guard:
        old = arm(guard)
        if loss == 'disconnect':
            now[0] += 1  # Count from the disconnect, not the preceding heartbeat.
            guard.missing()
            assert revoked == [True] and guard.current is None
        loss_start = now[0]
        now[0] = loss_start + 4.999
        assert guard.refresh() == (old if loss == 'no_response' else None)
        assert read_incidents(tmp_path)['recent'] == []
        now[0] = loss_start + 5
        assert not guard.refresh()
        assert revoked == [True]
        assert read_incidents(tmp_path)['active']['reason_code'] == 'extension_signal_lost'
        now[0] += 1
        assert not guard.refresh()
        assert len(read_incidents(tmp_path)['recent']) == 1
        assert arm(guard) != old
        assert not read_incidents(tmp_path)['active']


def test_short_interruption_always_invalidates_old_approval(tmp_path):
    now = [0]
    with closing(SessionGuard(tmp_path, lambda: None, lambda: now[0])) as guard:
        original = arm(guard)
        now[0] += 3
        assert arm(guard) == original
        guard.missing()
        now[0] += 4.999
        assert arm(guard) != original
        assert read_incidents(tmp_path)['recent'] == []


def test_silent_worker_expiry_route_loss_and_initial_grace(tmp_path):
    now = [0]
    with closing(SessionGuard(tmp_path, lambda: None, lambda: now[0])) as guard:
        now[0] = 60
        assert not guard.refresh()
        assert read_incidents(tmp_path)['active']['reason_code'] == 'protection_not_ready'
        key = arm(guard)
        now[0] += LEASE_SECONDS
        assert not guard.refresh()
        assert arm(guard) != key
        assert not guard.heartbeat('route_failed')
        assert read_incidents(tmp_path)['active']['reason_code'] == 'proxy_route_unverified'


def test_native_bridge_malformed_and_unapproved_signals():
    config = {'guard_id':GUARD_ID}
    check_origin(config, 'chrome-extension://' + GUARD_ID + '/')
    for origin in ('chrome-extension://' + GUARD_ID + '/other','chrome-extension://' + 'b'*32 + '/'):
        with pytest.raises(ValueError):
            check_origin(config, origin)
    for data in ({'state':'ready'}, {'state':'ready','session':'a'*32,'prompt':'never relay'},
                 {'state':'enabled'}, {'state':'removed'}, {'state':'other'}):
        reader, writer, server = BytesIO(), BytesIO(), BytesIO()
        write_message(reader, data)
        reader.seek(0)
        with pytest.raises(ValueError):
            relay('a'*64, reader, writer, server)
        assert not writer.getvalue() and not server.getvalue()
    with pytest.raises(ValueError):
        read_message(BytesIO(struct.pack('<I', 4097)))


def test_proxy_is_locked_even_if_private_port_is_targeted(addon, tmp_path):
    addon.protected = True
    f = flow()
    f.client_conn = SimpleNamespace(id='test')
    addon.http_connect(f)
    assert f.response.status_code == 403
    with closing(SessionGuard(tmp_path, lambda: None)) as guard:
        key = arm(guard)
        f = flow()
        f.client_conn = SimpleNamespace(id='test')
        f.request.headers['X-N2SF-Channel'] = key
        addon.http_connect(f)
        assert f.response is None and 'X-N2SF-Channel' not in f.request.headers
        assert addon.permitted(f)
        reloaded = type(addon)()
        reloaded.protected = True
        assert reloaded.permitted(f)
        assert not reloaded.permitted(SimpleNamespace(client_conn=SimpleNamespace(id='test')))
        guard.missing()
        assert arm(guard) != key and not addon.permitted(f)
        assert not reloaded.permitted(f)
        addon.requestheaders(f)
        assert f.response.status_code == 403
        reloaded.client_disconnected(f.client_conn)
        assert not hasattr(f.client_conn, '_n2sf_channel')


def test_loopback_gate_closes_established_connection_and_records_alarm(tmp_path):
    async def run():
        requests = []
        async def upstream(reader, writer):
            requests.append(await reader.readuntil(b'\r\n\r\n'))
            writer.write(b'HTTP/1.1 200 OK\r\n\r\n')
            await writer.drain()
            await reader.read()
            writer.close()

        (tmp_path / 'native.token').write_text('b'*64)
        (tmp_path / 'ui-preflight.token').write_text('c'*64)
        async with await asyncio.start_server(upstream, '127.0.0.1', 0) as test_server:
            gate = ProtectionGateway(tmp_path, lambda: None, test_server.sockets[0].getsockname()[1])
            async with gate.serve(0, 0) as (front, link):
                local = f'127.0.0.1:{front}'.encode()

                async def request(first, host=b'chatgpt.com'):
                    reader, writer = await asyncio.open_connection('127.0.0.1', front)
                    writer.write(first + b'\r\nHost: ' + host + b'\r\nX-N2SF-Channel: fake\r\n\r\n')
                    await writer.drain()
                    return reader, writer, await reader.readuntil(b'\r\n\r\n')

                async def signal(token='b'*64, session=None, stream=None):
                    r, w = stream or await asyncio.open_connection('127.0.0.1', link)
                    data = json.dumps(dict(state='ready', token=token, session=session or gate.guard.session)).encode()
                    w.write(struct.pack('<I', len(data)) + data)
                    await w.drain()
                    try:
                        return (r, w), await receive(r)
                    except EOFError:
                        w.close()
                        raise

                async def check_waiting():
                    r, w, reply = await request(START, local)
                    assert b'200 OK' in reply and b'Refresh: 2' in reply
                    assert b'Location:' not in reply and b'no-store' in reply
                    page = await r.read()
                    assert b'SessionExtension' in page and b'chrome://extensions/' in page
                    assert gate.guard.session.encode() not in page
                    w.close()

                await check_waiting()
                a, w, _ = await request(PROBE)
                assert json.loads(await a.read()) == {'session':gate.guard.session}
                w.close()
                with pytest.raises(EOFError):
                    await signal(token='bad')
                with pytest.raises(EOFError):
                    await signal(session='stale')
                _, w, denied = await request(CONNECT)
                w.close()
                assert b'403' in denied and not requests
                inspector, status = await signal()
                assert status == {'active':True, 'token':'c'*64}
                for first, host in [(START, b'chatgpt.com'), (START, local + b'\r\nHost: example.com'),
                                    (b'POST /start HTTP/1.1', local), (b'GET /start?next=x HTTP/1.1', local)]:
                    _, w, bad = await request(first, host)
                    assert b'403' in bad and b'Location:' not in bad
                    w.close()
                _, w, redirect = await request(START, local)
                assert b'302 Found' in redirect and b'Location: https://chatgpt.com/\r\n' in redirect
                assert b'no-store' in redirect and b'no-referrer' in redirect and not requests
                w.close()
                with pytest.raises(EOFError):
                    await signal()
                assert gate.guard.current
                _, result = await signal(stream=inspector)
                assert result == status
                r, w, allowed = await request(CONNECT)
                assert b'200' in allowed and b'fake' not in requests[0]
                inspector[1].close()
                assert not await r.read(1)
                w.close()
                _, w, denied = await request(CONNECT)
                w.close()
                assert b'403' in denied and len(requests) == 1
                await check_waiting()
                assert not read_incidents(tmp_path)['active']
                gate.guard.loss_at -= ALERT_SECONDS
                gate.guard.refresh()
                app = FastAPI()
                install_dashboard(app, tmp_path)
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1') as client:
                    report = await client.get('/api/protection/alerts')
                    assert report.json()['active']['reason_code'] == 'extension_signal_lost'
                    assert report.headers['cache-control'] == 'no-store'
                    assert 'b'*64 not in report.text and 'c'*64 not in report.text
                    assert (await client.post('/api/protection/alerts')).status_code == 405
    asyncio.run(asyncio.wait_for(run(), 5))


def test_inflight_approval_cannot_survive_loss_and_recovery(tmp_path):
    async def run():
        bridge, _ = setup(tmp_path)
        app = FastAPI()
        install_live_pilot(app, tmp_path, 'proxy', bridge=bridge, explicit_modes=True)
        install_ui_preflight(app, 'a'*64)
        pilot = app.state.live_pilot
        headers = {'Origin':'chrome-extension://' + GUARD_ID, 'X-N2SF-UI-Token':'a'*64}
        started, resume, abandoned = asyncio.Event(), asyncio.Event(), asyncio.Event()
        original, abandon = bridge.evaluate, bridge.abandon
        async def pending(*args):
            result = await original(*args)
            started.set()
            await resume.wait()
            return result
        def discard(review):
            abandon(review)
            abandoned.set()
        bridge.evaluate, bridge.abandon = pending, discard
        payload = {'prompt':OP, 'scope':NEW}
        with closing(SessionGuard(tmp_path, pilot.clear_grant)) as guard:
            app.state.protection = guard
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://127.0.0.1') as client:
                assert (await client.post('/ui-preflight', headers=headers, json=payload)).status_code == 403
                old = arm(guard)
                bad = {**headers, 'Origin':'chrome-extension://' + 'b'*32}
                assert (await client.post('/ui-preflight', headers=bad, json=payload)).status_code == 403
                job = (await client.post('/ui-preflight', headers=headers, json=payload)).json()['job_id']
                await started.wait()
                guard.missing()
                assert old != arm(guard)
                resume.set()
                await abandoned.wait()
                assert not pilot.grant
                assert (await client.post('/ui-preflight', headers=headers, json={'job_id':job})).status_code == 404
                result = await client.post('/ui-release', headers={'X-N2SF-Proxy-Token':'proxy', 'X-N2SF-Channel':old},json={})
                assert result.status_code == 403
    asyncio.run(asyncio.wait_for(run(),5))
