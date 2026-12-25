"""Manager password, bounded inspection pause and reconnection. Only loopback fixtures."""
import asyncio
from contextlib import closing
from io import BytesIO
import json
import secrets
import socket
import struct
import time

import pytest

import admin_password
from admin_password import AdminPassword, FILENAME, configure_password
from protection_gateway import CONNECT, ProtectionGateway, receive
from session_guard import PAUSE_SECONDS, SessionGuard, active_lease, read_incidents, read_pauses
from windows.session_host import read_message, relay, write_message


def enroll(monkeypatch, state, *values):
    items = iter(values)
    monkeypatch.setattr(admin_password, '_prompt', lambda _:next(items))
    configure_password(state)


def test_registration_and_rotation_are_private(tmp_path, monkeypatch):
    first, second = secrets.token_hex(20), secrets.token_hex(22)
    verifier = AdminPassword(tmp_path)
    assert verifier.verify(first) == 'setup_required'
    for bad in ('short', ' ' * 20, 'a' * 129):
        with pytest.raises(ValueError):
            enroll(monkeypatch, tmp_path, bad, bad)
    with pytest.raises(ValueError):
        enroll(monkeypatch, tmp_path, first, second)
    assert not (tmp_path / FILENAME).exists()
    enroll(monkeypatch, tmp_path, first, first)
    path = tmp_path / FILENAME
    assert path.stat().st_mode & 0o077 == 0
    before = path.read_text()
    assert first not in before and verifier.verify(first) == 'ok'
    with pytest.raises(ValueError):
        enroll(monkeypatch, tmp_path, second, second, second)
    assert before == path.read_text()
    enroll(monkeypatch, tmp_path, first, second, second)
    assert second not in path.read_text()
    assert verifier.verify(first) == 'wrong_password'
    assert verifier.verify(second) == 'ok'
    path.chmod(0o644)
    assert verifier.verify(second) == 'admin_unavailable'
    path.chmod(0o600)
    path.write_text('corrupt')
    assert verifier.verify(second) == 'admin_unavailable'


def test_password_verification_interval(tmp_path, monkeypatch):
    password = secrets.token_hex(16)
    enroll(monkeypatch, tmp_path, password, password)
    now = [0]
    verifier = AdminPassword(tmp_path, lambda:now[0])
    for _ in range(4):
        assert verifier.verify('wrong') == 'wrong_password'
    assert verifier.verify('wrong') == 'rate_limited'
    now[0] += 59
    assert verifier.verify(password) == 'rate_limited'
    now[0] += 1
    assert verifier.verify(password) == 'ok'


def test_exact_pause_deadline_invalidates_previously_granted_channels(tmp_path):
    now = [time.monotonic()]
    revoked = []
    with closing(SessionGuard(tmp_path, lambda:revoked.append(1), lambda:now[0])) as guard:
        assert not guard.set_paused(True)
        original = guard.heartbeat('ready')
        assert guard.set_paused(True)
        during = guard.route_key()
        assert during != original and guard.remaining() == PAUSE_SECONDS == 180
        assert guard.refresh() is None and active_lease(tmp_path) is None
        assert not guard.set_paused(True)
        started = now[0]
        for dt in range(3, 180, 3):
            now[0] = started + dt
            assert guard.heartbeat('ready') == during
            assert guard.refresh() is None and not active_lease(tmp_path)
        now[0] = started + 179.99
        assert guard.route_key() == during and guard.remaining() == 1
        now[0] = started + 180
        assert guard.refresh() not in (None, original, during)
        assert not guard.paused and guard.remaining() == 0
        assert read_pauses(tmp_path)[0]['end_reason'] == 'auto'
        assert read_pauses(tmp_path)[0]['ended_at'] is not None
        assert len(revoked) == 2 and read_incidents(tmp_path)['recent'] == []
        now[0] = started + 183
        assert guard.route_key() is None  # Automatic activation cannot renew an old heartbeat.


@pytest.mark.parametrize('event', ['disconnect', 'expired', 'route_failed'])
def test_interrupted_maintenance_never_reopens_uninspected(tmp_path, event):
    now = [0]
    with closing(SessionGuard(tmp_path, lambda:None, lambda:now[0])) as guard:
        guard.heartbeat('ready')
        assert guard.set_paused(True)
        old = guard.route_key()
        if event == 'disconnect':
            guard.missing()
        elif event == 'expired':
            now[0] += 6
        else:
            guard.heartbeat('route_failed')
        assert not guard.route_key() and not guard.paused
        now[0] += 15
        guard.refresh()
        assert read_incidents(tmp_path)['active']['blocked'] == 1
        assert guard.heartbeat('ready') != old
        assert guard.refresh() and not guard.paused
        assert not read_incidents(tmp_path)['active']
        guard.set_paused(True)
    with closing(SessionGuard(tmp_path, lambda:None)) as restarted:
        assert not restarted.route_key() and not restarted.paused
        assert restarted.heartbeat('ready') and restarted.refresh()


def test_native_host_relays_pause_heartbeat_and_resume(tmp_path, monkeypatch):
    password = secrets.token_urlsafe(18) + '@!'
    enroll(monkeypatch, tmp_path, password, password)
    token = secrets.token_hex(32)
    (tmp_path/'native.token').write_text(token)
    (tmp_path/'ui-preflight.token').write_text(secrets.token_hex(32))

    def exercise(port, session):
        messages, replies = BytesIO(), BytesIO()
        ready = dict(state='ready',session=session)
        for action in (None, 'disable', None, 'enable'):
            command = dict(admin=dict(action=action,password=password)) if action else {}
            write_message(messages, {**ready, **command})
        messages.seek(0)
        with socket.create_connection(('127.0.0.1', port), timeout=4) as conn, conn.makefile('rwb') as server:
            # The in-memory browser closes its message stream after four frames.
            with pytest.raises(ValueError, match='invalid_message_header'):
                relay(token, messages, replies, server)
        assert password.encode() not in replies.getvalue()
        replies.seek(0)
        initial, paused, heartbeat, resumed = [read_message(replies) for _ in range(4)]
        assert initial['active'] is True
        assert paused == {'active':False,'pause_seconds':180,'admin_result':'ok'}
        assert not heartbeat['active'] and 0 < heartbeat['pause_seconds'] <= 180
        assert resumed['active'] and resumed['admin_result'] == 'ok'

    async def run():
        gate = ProtectionGateway(tmp_path, lambda:None)
        async with gate.serve(0, 0) as (_, port):
            await asyncio.to_thread(exercise, port, gate.guard.session)
            assert read_pauses(tmp_path)[0]['end_reason'] == 'manual'
    asyncio.run(run())


def test_admin_control_only_on_current_native_channel(tmp_path, monkeypatch):
    password = secrets.token_hex(16)
    enroll(monkeypatch, tmp_path, password, password)
    (tmp_path / 'native.token').write_text('b' * 64)
    (tmp_path / 'ui-preflight.token').write_text('c' * 64)

    async def run():
        real_open = asyncio.open_connection
        calls = []
        async def destination(reader, writer):
            try:
                line = await reader.readline()
                calls.append(line)
                writer.write(b'local\n')
                await writer.drain()
                await reader.read()
            finally:
                writer.close()

        async with await asyncio.start_server(destination, '127.0.0.1', 0) as local:
            port = local.sockets[0].getsockname()[1]
            async def mock_open(host, target):
                assert (host, target) in (('chatgpt.com', 443), ('127.0.0.1', port))
                return await real_open('127.0.0.1', port)
            monkeypatch.setattr(asyncio, 'open_connection', mock_open)
            gate = ProtectionGateway(tmp_path, lambda:None, port)
            async with gate.serve(0, 0) as (front, native):
                async def send(conn, action=None, value=password):
                    reader, writer = conn
                    packet = {'state':'ready', 'token':'b' * 64, 'session':gate.guard.session}
                    if action:
                        packet['admin'] = {'action':action, 'password':value}
                    data = json.dumps(packet).encode()
                    writer.write(struct.pack('<I',len(data)) + data)
                    await writer.drain()
                    return await receive(reader)

                async def open_chat(request=CONNECT):
                    reader, writer = await real_open('127.0.0.1', front)
                    writer.write(request + b'\r\nHost: chatgpt.com:443\r\n\r\n')
                    await writer.drain()
                    return reader, writer

                stray = await real_open('127.0.0.1', native)
                with pytest.raises(EOFError):
                    await send(stray, 'disable')
                stray[1].close()
                conn = await real_open('127.0.0.1', native)
                assert (await send(conn))['active']
                old = gate.guard.refresh()
                protected, w1 = await open_chat()
                assert await protected.readline() == b'local\n'
                assert calls == [CONNECT + b'\r\n']
                assert (await send(conn, 'disable', 'invalid'))['admin_result'] == 'wrong_password'
                assert gate.guard.refresh() == old
                paused = await send(conn, 'disable')
                assert paused == {'active':False, 'admin_result':'ok', 'pause_seconds':180}
                changes = gate.guard.db.execute('SELECT operation,result FROM admin_changes ORDER BY id').fetchall()
                assert changes == [('disable', 'wrong_password'), ('disable', 'ok')]
                assert password.encode() not in (tmp_path/'protection.sqlite3').read_bytes()
                assert await protected.read() == b''
                w1.close()
                assert not active_lease(tmp_path) and not gate.guard.refresh()
                r, w = await open_chat(b'CONNECT example.org:443 HTTP/1.1')
                assert b'403' in await r.readline()
                w.close()
                raw, w2 = await open_chat()
                assert b'200 Connection Established' in await raw.readuntil(b'\r\n\r\n')
                w2.write(b'SYNTHETIC TLS\n')
                await w2.drain()
                assert await raw.readline() == b'local\n'
                assert calls[-1] == b'SYNTHETIC TLS\n'
                assert (await send(conn, 'enable', 'invalid'))['admin_result'] == 'wrong_password'
                assert gate.guard.paused
                assert (await send(conn, 'enable'))['active']
                assert gate.guard.refresh() != old and await raw.read() == b''
                w2.close()
                assert (await send(conn, 'disable'))['admin_result'] == 'ok'
                raw, w3 = await open_chat()
                assert b'200' in await raw.readuntil(b'\r\n\r\n')
                gate.guard.pause_until = gate.guard.clock() - 1
                assert await raw.read() == b''
                w3.close()
                assert gate.guard.refresh() and not gate.guard.paused
                assert (await send(conn, 'disable'))['admin_result'] == 'ok'
                conn[1].close()
                await conn[1].wait_closed()
                for _ in range(50):
                    if not gate.guard.route_key():
                        break
                    await asyncio.sleep(.01)
                assert not gate.guard.paused and not gate.guard.route_key()
                r, w = await open_chat()
                assert b'403' in await r.readline()
                w.close()
    asyncio.run(asyncio.wait_for(run(), 15))
    assert all(password.encode() not in f.read_bytes() for f in tmp_path.iterdir() if f.is_file())
