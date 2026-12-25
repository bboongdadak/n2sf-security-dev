"""Loopback only. Require a verified extension link before opening a ChatGPT tunnel."""
import asyncio
from contextlib import asynccontextmanager, suppress
import hmac
import json
import logging
from pathlib import Path
import re
import struct

from admin_password import AdminPassword
from session_guard import BACKEND_PORT, CHANNEL_FILE, NATIVE_PORT, PROBE_HOST, SessionGuard

LOOPBACK = '127.0.0.1'
CONNECT = b'CONNECT chatgpt.com:443 HTTP/1.1'
PROBE = f'GET http://{PROBE_HOST}/session HTTP/1.1'.encode()
START = b'GET /start HTTP/1.1'
ERRORS = (OSError, EOFError, ValueError, RecursionError, asyncio.LimitOverrunError)


async def receive(reader):
    header = await reader.readexactly(4)
    length, = struct.unpack('<I', header)
    if not 0 < length <= 4096:
        raise ValueError('invalid_frame')
    return json.loads(await reader.readexactly(length))


class ProtectionGateway:
    def __init__(self, state, on_revoke, backend=BACKEND_PORT):
        self.token = (state / CHANNEL_FILE).read_text('ascii').strip()
        self.ui_token = (state / 'ui-preflight.token').read_text('ascii').strip()
        if not all(re.fullmatch('[a-f0-9]{64}', x) for x in (self.token, self.ui_token)):
            raise ValueError('invalid_session_tokens')
        self.backend = backend
        self.on_revoke = on_revoke
        self.link = None
        self.tunnels = set()
        self.clients = set()
        self.start_page = Path(__file__).with_name('start.html').read_bytes()
        self.guard = SessionGuard(state, self.revoke)
        self.manager = AdminPassword(state)
        self.closing = False

    def revoke(self):
        for writer in tuple(self.tunnels):
            writer.transport.abort()
        self.on_revoke()

    def authenticate(self, packet, writer):
        fields = {'token', 'state', 'session'}
        if not isinstance(packet, dict) or set(packet) not in (fields, fields | {'admin'}):
            raise ValueError('invalid_heartbeat')
        if (not isinstance(packet['token'], str) or not packet['token'].isascii()
                or not hmac.compare_digest(packet['token'], self.token)
                or (self.link is not None and self.link is not writer)):
            raise ValueError('invalid_native_link')
        if packet['state'] not in ('ready', 'route_failed'):
            raise ValueError('unexpected_state')
        if packet['session'] != (self.guard.session if packet['state'] == 'ready' else None):
            raise ValueError('unexpected_session')
        if 'admin' in packet:
            command = packet['admin']
            if (self.link is not writer or packet['state'] != 'ready' or not self.guard.route_key()
                    or not isinstance(command, dict) or set(command) != {'action', 'password'}
                    or command['action'] not in ('enable', 'disable')
                    or not isinstance(command['password'], str) or not 0 < len(command['password']) <= 256):
                raise ValueError('invalid_admin_command')
        return packet['state']

    async def change_mode(self, command, writer, key):
        verdict = await asyncio.to_thread(self.manager.verify, command['password'])
        if verdict != 'ok':
            return verdict
        if (self.closing or self.link is not writer or writer.is_closing()
                or self.guard.route_key() != key or not self.guard.set_paused(command['action'] == 'disable')):
            return 'state_changed'
        return 'ok'

    async def native(self, reader, writer):
        self.clients.add(writer)
        try:
            while not self.closing:
                packet = await asyncio.wait_for(receive(reader), timeout=12)
                status = self.authenticate(packet, writer)
                self.link = writer
                current = self.guard.heartbeat(status)
                result = {}
                if 'admin' in packet:
                    operation = packet['admin']['action']
                    result['admin_result'] = await self.change_mode(packet.pop('admin'), writer, current)
                    self.guard.record_change(operation, result['admin_result'])
                current = self.guard.refresh()
                result['active'] = bool(current)
                if current:
                    result['token'] = self.ui_token
                elif self.guard.paused:
                    result['pause_seconds'] = self.guard.remaining()
                body = json.dumps(result).encode()
                writer.write(struct.pack('<I', len(body)) + body)
                await writer.drain()
        except ERRORS:
            pass  # A closed or malformed control stream never keeps its lease.
        finally:
            writer.close()
            self.clients.discard(writer)
            if self.link is writer:
                self.link = None
                if not self.closing:
                    self.guard.missing()

    async def pump(self, source, destination, key):
        while data := await source.read(65536):
            if self.closing or self.guard.route_key() != key:
                return
            destination.write(data)
            await destination.drain()

    def start_response(self):
        # The browser can open the first tab before the extension has started.
        if self.guard.route_key():
            status = b'302 Found\r\nLocation: https://chatgpt.com/\r\n'
            body = b''
        else:
            status = b'200 OK\r\nContent-Type: text/html; charset=utf-8\r\nRefresh: 2\r\n'
            body = self.start_page
        return (b'HTTP/1.1 ' + status +
                b'Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n'
                b"Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'\r\n"
                b'Content-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body)

    async def proxy(self, reader, writer):
        upstream = None
        tasks = []
        self.clients.add(writer)
        try:
            header = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), timeout=8)
            request = header.split(b'\r\n', 1)[0]
            if request == START and not self.closing:
                hosts = [h[5:].strip() for h in header.split(b'\r\n') if h.lower().startswith(b'host:')]
                if hosts == [f'{LOOPBACK}:{writer.get_extra_info("sockname")[1]}'.encode()]:
                    writer.write(self.start_response())
                    await writer.drain()
                    return
            if request == PROBE and not self.closing:
                body = json.dumps({'session': self.guard.session}).encode()
                writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n'
                             b'Connection: close\r\nContent-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body)
                await writer.drain()
                return
            key = self.guard.route_key() if not self.closing else None
            if request != CONNECT or not key:
                writer.write(b'HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
                await writer.drain()
                return
            self.tunnels.add(writer)
            paused = self.guard.paused
            # The only maintenance destination is fixed. Never use a browser-supplied host.
            destination = ('chatgpt.com', 443) if paused else (LOOPBACK, self.backend)
            source, upstream = await asyncio.wait_for(asyncio.open_connection(*destination), timeout=8 if paused else 3)
            if self.closing or self.guard.route_key() != key or writer.is_closing():
                return
            self.tunnels.add(upstream)
            if paused:
                # Chrome negotiates TLS directly with ChatGPT. No credential decryption.
                writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
                await writer.drain()
            else:
                # Rebuild the request. Never pass browser-supplied proxy headers to the inspector.
                upstream.write(CONNECT + b'\r\nHost: chatgpt.com:443\r\nX-N2SF-Channel: ' + key.encode() + b'\r\n\r\n')
                await upstream.drain()
            tasks = [asyncio.create_task(self.pump(reader, upstream, key)),
                     asyncio.create_task(self.pump(source, writer, key))]
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        except ERRORS:
            pass  # Never fall back to a different route on connection failure.
        finally:
            for task in tasks:
                task.cancel()
            for out in (writer, upstream):
                if out:
                    self.tunnels.discard(out)
                    out.close()
            self.clients.discard(writer)
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)

    async def watchdog(self):
        try:
            while True:
                self.guard.route_key()
                await asyncio.sleep(.2)
        except Exception:
            self.closing = True
            self.revoke()
            logging.exception('Session monitoring stopped. Proxy closed.')
            raise

    @asynccontextmanager
    async def serve(self, public_port=28881, native_port=NATIVE_PORT):
        task = None
        try:
            async with await asyncio.start_server(self.native, LOOPBACK, native_port) as native:
                async with await asyncio.start_server(self.proxy, LOOPBACK, public_port, limit=16384) as public:
                    task = asyncio.create_task(self.watchdog())
                    yield public.sockets[0].getsockname()[1], native.sockets[0].getsockname()[1]
        finally:
            self.closing = True
            if task:
                task.cancel()
            for writer in tuple(self.clients):
                writer.transport.abort()
            self.guard.close()
            if task:
                with suppress(asyncio.CancelledError):
                    await task


def install_protection(app, state):
    previous = app.router.lifespan_context

    def revoke():
        pilot = app.state.live_pilot
        pilot.clear_grant()
        pilot.chats.clear()

    @asynccontextmanager
    async def lifespan(application):
        async with previous(application) as context:
            gateway = ProtectionGateway(state, revoke)
            app.state.protection = gateway.guard
            async with gateway.serve():
                yield context

    app.router.lifespan_context = lifespan
