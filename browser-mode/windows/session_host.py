"""Relay health and explicit administrator commands from the approved extension only."""
import json
import os
from pathlib import Path
import re
import socket
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from native_host import read_message, write_message


def check_origin(config, origin):
    extension = config['guard_id']
    if not re.fullmatch('[a-p]{32}', extension) or origin != f'chrome-extension://{extension}/':
        raise ValueError('unexpected_caller')


def relay(token, reader, writer, server):
    while True:
        packet = read_message(reader)
        if not isinstance(packet, dict) or packet.get('state') not in ('ready', 'route_failed'):
            raise ValueError('unexpected_status')
        expected = {'state', 'session'} if packet['state'] == 'ready' else {'state'}
        if 'admin' in packet:
            action = packet['admin']
            if (packet['state'] != 'ready' or not isinstance(action, dict)
                    or set(action) != {'action', 'password'} or action['action'] not in ('enable', 'disable')
                    or not isinstance(action['password'], str) or not 0 < len(action['password']) <= 256):
                raise ValueError('invalid_admin_command')
            expected.add('admin')
        if set(packet) != expected or ('session' in expected and not re.fullmatch('[a-f0-9]{32}', packet['session'])):
            raise ValueError('invalid_status')
        sent_admin = 'admin' in packet
        write_message(server, {**packet, 'token': token, 'session': packet.get('session')})
        packet.clear()
        action = None
        result = read_message(server)
        if not isinstance(result, dict) or type(result.get('active')) is not bool:
            raise ValueError('invalid_reply')
        answer = {'active': result['active']}
        if answer['active']:
            if not re.fullmatch('[a-f0-9]{64}', result.get('token', '')):
                raise ValueError('invalid_ui_capability')
            answer['token'] = result['token']
        if 'pause_seconds' in result:
            seconds = result['pause_seconds']
            if answer['active'] or type(seconds) is not int or not 1 <= seconds <= 180:
                raise ValueError('invalid_pause')
            answer['pause_seconds'] = seconds
        if sent_admin:
            if result.get('admin_result') not in ('ok', 'wrong_password', 'setup_required', 'admin_unavailable',
                                                  'rate_limited', 'state_changed'):
                raise ValueError('invalid_admin_result')
            answer['admin_result'] = result['admin_result']
        write_message(writer, answer)


def main():
    if os.name == 'nt':
        import msvcrt
        for stream in (sys.stdin, sys.stdout):
            msvcrt.setmode(stream.fileno(), os.O_BINARY)
    config = json.loads((ROOT / 'session.json').read_text('utf-8'))
    check_origin(config, sys.argv[1])
    if config['port'] != 28885 or not re.fullmatch('[a-f0-9]{64}', config['token']):
        raise ValueError('invalid_native_config')
    with socket.create_connection(('127.0.0.1', config['port']), timeout=3) as sock:
        with sock.makefile('rwb') as server:
            relay(config['token'], sys.stdin.buffer, sys.stdout.buffer, server)


if __name__ == '__main__':
    try:
        main()
    except (OSError, EOFError, IndexError, KeyError, ValueError, TypeError, RecursionError):
        # Disconnect instead of returning untrusted data or a synthetic healthy status.
        sys.exit(1)
