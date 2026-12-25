"""Read only the visible assistant text from one ChatGPT conversation response."""
from io import StringIO
import json
import re

from response_store import MAX_RESPONSE_BYTES


MAX_STREAM_BYTES = 8 * MAX_RESPONSE_BYTES
_PART = re.compile(r'/message/content/parts/([0-9]{1,4}|-)')
_SEPARATOR = re.compile(rb'\r?\n\r?\n')


def _visible(message):
    author = message.get('author') or {}
    metadata = message.get('metadata') or {}
    return (isinstance(author, dict) and author.get('role') == 'assistant'
            and message.get('recipient') in (None, 'all') and message.get('channel') in (None, 'final')
            and isinstance(metadata, dict) and not metadata.get('is_visually_hidden_from_conversation')
            and not metadata.get('is_user_system_message'))


class _Message:
    """Only a visible assistant message can receive subsequent text patches."""

    def __init__(self):
        self.message = None
        self.parts = []

    def _content(self, content):
        self.parts = []
        if isinstance(content, dict) and content.get('content_type') in ('text', 'multimodal_text'):
            parts = content.get('parts', [])
            if isinstance(parts, list) and len(parts) <= 1024:
                # Non-text parts may contain file references or internal tool data.
                self.parts = [StringIO(part if isinstance(part, str) else '') for part in parts]
                return
        self.message = None

    def _snapshot(self, message):
        self.parts = []
        self.message = None
        if isinstance(message, dict) and _visible(message):
            self.message = {key:message.get(key) for key in ('status', 'end_turn', 'channel')}
            self._content(message.get('content'))

    def _patch(self, path, op, value):
        if path in ('', '/message') and op in ('add', 'replace'):
            self._snapshot(value.get('message') if path == '' and isinstance(value, dict) else value)
            return
        if self.message is None:
            return
        if path == '/message/channel' and value in (None, 'final'):
            self.message['channel'] = value
        elif path in ('/message/status', '/message/end_turn'):
            self.message[path.rsplit('/', 1)[1]] = value
        elif (path == '/message/channel' and value not in (None, 'final')
              or path == '/message/recipient' and value not in (None, 'all')
              or path == '/message/author/role' and value != 'assistant'
              or path == '/message/author' and (not isinstance(value, dict) or value.get('role') != 'assistant')
              or path in ('/message/metadata/is_visually_hidden_from_conversation',
                          '/message/metadata/is_user_system_message') and value
              or path == '/message/metadata' and isinstance(value, dict)
              and (value.get('is_visually_hidden_from_conversation') or value.get('is_user_system_message'))):
            self._snapshot(None)
        elif path == '/message/content':
            self._content(value)
        elif path == '/message/content/content_type' and value not in ('text', 'multimodal_text'):
            self._snapshot(None)
        elif path == '/message/content/parts':
            if op == 'append' and isinstance(value, list):
                value = [part.getvalue() for part in self.parts] + value
            self._content({'content_type':'text', 'parts':value})
        elif match := _PART.fullmatch(path):
            index = len(self.parts) if match[1] == '-' else int(match[1])
            if index > len(self.parts) or index >= 1024:
                raise ValueError('invalid_part')
            if op == 'remove':
                self.parts.pop(index)
            elif isinstance(value, str) and op in ('append', 'add', 'replace'):
                if index == len(self.parts):
                    self.parts.append(StringIO())
                if op == 'append':
                    part = self.parts[index]
                    part.seek(0, 2)
                    part.write(value)
                else:
                    self.parts[index] = StringIO(value)
            else:
                raise ValueError('invalid_operation')

    def text(self, done):
        if not self.message or self.message['end_turn'] is False:
            return None
        status = self.message['status']
        if status != 'finished_successfully' and not (done and status in (None, 'in_progress')):
            return None
        result = ''.join(part.getvalue() for part in self.parts)
        return result if result.strip() else None


class ChatGPTReply:
    """Delta paths and operations are shared, but each channel has a separate message."""

    def __init__(self):
        self.buffer = bytearray()
        self.size = 0
        self.failed = self.done = False
        self.channel = None
        self.path = self.operation = None
        self.messages = {}

    def _snapshot(self, value):
        self.messages.pop(self.channel, None)
        message = _Message()
        message._snapshot(value)
        if message.message is not None:
            if len(self.messages) >= 128:
                raise ValueError('too_many_messages')
            self.messages[self.channel] = message

    def _event(self, data):
        if data == b'[DONE]':
            self.done = True
            return
        if not data.startswith(b'{'):
            return
        obj = json.loads(data)
        if obj.get('error') or obj.get('type') == 'error':
            raise ValueError('response_error')
        if 'message' in obj and isinstance(obj['message'], dict):
            self.channel = obj.get('c')
            self._snapshot(obj['message'])
            self.path = self.operation = None
            return
        if 'v' not in obj and obj.get('o') != 'remove':
            return
        # Delta v1 omits unchanged fields even when switching between channels.
        self.channel = obj.get('c', self.channel)
        self.path = obj.get('p', self.path)
        self.operation = obj.get('o', self.operation)
        value = obj.get('v')
        if isinstance(value, dict) and 'message' in value and self.path in (None, ''):
            self._snapshot(value['message'])
            return
        if self.path == '/message' and self.operation in ('add', 'replace'):
            self._snapshot(value)
            return
        message = self.messages.get(self.channel)
        if message is None:
            return
        if self.operation == 'patch' and isinstance(value, list):
            for change in value:
                message._patch(change['p'], change['o'], change.get('v'))
        elif isinstance(self.path, str):
            message._patch(self.path, self.operation, value)

    def feed(self, chunk):
        if self.done or self.failed or not chunk:
            return
        self.size += len(chunk)
        if self.size > MAX_STREAM_BYTES:
            self.failed = True
            return
        start = max(0, len(self.buffer) - 3)
        self.buffer.extend(chunk)
        try:
            while not self.done:
                boundary = _SEPARATOR.search(self.buffer, start)
                if not boundary:
                    break
                lines = bytes(self.buffer[:boundary.start()]).splitlines()
                del self.buffer[:boundary.end()]
                start = 0
                data = b'\n'.join(line[5:].removeprefix(b' ') for line in lines if line.startswith(b'data:'))
                self._event(data.strip())
        except (TypeError, ValueError, IndexError, KeyError, RecursionError, AttributeError):
            # A malformed stream must never interrupt the user's response.
            self.failed = True

    @classmethod
    def from_json(cls, body):
        if not body or len(body) > MAX_STREAM_BYTES:
            return None
        try:
            obj = json.loads(body)
            if not isinstance(obj, dict) or obj.get('error'):
                return None
            reply = _Message()
            reply._snapshot(obj.get('message'))
            return reply.text(False)
        except (ValueError, TypeError, RecursionError):
            return None

    def text(self):
        if self.failed:
            return None
        visible = [m for m in self.messages.values() if m.message]
        final = [m for m in visible if m.message['channel'] == 'final']
        candidates = final or visible
        return candidates[-1].text(self.done) if candidates else None
