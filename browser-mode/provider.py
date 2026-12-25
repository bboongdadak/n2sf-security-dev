"""Conservative candidate ChatGPT adapter; actual web contract must be verified."""
import json
import re
from dataclasses import dataclass
from pathlib import Path

from web_routes import MODERN_PROMPT_PATH, PROMPT_PATH, modern_uuid, route

CONFIG = json.loads(Path(__file__).with_name('providers.json').read_text())
HOSTS = frozenset(CONFIG['hosts'])
MAX_BYTES = 65536
ID = re.compile(r'^[0-9a-fA-F-]{36}$')


def unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError('duplicate_key')
        result[k] = v
    return result


def no_constant(_):
    raise ValueError('invalid_json_constant')


def message_media(body):
    """Look for structured attachments only. Prompt strings are never interpreted as metadata."""
    if not isinstance(body, bytes) or not 0 < len(body) <= MAX_BYTES:
        return None
    try:
        payload = json.loads(body.decode('utf-8'), object_pairs_hook=unique, parse_constant=no_constant)
    except (ValueError, UnicodeError, RecursionError):
        # An unreadable envelope still has to pass the normal strict parser.
        return None
    pending = [payload]
    while pending:
        node = pending.pop()
        if isinstance(node, list):
            pending.extend(node)
        elif isinstance(node, dict):
            kind = node.get('content_type') or node.get('type')
            if kind in ('audio', 'input_audio', 'audio_asset_pointer') or node.get('input_audio') or node.get('audio'):
                return 'audio'
            if (kind in ('file', 'input_file', 'image', 'input_image', 'image_asset_pointer')
                    or any(node.get(key) for key in ('attachments', 'file', 'files', 'file_id', 'asset_pointer'))):
                return 'file'
            pending.extend(node.values())
    return None


def identifier(value):
    return isinstance(value, str) and bool(ID.fullmatch(value))


@dataclass
class Submission:
    payload: dict
    prompt: str
    conversation_id: str | None

    def replacement(self, text):
        if not isinstance(text, str) or not text.strip() or text == self.prompt:
            raise ValueError('invalid_replacement')
        self.payload['messages'][0]['content']['parts'][0] = text
        body = json.dumps(self.payload, ensure_ascii=False, allow_nan=False).encode('utf-8')
        if len(body) > MAX_BYTES:
            raise ValueError('replacement_too_large')
        return body


def parse_submission(body):
    if not isinstance(body, bytes) or not 0 < len(body) <= MAX_BYTES:
        raise ValueError('invalid_body_size')
    payload = json.loads(body.decode('utf-8'), object_pairs_hook=unique, parse_constant=no_constant)
    if not isinstance(payload, dict):
        raise ValueError('invalid_body')
    allowed = {'action', 'messages', 'parent_message_id', 'conversation_id', 'model',
               'timezone_offset_min', 'history_and_training_disabled', 'stream'}
    if set(payload) - allowed or payload.get('action') != 'next':
        raise ValueError('unsupported_fields')
    for key in ('parent_message_id', 'conversation_id'):
        if key in payload and not identifier(payload[key]):
            raise ValueError('invalid_identifier')
    if 'model' in payload and payload['model'] not in ('auto', 'gpt-6.2', 'gpt-5.6', 'gpt-6', 'gpt-4o', 'gpt-5'):
        raise ValueError('unsupported_model')
    for key in ('stream', 'history_and_training_disabled'):
        if key in payload and type(payload[key]) is not bool:
            raise ValueError('invalid_flag')
    if 'timezone_offset_min' in payload and (type(payload['timezone_offset_min']) is not int or not -840 <= payload['timezone_offset_min'] <= 840):
        raise ValueError('invalid_timezone')
    messages = payload.get('messages')
    if not isinstance(messages, list) or len(messages) != 1:
        raise ValueError('unsupported_messages')
    msg = messages[0]
    if not isinstance(msg, dict) or set(msg) != {'id', 'author', 'content'} or not identifier(msg['id']) or msg['author'] != {'role':'user'}:
        raise ValueError('unsupported_message')
    content = msg['content']
    if not isinstance(content, dict) or set(content) != {'content_type','parts'} or content['content_type'] != 'text':
        raise ValueError('unsupported_content')
    parts = content['parts']
    if not isinstance(parts, list) or len(parts) != 1 or not isinstance(parts[0], str) or not parts[0].strip() or len(parts[0]) > 8192:
        raise ValueError('unsupported_parts')
    # Reject lone surrogate escapes before transmitting or logging.
    parts[0].encode('utf-8')
    return Submission(payload, parts[0], payload.get('conversation_id'))


# Observed modern web envelope. Metadata is shape-checked for local inspection
# only; this is NOT a forwarding contract or an authentication implementation.
MODERN_ROOT = 'client-created-root'


def modern_parent_identifier(value):
    return value == MODERN_ROOT or modern_uuid(value)

_MODERN_MESSAGE = {
    'id': str, 'author': {'role': str, 'name': type(None), 'metadata': {}},
    'content': {'content_type': str, 'parts': [str]},
    'channel': type(None), 'create_time': (int, float), 'end_turn': type(None),
    'metadata': {'automation_creation_attribution': {'origin': str, 'flow_id': str},
                 'serialization_metadata': {'render_format': str}},
    'recipient': str, 'status': str, 'update_time': (int, float, type(None)),
    'weight': (int, float),
}
# Prepare and send share the same web client settings. Only send may carry text.
_MODERN_COMMON = {
    'action': str, 'model': str, 'parent_message_id': str, 'conversation_id': str,
    'timezone': str, 'timezone_offset_min': int,
    'model_response_contracts': [{'id': str}], 'is_do_not_remember': bool,
    'local_function_names': [str], 'client_prepare_state': str,
    'conversation_origin': str, 'is_merged_picker': bool,
    'service_tier': str, 'thinking_effort': str, 'supported_encodings': [str],
    'client_contextual_info': {'app_name': str, 'app_surface': str,
        'supports_precise_location_deferral': bool,
        'supported_beacon_actions': [str], 'has_web_push_capabilities': bool,
        'web_push_notification_permission': str},
}
_MODERN_PREPARE = {
    **_MODERN_COMMON,
    'client_prepare_dispatch': str, 'client_prepare_source': str, 'client_prepare_draft_length': int,
}
_MODERN_FIELDS = {
    **_MODERN_COMMON,
    'turn_attribution': {'turn_trigger': str},
    'model_selection': {'picker': str, 'group_id': str, 'model': str,
                        'thinking_effort': str, 'service_tier': str},
    'messages': [_MODERN_MESSAGE],
    'genui_state_snapshots': [], 'history_and_training_disabled': bool, 'stream': bool,
}


def _modern_shape(value, spec):
    if isinstance(spec, dict):
        return (type(value) is dict and not (value.keys() - spec.keys())
                and all(_modern_shape(v, spec[k]) for k, v in value.items()))
    if isinstance(spec, list):
        return (type(value) is list and len(value) <= 16 and
                (not value if not spec else all(_modern_shape(v, spec[0]) for v in value)))
    if isinstance(spec, tuple):
        return type(value) in spec
    return type(value) is spec and (spec is not str or len(value) <= 8192)


def parse_modern_inspection(body):
    if not isinstance(body, bytes) or not 0 < len(body) <= MAX_BYTES:
        raise ValueError('invalid_body_size')
    payload = json.loads(body.decode('utf-8'), object_pairs_hook=unique, parse_constant=no_constant)
    if not _modern_shape(payload, _MODERN_FIELDS):
        raise ValueError('unsupported_modern_shape')
    messages = payload.get('messages', [])
    if payload.get('action') != 'next' or len(messages) != 1:
        raise ValueError('unsupported_messages')
    message = messages[0]
    # A pasted, formatted message can carry a display hint. Never interpret it as content.
    rendering = message.get('metadata', {}).get('serialization_metadata')
    if rendering is not None and rendering.get('render_format') not in ('markdown', 'plain_text', 'text'):
        raise ValueError('unsupported_modern_shape')
    author = message.get('author', {})
    core = {'action': 'next', 'messages': [{'id': message.get('id'),
            'author': {'role': author.get('role')}, 'content': message.get('content')}]}
    for key in ('parent_message_id', 'conversation_id', 'timezone_offset_min',
                'stream', 'history_and_training_disabled'):
        if key in payload:
            core[key] = payload[key]
    if not modern_uuid(message.get('id')):
        raise ValueError('invalid_identifier')
    if 'parent_message_id' in core and not modern_parent_identifier(core['parent_message_id']):
        raise ValueError('invalid_identifier')
    if 'conversation_id' in core and not modern_uuid(core['conversation_id']):
        raise ValueError('invalid_identifier')
    # A root marker is not a server conversation ID. Only this exact
    # candidate is admitted, and only for a fresh modern conversation.
    if core.get('parent_message_id') == MODERN_ROOT:
        if 'conversation_id' in core:
            raise ValueError('invalid_identifier')
        del core['parent_message_id']
    # The model and extra metadata are not sent to the local decision API.
    # The original modern request is never released upstream by this adapter.
    return parse_submission(json.dumps(core, ensure_ascii=False, allow_nan=False).encode('utf-8'))
