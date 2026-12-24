"""Opt-in synthetic browser pilot. Not a production authorization policy."""
import hashlib
import hmac
import json
import re
from pathlib import Path

ALLOW = '가상 박람회 안내 책자입니다.'
MASK = '공지. 솔잎장치의 IP 주소는 192.0.2.73이다. 일반 안내.'
MASKED = '공지. 솔잎장치의 IP 주소는 [MASKED]이다. 일반 안내.'
PREPARE = '/backend-api/f/conversation/prepare'
CONVERSATION = '/backend-api/f/conversation'
MARKER = 'live-pilot.enabled'
SESSION_MARKER = 'live-pilot-session-control.enabled'
FOLLOWUP_MARKER = 'live-pilot-followups.enabled'
INTEGRATION_MARKER = 'track-b-integration.enabled'
MOCK_MARKER = 'mock-fixtures.enabled'
HYBRID_MARKER = 'track-b-hybrid.enabled'
SENTINEL_PREPARE = '/backend-api/sentinel/chat-requirements/prepare'

# Only these constant diagnostics can leave the decision process for the local log.
RELEASE_DETAILS = frozenset({
    'pilot_message_replay', 'pilot_chat_scope_unverified', 'pilot_body_size',
    'pilot_prepare_shape', 'pilot_phase', 'pilot_metadata_unverified',
    'pilot_fresh_chat_required', 'pilot_context_mismatch', 'pilot_text_mismatch',
    'unsupported_modern_shape', 'unsupported_messages', 'unsupported_message',
    'unsupported_fields', 'invalid_identifier', 'unsupported_model', 'invalid_flag',
    'invalid_timezone', 'unsupported_content', 'unsupported_parts', 'invalid_body_size',
    'invalid_body', 'duplicate_key', 'invalid_json_constant', 'parse_or_type_error',
    'integration_mode_changed', 'history_changed', 'missing_evidence',
})


def epoch(state):
    try:
        token = (Path(state) / 'ui-preflight.token').read_bytes().strip()
        if not re.fullmatch(rb'[a-f0-9]{64}', token):
            return None
        marker = (Path(state) / MARKER).read_text(encoding='ascii').strip()
        digest, sep, nonce = marker.partition(':')
        if sep and re.fullmatch(r'[a-f0-9]{32}', nonce) and hmac.compare_digest(digest, hashlib.sha256(token).hexdigest()):
            return marker
    except (OSError, ValueError):
        pass
    return None


def enabled(state):
    return epoch(state) is not None


def session_control_enabled(state):
    generation = epoch(state)
    if generation is None:
        return False
    try:
        return hmac.compare_digest((Path(state) / SESSION_MARKER).read_text(encoding='ascii').strip(), generation)
    except (OSError, ValueError):
        return False


def followups_enabled(state):
    generation = epoch(state)
    if generation is None:
        return False
    try:
        return hmac.compare_digest((Path(state) / FOLLOWUP_MARKER).read_text(encoding='ascii').strip(), generation)
    except (OSError, ValueError):
        return False


def validate_session_control(raw):
    # The genuine browser-generated control payload is opaque. It is NOT
    # a prompt approval or a proof of non-disclosure. Opt-in pilot only.
    from provider import unique, no_constant
    if not isinstance(raw, bytes) or not 0 < len(raw) <= 16384:
        raise ValueError('session_control_size')
    data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=no_constant)
    if type(data) is not dict or set(data) != {'p'} or type(data['p']) is not str:
        raise ValueError('session_control_shape')
    if not re.fullmatch(r'[A-Za-z0-9._~+/=:-]{1,8192}', data['p']):
        raise ValueError('session_control_shape')


def parse_body(raw, phase, *, allow_followups=False):
    from provider import unique, no_constant, MAX_BYTES, _modern_shape, _MODERN_FIELDS, parse_modern_inspection, modern_parent_identifier, modern_uuid
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BYTES:
        raise ValueError('pilot_body_size')
    data = json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=no_constant)
    if phase == 'prepare':
        spec = {k:_MODERN_FIELDS[k] for k in ('client_prepare_state','action','model','parent_message_id','conversation_id','timezone','timezone_offset_min','model_response_contracts','is_do_not_remember','local_function_names')}
        spec.update(client_prepare_dispatch=str, client_prepare_source=str)
        if not _modern_shape(data, spec) or data.get('action') != 'next':
            raise ValueError('pilot_prepare_shape')
        if 'parent_message_id' not in data or not modern_parent_identifier(data['parent_message_id']):
            raise ValueError('invalid_identifier')
        if 'conversation_id' in data:
            if not allow_followups:
                raise ValueError('pilot_fresh_chat_required')
            if not modern_uuid(data['conversation_id']) or not modern_uuid(data['parent_message_id']):
                raise ValueError('invalid_identifier')
        prompt = None
        metadata = data
    elif phase == 'conversation':
        submission = parse_modern_inspection(raw)
        if 'parent_message_id' not in data:
            raise ValueError('invalid_identifier')
        if 'conversation_id' in data and not allow_followups:
            raise ValueError('pilot_fresh_chat_required')
        prompt = submission.prompt
        metadata = {k:v for k,v in data.items() if k != 'messages'}
        msg = data['messages'][0]
        metadata['message_metadata'] = {k:v for k,v in msg.items() if k != 'content'}
    else:
        raise ValueError('pilot_phase')
    # Narrow trial envelope: no free prose, opaque blobs, attachments, additional
    # message bodies or arbitrary fields. Token-shaped metadata is not proof of
    # absence of sensitive information; only a synthetic trial; continuation is separately scope-checked.
    def check(v):
        if isinstance(v, dict):
            return all(check(x) for x in v.values())
        if isinstance(v, list):
            return len(v) <= 16 and all(check(x) for x in v)
        if isinstance(v, str):
            return len(v) <= 128 and bool(re.fullmatch(r'[A-Za-z0-9_.:/+@-]*', v))
        return v is None or type(v) in (int,float,bool)
    if not check(metadata):
        raise ValueError('pilot_metadata_unverified')
    return data, prompt


def _mode_marker(state, name):
    generation = epoch(state)
    if generation is None: return False
    try: return hmac.compare_digest((Path(state)/name).read_text(encoding='ascii').strip(),generation)
    except (OSError,ValueError): return False

def integration_enabled(state): return _mode_marker(state, INTEGRATION_MARKER) and not _mode_marker(state, MOCK_MARKER)
def mock_enabled(state): return _mode_marker(state, MOCK_MARKER) and not _mode_marker(state, INTEGRATION_MARKER)
def hybrid_enabled(state): return integration_enabled(state) and _mode_marker(state, HYBRID_MARKER)
