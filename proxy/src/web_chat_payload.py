"""Narrow text-only envelopes for the local browser DLP proxy.

These private web formats can change independently of the providers' public APIs.
Unsupported shapes raise before the request is evaluated or forwarded. No HTTP
headers, cookies, account credentials or upstream connections are needed here.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import quote_plus, unquote_plus


class UnsupportedChatPayload(ValueError):
    """The current user text cannot be bound unambiguously to a supported body."""


_UUID = r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}"
_CLAUDE = re.compile(
    rf"/api/organizations/{_UUID}/chat_conversations/({_UUID})/completion"
)
_EMPTY_CLAUDE_CHAT = re.compile(rf"/api/organizations/{_UUID}/chat_conversations")
_STREAM = "/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate"
_GEMINI = re.compile(r"(?:/u/[0-9]+)?" + re.escape(_STREAM))
_CHATGPT = {"/backend-api/conversation", "/backend-api/f/conversation"}
_LANGUAGE = re.compile(r"[a-z]{2,3}(?:-[A-Za-z0-9]{2,8})*")
_MAX_BODY = 512 * 1024


def _require(condition: object) -> None:
    if not condition:
        raise UnsupportedChatPayload("unsupported_web_chat_payload")


def is_chat_path(host: str, path: str) -> bool:
    path = path.partition("?")[0]
    if host == "chatgpt.com":
        return path in _CHATGPT
    if host == "claude.ai":
        return _CLAUDE.fullmatch(path) is not None
    return host == "gemini.google.com" and _GEMINI.fullmatch(path) is not None


def is_chat_setup(host: str, path: str, content_type: str, body: bytes) -> bool:
    """An exact, content-free POST that can precede a chat submission."""
    chatgpt = (
        host == "chatgpt.com" and path == "/backend-api/sentinel/chat-requirements"
    )
    claude = host == "claude.ai" and _EMPTY_CLAUDE_CHAT.fullmatch(path) is not None
    if not (chatgpt or claude) or len(body) > 2048:
        return False
    if chatgpt and not body and not content_type:
        return True
    if not _media_type(content_type, "application/json"):
        return False
    if chatgpt and not body:
        return True
    try:
        obj = _load(body.decode("utf-8"))
        if chatgpt:
            return obj == {}
        flags = ("is_temporary", "include_conversation_preferences")
        _keys(obj, "uuid name " + " ".join(flags))
        return (
            isinstance(obj.get("uuid"), str)
            and re.fullmatch(_UUID, obj["uuid"]) is not None
            and obj.get("name") == ""
            and all(type(obj[key]) is bool for key in flags if key in obj)
        )
    except (ValueError, TypeError, RecursionError):
        return False


def _media_type(content_type: str, expected: str) -> bool:
    media_type, *parameters = (part.strip().lower() for part in content_type.split(";"))
    return media_type == expected and all(
        part in ("charset=utf-8", 'charset="utf-8"') for part in parameters
    )


def _object(pairs: list[tuple[str, object]]) -> dict:
    obj = dict(pairs)
    _require(len(obj) == len(pairs))
    return obj


def _load(text: str):
    return json.loads(text, object_pairs_hook=_object, parse_constant=_bad_constant)


def _bad_constant(_value: str):
    raise UnsupportedChatPayload("invalid_json_number")


def _dump(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"))


def _text(value: object) -> str:
    _require(isinstance(value, str) and value.strip() and "\x00" not in value)
    value.encode("utf-8", errors="strict")
    return value


def _changes_existing(root, path: tuple[str | int, ...], value):
    if not path:
        return value
    copied = root.copy()
    first, *rest = path
    copied[first] = _changes_existing(root[first], tuple(rest), value)
    return copied


def _mirrors_text(node: object, prompt: str) -> bool:
    if isinstance(node, dict):
        return any(_mirrors_text(value, prompt) for value in node.values())
    if isinstance(node, list):
        return any(_mirrors_text(value, prompt) for value in node)
    return isinstance(node, str) and (
        node == prompt or (len(prompt) >= 6 and prompt in node)
    )


@dataclass(frozen=True, repr=False)
class WebChatPayload:
    prompt: str
    conversation_id: str | None
    _render: Callable[[str], bytes] = field(repr=False)

    def replace(self, replacement: str) -> bytes:
        try:
            replacement = _text(replacement)
            _require(replacement != self.prompt)
            return self._render(replacement)
        except (ValueError, RecursionError, OverflowError):
            raise UnsupportedChatPayload("invalid_masked_prompt") from None


def _bind(root, path, conversation_id, render) -> WebChatPayload:
    value = root
    for key in path:
        value = value[key]
    prompt = _text(value)
    _require(not _mirrors_text(_changes_existing(root, path, None), prompt))
    return WebChatPayload(
        prompt,
        conversation_id,
        lambda text: render(_changes_existing(root, path, text)),
    )


def _keys(obj, allowed: str) -> None:
    _require(isinstance(obj, dict) and obj.keys() <= set(allowed.split()))


def _empty(obj, names: str) -> None:
    for name in names.split():
        _require(obj.get(name) in (None, [], {}))


def _short_identifier(text: object) -> bool:
    return (
        isinstance(text, str)
        and re.fullmatch(r"[A-Za-z0-9_./:+-]{1,128}", text) is not None
    )


def _scalars(obj, names: str) -> None:
    for name in names.split():
        value = obj.get(name)
        _require(
            value is None
            or type(value) in (int, bool)
            or (type(value) is float and math.isfinite(value))
            or _short_identifier(value)
        )


def _json_bytes(obj) -> bytes:
    return _dump(obj).encode("ascii")


def _chatgpt(body: str) -> WebChatPayload:
    obj = _load(body)
    scalar_settings = (
        "model timezone timezone_offset_min enable_message_followups supports_buffering "
        "paragen_cot_summary_display_override force_stream_rate client_reported_search_source "
        "conversation_origin history_and_training_disabled client_prepare_state"
    )
    empty_settings = "system_hints attachments files suggestions"
    _keys(
        obj,
        "action messages parent_message_id conversation_id conversation_mode "
        "client_contextual_info supported_encodings "
        + scalar_settings
        + " "
        + empty_settings,
    )
    _require(obj.get("action") == "next")
    _empty(obj, empty_settings)
    _scalars(obj, scalar_settings)
    _require(obj.get("conversation_mode") in (None, {"kind": "primary_assistant"}))
    _require(obj.get("supported_encodings") in (None, [], ["v1"]))
    for id_key in ("parent_message_id", "conversation_id"):
        value = obj.get(id_key)
        _require(
            value is None or (isinstance(value, str) and re.fullmatch(_UUID, value))
        )
    context = obj.get("client_contextual_info", {})
    context_fields = (
        "app_name is_dark_mode page_height page_width pixel_ratio screen_height screen_width "
        "time_since_loaded"
    )
    _keys(context, context_fields)
    _scalars(context, context_fields)
    messages = obj.get("messages")
    _require(isinstance(messages, list) and len(messages) == 1)
    msg = messages[0]
    _keys(msg, "id author create_time content metadata")
    _require(msg.get("author") == {"role": "user"})
    if "id" in msg:
        _require(isinstance(msg["id"], str) and re.fullmatch(_UUID, msg["id"]))
    if "create_time" in msg:
        _require(
            type(msg["create_time"]) in (float, int)
            and math.isfinite(msg["create_time"])
        )
    metadata = msg.get("metadata", {})
    empty_meta = "attachments developer_mode_connector_ids selected_sources selected_github_repos"
    _keys(metadata, "serialization_metadata " + empty_meta)
    _empty(metadata, empty_meta)
    serial = metadata.get("serialization_metadata", {})
    _keys(serial, "custom_symbol_offsets")
    _empty(serial, "custom_symbol_offsets")
    content = msg.get("content")
    _keys(content, "content_type parts")
    _require(content.get("content_type") == "text")
    parts = content.get("parts")
    _require(isinstance(parts, list) and len(parts) == 1)
    return _bind(
        obj,
        ("messages", 0, "content", "parts", 0),
        obj.get("conversation_id"),
        _json_bytes,
    )


def _claude(body: str, path: str) -> WebChatPayload:
    obj = _load(body)
    empty_settings = "attachments files sync_sources tools personalized_styles"
    scalar_settings = "timezone locale model rendering_mode"
    _keys(obj, "prompt parent_message_uuid " + scalar_settings + " " + empty_settings)
    _empty(obj, empty_settings)
    _scalars(obj, scalar_settings)
    parent = obj.get("parent_message_uuid")
    _require(
        parent is None or (isinstance(parent, str) and re.fullmatch(_UUID, parent))
    )
    return _bind(obj, ("prompt",), _CLAUDE.fullmatch(path).group(1), _json_bytes)


def _flag_tree(item) -> bool:
    if isinstance(item, list):
        return all(_flag_tree(child) for child in item)
    return item is None or item == "" or type(item) in (bool, int)


def _gemini(body: str) -> WebChatPayload:
    # Leave the other form value opaque. In particular, never decode it or
    # supply it to the engine. A mask replaces only the f.req form value.
    fields = body.split("&")
    names = [field.partition("=")[0] for field in fields]
    _require(
        set(names) <= {"f.req", "at"}
        and names.count("f.req") == 1
        and len(set(names)) == len(names)
        and all("=" in item for item in fields)
    )
    index = names.index("f.req")
    encoded = fields[index].partition("=")[2]
    _require(not re.search(r"%(?![a-fA-F0-9]{2})", encoded))
    envelope = _load(unquote_plus(encoded, encoding="utf-8", errors="strict"))
    _require(isinstance(envelope, list) and len(envelope) == 2 and envelope[0] is None)
    _require(isinstance(envelope[1], str))
    inner = _load(envelope[1])
    _require(isinstance(inner, list) and 1 <= len(inner) <= 128)
    message = inner[0]
    _require(isinstance(message, list) and 1 <= len(message) <= 8)
    _require(all(item in (None, 0, "") for item in message[1:]))
    if len(inner) > 1:
        locale = inner[1]
        _require(
            isinstance(locale, list)
            and len(locale) == 1
            and isinstance(locale[0], str)
            and _LANGUAGE.fullmatch(locale[0])
        )
    conversation_id = None
    if len(inner) > 2 and inner[2] is not None:
        state = inner[2]
        _require(isinstance(state, list) and len(state) <= 3)
        for value, prefix in zip(state, ("c_", "r_", "rc_")):
            _require(
                value in (None, "")
                or (
                    isinstance(value, str)
                    and re.fullmatch(prefix + r"[a-fA-F0-9]{8,64}", value)
                )
            )
        conversation_id = state[0] if state and state[0] else None
    _require(all(_flag_tree(item) for item in inner[3:]))

    def render(updated) -> bytes:
        updated_fields = fields.copy()
        updated_fields[index] = "f.req=" + quote_plus(_dump([None, _dump(updated)]))
        return "&".join(updated_fields).encode("ascii")

    return _bind(inner, (0, 0), conversation_id, render)


def parse_chat(host: str, path: str, content_type: str, body: bytes) -> WebChatPayload:
    _require(is_chat_path(host, path) and 0 < len(body) <= _MAX_BODY)
    path = path.partition("?")[0]
    try:
        if host == "gemini.google.com":
            _require(_media_type(content_type, "application/x-www-form-urlencoded"))
            return _gemini(body.decode("ascii"))
        _require(_media_type(content_type, "application/json"))
        text = body.decode("utf-8")
        return _chatgpt(text) if host == "chatgpt.com" else _claude(text, path)
    except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
        raise UnsupportedChatPayload("unsupported_web_chat_payload") from None
