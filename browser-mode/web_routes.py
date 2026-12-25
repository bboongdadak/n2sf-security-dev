"""Decide what needs review before reading a ChatGPT message.

Only the proxy can release a request. A read still needs an empty body, and
preparation and session traffic still need the corresponding protocol checks.
"""
import re
from typing import NamedTuple

import auth_routes
from pilot_contract import CONVERSATION as MODERN_PROMPT_PATH, PREPARE, SENTINEL_PREPARE

PROMPT_PATH = '/backend-api/conversation'
_POST = {PROMPT_PATH: 'inspect', MODERN_PROMPT_PATH: 'inspect',
         PREPARE: 'prepare', SENTINEL_PREPARE: 'session'}
_OVERRIDE = ('x-http-method-override', 'x-method-override', 'x-http-method')
_UUID = re.compile(r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}')


def modern_uuid(value):
    return isinstance(value, str) and bool(_UUID.fullmatch(value))


class FilterResult(NamedTuple):
    kind: str
    query_issue: str | None = None
    read_issue: str | None = None


# Common input fields take priority over the shape of their values.
_INPUT = re.compile(
    r'(?:^|[_-])(?:q|query|search|prompts?|messages?|inputs?|text|content|body|payload|'
    r'password|token|email|title|keywords?|question|filename|secret|instructions?|'
    r'notes?|description|data|url|redirect|term|value|comment|address|phone|name)(?:$|[_-])', re.I)
_FIELD = re.compile(r'[A-Za-z][A-Za-z0-9_-]{0,63}')
_COUNT = re.compile(r'(?:^|[_-])(?:count|limit|size|offset|page|index|version|days|hours|weeks|months)$', re.I)
_REF = re.compile(r'(?:^|[_-])(?:id|uuid|after|before)$', re.I)
_SWITCHES = {'true', 'false', 'null', 'none', 'all', 'default', '[]', '%5B%5D'}
# Fixed display values are reusable across menus. Free-form words are not switches.
_DISPLAY = {'compact', 'expanded', 'dense', 'recent', 'list', 'grid', 'summary',
            'sidebar', 'pinned', 'archived', 'web', 'desktop', 'mobile'}
_TYPES = {
    'offset': r'[0-9]{1,6}', 'page': r'[0-9]{1,6}', 'limit': r'[1-9][0-9]?|100',
    'page_size': r'[1-9][0-9]?|100', 'cursor': r'[0-9]{1,6}|' + _UUID.pattern,
    'order': r'updated|created', 'sort': r'updated|created|asc|desc',
    'locale': r'[a-z]{2,3}(?:-[A-Z]{2})?', 'is_archived': r'true|false', 'is_starred': r'true|false',
}
_CACHE = {'v': r'[0-9a-f]{1,32}', '__codex_import_retry': r'[0-9]{13}-[0-9]{1,6}'}

_OPTION_ROLES = {
    'pagination': {'page', 'cursor', 'offset', 'limit', 'start', 'end', 'first', 'last', 'count', 'size'},
    'ordering': {'order', 'sort', 'direction', 'ordering'},
    'time': {'day', 'days', 'date', 'time', 'period', 'interval', 'since', 'timezone'},
    'display': {'view', 'mode', 'type', 'layout', 'display', 'surface', 'style', 'tab', 'format', 'variant', 'kind'},
    'selection': {'filter', 'status', 'filtering', 'group', 'scope', 'category', 'state', 'visibility', 'context'},
    'switch': {'include', 'exclude', 'is', 'show', 'with', 'has', 'enable', 'enabled'},
    'client': {'client', 'device', 'browser', 'platform', 'version', 'app', 'os', 'source', 'origin', 'locale'},
    'reference': {'id', 'uuid', 'ids', 'key', 'ref'},
    'list': {'list', 'pinned', 'starred', 'archived', 'active', 'recent', 'older', 'pills'},
    'lookup': {'q', 'query', 'search', 'title', 'text', 'prompt', 'input', 'message', 'content'},
}


def _words(key):
    return re.sub(r'(?<=[a-z0-9])(?=[A-Z])', '_', key).lower().replace('-', '_')


def option_role(key):
    words = set(_words(key).split('_'))
    return next((k for k, tokens in _OPTION_ROLES.items() if words & tokens), 'unclassified')


def _query_issue(query, *, asset, browser, base, api_read=False):
    if not query or len(query) > 2048:
        return 'query_size'
    fields = [field.partition('=') for field in query.split('&')]
    # Evaluate the whole list shape regardless of parameter order.
    keys = {k for k, _, _ in fields}
    switched = api_read and any(v in ('true', 'false') and option_role(k) == 'switch'
                                for k, _, v in fields)
    paged = switched and {'limit', 'order', 'offset'} <= keys
    seen = set()
    for key, sep, value in fields:
        if not sep or key.lower() in seen:
            return 'invalid_or_duplicate_field'
        seen.add(key.lower())
        if asset:
            if key not in _CACHE or not re.fullmatch(_CACHE[key], value):
                return 'unverified_option'
            continue
        if not _FIELD.fullmatch(key):
            return 'invalid_or_duplicate_field'
        role = _words(key)
        if _INPUT.search(role):
            return 'input_field'
        if key == 'timezone_offset_min':
            if not re.fullmatch(r'-?[0-9]{1,3}', value) or abs(int(value)) > 840:
                return 'timezone_range'
        elif key == 'limit' and switched:
            if not re.fullmatch(r'[1-9][0-9]{0,3}|10000', value):
                return 'option_range'
        elif key in _TYPES:
            if not re.fullmatch(_TYPES[key], value):
                return 'option_range'
        elif _REF.search(role):
            if not modern_uuid(value):
                return 'reference_format'
        elif _COUNT.search(role):
            if not re.fullmatch(r'[0-9]{1,3}', value):
                return 'count_range'
        elif browser and (value in _DISPLAY or value in _SWITCHES):
            continue
        elif api_read and option_role(key) == 'ordering' and 'limit' in keys:
            if value.lower() not in ('asc', 'desc', 'updated', 'created', 'newest', 'oldest'):
                return 'option_range'
        elif api_read and option_role(key) == 'selection' and ('limit' in keys or switched):
            if not re.fullmatch(r'[A-Za-z]{1,24}(?:[_-][A-Za-z]{1,16}){0,2}', value):
                return 'unverified_option'
        elif paged and option_role(key) in ('switch', 'client'):
            if not re.fullmatch(r'[a-z]{1,24}', value):
                return 'unverified_option'
        elif switched and option_role(key) == 'unclassified' and re.fullmatch(r'[0-9]{1,2}|100', value):
            continue
        elif (not browser and base == '/backend-api/models'
              and key in ('iim', 'include_icons', 'is_gizmo') and value in ('true', 'false')):
            continue
        else:
            return 'unverified_option'
    return None


_RESOURCE = {
    'script': {'js', 'mjs'}, 'style': {'css'}, 'font': {'woff', 'woff2', 'ttf', 'otf'},
    'image': {'svg', 'png', 'webp', 'jpg', 'jpeg', 'ico', 'avif', 'gif'},
    'manifest': {'webmanifest'}, 'worker': {'js', 'mjs'}, 'sharedworker': {'js', 'mjs'},
}
_EXTENSIONS = frozenset().union(*_RESOURCE.values())
_SEGMENT = re.compile(r'[A-Za-z0-9_~-][A-Za-z0-9_.~-]{0,159}')
_COLLECTION = re.compile(r'[a-z]+(?:[_-][a-z]+)*')
_SUBMIT = {'prompt', 'prompts', 'message', 'messages', 'input', 'search', 'query',
           'submit', 'send', 'generate', 'completions', 'prepare', 'upload', 'uploads',
           'transcribe', 'transcriptions'}
# Without browser fetch metadata (e.g. a direct navigation), only bootstrap
# resources and existing conversation references have an independent read contract.
_BOOTSTRAP = re.compile(
    r'/(?:favicon\.ico|robots\.txt|unauth-mweb/connectivity-probe|'
    r'backend-api/(?:me|models|conversations|accounts/check(?:/v[0-9]+-[0-9]{4}-[0-9]{2}-[0-9]{2})?)|'
    r'(?:c|backend-api/(?:f/)?conversation)/' + _UUID.pattern + r'/?)?')


def _message_list(parts, query):
    """Only a single bounded page size is valid on this message list."""
    key, _, value = query.partition('=')
    if len(parts) < 4 or key != 'limit' or not re.fullmatch(_TYPES['limit'], value):
        return False
    ref = parts[-2]
    return (all(_COLLECTION.fullmatch(name) for name in parts[1:-2])
            and bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{5,127}', ref))
            and not ref.isdigit() and any(c.isdigit() for c in ref))


def _screen(path, headers):
    base, sep, query = path.partition('?')
    if len(base) > 1024 or not base.startswith('/') or '//' in base or '..' in base:
        return FilterResult('deny', read_issue='invalid_path')
    site = headers.get('sec-fetch-site')
    mode = headers.get('sec-fetch-mode')
    dest = headers.get('sec-fetch-dest')
    browser = site == 'same-origin'
    api_read = (browser and dest == 'empty' and mode in ('cors', 'same-origin')
                and base.startswith(('/backend-api/', '/api/')))
    parts = base.strip('/').split('/') if base != '/' else []
    for i, part in enumerate(parts):
        if not _SEGMENT.fullmatch(part):
            return FilterResult('deny', read_issue='invalid_path')
        # RFC 3986 section 2.3 allows "~" in a resource reference.
        if '~' in part:
            children = parts[i + 1:]
            if (not api_read or i < 2 or (sep and not children)
                    or not all(_COLLECTION.fullmatch(name) for name in children)):
                return FilterResult('deny', read_issue='reference_context')
        if part == 'messages' and i == len(parts) - 1 and api_read and _message_list(parts, query):
            continue
        if _SUBMIT.intersection(part.lower().split('~')):
            return FilterResult('deny', read_issue='input_path')
        if part.lower() == 'conversation' or (i == 0 and part.lower() == 'c'):
            if i + 1 >= len(parts) or not modern_uuid(parts[i + 1]):
                return FilterResult('deny', read_issue='conversation_reference')

    asset = dest in _RESOURCE
    suffix = base.rpartition('.')[2].lower()
    if not any(x is not None for x in (site, mode, dest)):
        asset = suffix in _EXTENSIONS and (
            base.startswith(('/assets/', '/_next/static/', '/unauth-mweb/')) or
            (base.startswith('/cdn/assets/') and re.search(r'[a-f0-9]{8}\.\w+$', base) is not None
             and parts[-2] in ('assets', 'async')))
        if not asset and not _BOOTSTRAP.fullmatch(base):
            return FilterResult('deny', read_issue='missing_fetch_context')
    elif dest == 'document' and mode == 'navigate' and site == 'none':
        if not _BOOTSTRAP.fullmatch(base):
            return FilterResult('deny', read_issue='direct_navigation')
    elif not browser:
        return FilterResult('deny', read_issue='other_origin')
    elif asset:
        if suffix not in _RESOURCE[dest]:
            return FilterResult('deny', read_issue='resource_type')
    elif not ((dest == 'empty' and mode in ('cors', 'same-origin')) or
              (dest == 'document' and mode == 'navigate')):
        return FilterResult('deny', read_issue='fetch_context')

    if sep:
        issue = _query_issue(query, asset=asset, browser=browser, base=base, api_read=api_read)
        if issue:
            return FilterResult('deny', issue)
    return FilterResult('read')


def _upload(method, path, headers):
    if method not in ('POST', 'PUT', 'PATCH'):
        return None
    mime = headers.get('content-type', '').partition(';')[0].strip().lower()
    operation = path.partition('?')[0].rstrip('/').rsplit('/', 1)[-1]
    if mime.startswith('audio/') or operation in ('transcriptions', 'transcribe', 'audio'):
        return 'audio'
    if (operation in ('upload', 'uploads', 'files', 'attachments')
            or mime in ('multipart/form-data', 'application/octet-stream', 'application/pdf',
                        'application/zip', 'application/msword', 'text/csv')
            or mime.startswith(('image/', 'video/', 'application/vnd.openxmlformats-', 'application/vnd.ms-'))
            or 'filename=' in headers.get('content-disposition', '').lower()):
        return 'file'
    return None


def prefilter(method, path, headers=None):
    """One header-only pass. The caller must check the buffered body before release."""
    headers = headers or {}
    upload = _upload(method, path, headers)
    if upload:
        return FilterResult(upload)
    if any(key in headers for key in _OVERRIDE):
        return FilterResult('deny')
    login = auth_routes.prefilter(method, path, headers)
    if login is not None:
        return FilterResult(login)
    if method in ('GET', 'HEAD'):
        return _screen(path, headers)
    if method == 'POST':
        return FilterResult(_POST.get(path, 'deny'))
    return FilterResult('deny')


def route(method, path, headers=None):
    """Keep the provider's string interface for callers that only need the action."""
    return prefilter(method, path, headers).kind
