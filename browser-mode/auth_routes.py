"""Bounded ChatGPT login and cookie controls. Never choose for the user."""
import re
from urllib.parse import parse_qsl

SITE = 'https://chatgpt.com'
START = {'/api/auth/signin', '/api/auth/signin/openai', '/api/auth/signin/auth0'}
CALLBACK = {'/api/auth/callback/openai', '/api/auth/callback/auth0'}
PAGES = {'/auth/login', '/api/auth/signin', '/api/auth/signout'}
LOOKUPS = {'/api/auth/session', '/api/auth/providers', '/api/auth/csrf'}
SOCIAL_LOGIN = '/auth/login_with'
CONSENT = '/unauth-mweb/privacy'
FORM = 'application/x-www-form-urlencoded'
MAX_FORM = 8192
MAX_CONSENT = 512
_UUID = re.compile(r'[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}')
_TOKEN = re.compile(r'[A-Za-z0-9._~+/=-]{1,4096}')


def category(base):
    if base == CONSENT:
        return 'cookie_consent'
    if base == SOCIAL_LOGIN:
        return 'login_social'
    if base in START or base == '/auth/login':
        return 'login_start'
    if base in CALLBACK:
        return 'login_callback'
    if base == '/api/auth/session':
        return 'login_status'
    if base in LOOKUPS or base == '/api/auth/signout':
        return 'login_control'
    if base.startswith(('/api/auth/', '/auth/')):
        return 'login_unknown'
    return None


def _fields(raw):
    # Reject duplicates, malformed escapes, ambiguous delimiters and decoded controls.
    if len(raw) > MAX_FORM or not raw.isascii() or ';' in raw or re.search(r'%(?![0-9a-fA-F]{2})', raw):
        raise ValueError('invalid_auth_fields')
    pairs = parse_qsl(raw, keep_blank_values=True, strict_parsing=True, errors='strict', max_num_fields=12)
    fields = dict(pairs)
    if len(fields) != len(pairs) or any(not v or not v.isprintable() for v in fields.values()):
        raise ValueError('invalid_auth_fields')
    return fields


def _landing(value):
    return value in ('/', SITE, SITE + '/', '/auth/login', SITE + '/auth/login')


def _start_options(fields):
    for key, value in fields.items():
        if key in ('ext-oai-did', 'auth_session_logging_id'):
            if not _UUID.fullmatch(value):
                return False
        elif key == 'login_hint':
            if len(value) > 254 or not re.fullmatch(r'[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}', value):
                return False
        elif key == 'prompt':
            if value not in ('login', 'select_account', 'none'):
                return False
        elif key == 'screen_hint':
            if value not in ('login', 'login_or_signup'):
                return False
        elif key in ('callbackUrl', 'next', 'returnTo'):
            if not _landing(value):
                return False
        else:
            return False
    return True


def _google_options(fields, *, entry):
    # The browser supplies the device ID on navigation, not on the following sign-in POST.
    common = {'connection', 'screen_hint', 'ext-web-mobile-direct-social-login', 'auth_session_logging_id'}
    required = common | ({'callback_path', 'ext-oai-did'} if entry else {'prompt'})
    if (set(fields) != required or fields['connection'] != 'google-oauth2'
            or fields['screen_hint'] != 'login_or_signup'
            or fields['ext-web-mobile-direct-social-login'] not in ('true', 'false')
            or not _UUID.fullmatch(fields['auth_session_logging_id'])):
        return False
    if entry:
        return _landing(fields['callback_path']) and bool(_UUID.fullmatch(fields['ext-oai-did']))
    return fields['prompt'] == 'login'


def _callback(fields):
    if set(fields) - {'code', 'state', 'scope', 'session_state', 'iss'}:
        return False
    if not all(_TOKEN.fullmatch(fields.get(key, '')) for key in ('code', 'state')):
        return False
    if 'session_state' in fields and not _TOKEN.fullmatch(fields['session_state']):
        return False
    if 'iss' in fields and fields['iss'] not in ('https://auth.openai.com/', 'https://auth.openai.com',
                                                'https://auth0.openai.com/', 'https://auth0.openai.com'):
        return False
    return 'scope' not in fields or bool(re.fullmatch(r'[A-Za-z0-9_.:/ -]{1,512}', fields['scope']))


def prefilter(method, path, headers):
    """Return None only when the regular screen or prompt policy should decide."""
    base, sep, query = path.partition('?')
    site = headers.get('sec-fetch-site')
    mode = headers.get('sec-fetch-mode')
    dest = headers.get('sec-fetch-dest')
    navigation = (method == 'GET' and mode == 'navigate' and dest == 'document'
                  and site in ('same-origin', 'same-site', 'cross-site', 'none'))
    if path == '/' and navigation:
        return 'read'
    if not category(base):
        return None
    if sep and not query:
        return 'deny'
    try:
        fields = _fields(query)
    except ValueError:
        return 'deny'
    same_api = (site == 'same-origin' and mode in ('cors', 'same-origin') and dest == 'empty')
    if base in LOOKUPS and method in ('GET', 'HEAD') and not fields:
        if same_api or (base == '/api/auth/session' and site is mode is dest is None):
            return 'read'
    if base == SOCIAL_LOGIN:
        if (navigation and site == 'same-origin' and headers.get('sec-fetch-user') == '?1'
                and _google_options(fields, entry=True)):
            return 'read'
        return 'deny'
    if base in PAGES and navigation and _start_options(fields):
        return 'read'
    if base in CALLBACK and navigation and _callback(fields):
        return 'read'
    if method == 'POST' and (base in START or base in ('/api/auth/signout', CONSENT)):
        if not same_api or headers.get('origin') != SITE:
            return 'deny'
        mime, _, params = headers.get('content-type', '').partition(';')
        if mime.strip().lower() != FORM:
            return 'deny'
        if base == CONSENT:
            if not sep and mode == 'cors' and params.strip().lower() in ('', 'charset=utf-8'):
                return 'consent'
            return 'deny'
        if base == '/api/auth/signin/openai' and _google_options(fields, entry=False):
            return 'auth'
        if (base in START and _start_options(fields)) or (base == '/api/auth/signout' and not fields):
            return 'auth'
    return 'deny'


def valid_form(raw):
    """Only login controls can use this path. Do not forward arbitrary form fields."""
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_FORM:
        return False
    try:
        fields = _fields(raw.decode('ascii'))
    except ValueError:
        return False
    if set(fields) - {'csrfToken', 'callbackUrl', 'json', 'redirect'}:
        return False
    return (bool(_TOKEN.fullmatch(fields.get('csrfToken', '')))
            and _landing(fields.get('callbackUrl', '/'))
            and fields.get('json', 'true') in ('true', 'false')
            and fields.get('redirect', 'true') in ('true', 'false'))


def valid_consent(raw):
    """Accept only the logged-out cookie banner's five form fields."""
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_CONSENT:
        return False
    try:
        fields = _fields(raw.decode('ascii'))
    except ValueError:
        return False
    return (set(fields) == {'action', 'returnTo', 'oai-session-id', 'chat_cookie_banner', 'consent_response'}
            and fields['action'] in ('accept', 'reject')
            and fields['returnTo'] == '/'
            and bool(_UUID.fullmatch(fields['oai-session-id']))
            and fields['chat_cookie_banner'] in ('0', '1')
            and fields['consent_response'] in ('0', '1'))
