"""Local manager password for Browser Mode. Only the WSL terminal can enroll it."""
import getpass
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import time
import unicodedata
import warnings

FILENAME = 'admin-password'
ITERATIONS = 600_000
MAX_ATTEMPTS = 5
COOLDOWN = 60


def _private(path, *, directory=False):
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('관리자 비밀번호 저장 위치와 접근 권한을 확인하세요.')


def _read(state):
    _private(state, directory=True)
    path = state / FILENAME
    try:
        _private(path)
    except FileNotFoundError:
        return None
    with path.open('r', encoding='ascii') as file:
        data = file.read(256)
    if not re.fullmatch(r'pbkdf2-sha256\$%d\$[0-9a-f]{32}\$[0-9a-f]{64}' % ITERATIONS, data):
        raise ValueError('관리자 비밀번호 설정 파일을 읽을 수 없습니다.')
    return data


def _derive(value, salt):
    data = unicodedata.normalize('NFC', value).encode('utf-8')
    return hashlib.pbkdf2_hmac('sha256', data, salt, ITERATIONS).hex()


def _matches(record, value):
    _, _, salt, expected = record.split('$')
    return hmac.compare_digest(_derive(value, bytes.fromhex(salt)), expected)


def _prompt(label):
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        try:
            return getpass.getpass(label)
        except (getpass.GetPassWarning, EOFError):
            raise ValueError('비밀번호를 숨길 수 있는 WSL 터미널에서 실행하세요.') from None


def configure_password(state):
    state = Path(state)
    state.mkdir(parents=True, mode=0o700, exist_ok=True)
    existing = _read(state)
    if existing and not _matches(existing, _prompt('현재 관리자 비밀번호를 입력하세요. ')):
        raise ValueError('현재 관리자 비밀번호가 일치하지 않습니다.')
    password = _prompt('새 관리자 비밀번호를 입력하세요. 15자 이상 128자 이하입니다. ')
    if not 15 <= len(unicodedata.normalize('NFC', password)) <= 128 or len(password) > 256 or not password.strip():
        raise ValueError('공백만 사용할 수 없습니다. 15자 이상 128자 이하로 입력하세요.')
    if password != _prompt('같은 비밀번호를 한 번 더 입력하세요. '):
        raise ValueError('새 비밀번호가 일치하지 않습니다.')
    salt = secrets.token_bytes(16)
    record = '$'.join(('pbkdf2-sha256', str(ITERATIONS), salt.hex(), _derive(password, salt)))
    tmp = tempfile.NamedTemporaryFile(dir=state, mode='w', encoding='ascii', delete=False)
    path = Path(tmp.name)
    try:
        with tmp:
            tmp.write(record)
        if existing is None:
            os.link(path, state / FILENAME)
        elif _read(state) == existing:
            os.replace(path, state / FILENAME)
        else:
            raise ValueError('관리자 비밀번호 설정이 변경됐습니다. 다시 시도하세요.')
    finally:
        path.unlink(missing_ok=True)
    print('관리자 비밀번호를 저장했습니다. 시연용 Chrome 확장 팝업에서 사용하세요.')


class AdminPassword:
    """Limit guesses across all tabs and reconnections to this running gateway."""

    def __init__(self, state, clock=time.monotonic):
        self.state, self.clock = Path(state), clock
        self.failures = 0
        self.blocked_until = 0

    def verify(self, value):
        if self.clock() < self.blocked_until:
            return 'rate_limited'
        try:
            record = _read(self.state)
            if record is None:
                return 'setup_required'
            if isinstance(value, str) and 0 < len(value) <= 256 and _matches(record, value):
                self.failures = 0
                return 'ok'
        except (OSError, ValueError):
            return 'admin_unavailable'
        self.failures += 1
        if self.failures >= MAX_ATTEMPTS:
            self.failures = 0
            self.blocked_until = self.clock() + COOLDOWN
            return 'rate_limited'
        return 'wrong_password'
