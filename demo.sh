#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
python=${N2SF_DEMO_PYTHON:-"$root/.venv/bin/python"}
export N2SF_VERIFY_MITMDUMP=${N2SF_VERIFY_MITMDUMP:-"$root/.proxy-venv/bin/mitmdump"}
export PYTHONPATH="$root/stack/security-engine/src:$root/stack/security-engine/scripts"
export PYTHONDONTWRITEBYTECODE=1 PYTHONUTF8=1
umask 077
if [[ ! -x "$python" ]]; then
    printf 'Python 3.12 실행 환경을 찾지 못했습니다. START-LOCAL-DEMO.md를 확인하세요.\n' >&2
    exit 2
fi
exec "$python" "$root/demo_cli.py" "$@"
