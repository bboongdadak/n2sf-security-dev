#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
root=$(pwd -P)
export PYTHONPATH="$root/browser-mode:$root/stack/security-engine/src:$root/stack/security-engine/scripts:$root/stack/proxy/src"
export PYTHONDONTWRITEBYTECODE=1 PYTHONUTF8=1
py=${N2SF_DEMO_PYTHON:-${N2SF_BROWSER_PYTHON:-$root/.venv/bin/python}}
[[ -x $py ]] || { echo 'Source runtime-env.sh first, or set N2SF_DEMO_PYTHON.' >&2; exit 1; }
"$py" -m pytest -q -p no:cacheprovider stack/security-engine/tests browser-mode/tests
if command -v node >/dev/null; then
 for f in browser-mode/tests/*.cjs; do node "$f"; done
else
 echo '[NOT RUN] JavaScript: node not available.'
fi
if [[ ${1:-} == --native-dom ]]; then
 "$py" browser-mode/tests/native_mask_chromium.py
 "$py" browser-mode/tests/dashboard_ui_chromium.py
fi
