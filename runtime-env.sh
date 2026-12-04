#!/usr/bin/env bash
# Compatibility helper for low-level developer commands. Prefer python3 n2sf.py.
_n2sf_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
_n2sf_config=$(cd "$_n2sf_root" && python3 -c 'import n2sf; print("\n".join(n2sf.runtime()))') || { unset _n2sf_root; return 1; }
_n2sf_py=${_n2sf_config%%$'\n'*}
_n2sf_mitm=${_n2sf_config#*$'\n'}
export N2SF_BROWSER_PYTHON="$_n2sf_py" N2SF_DEMO_PYTHON="$_n2sf_py"
export N2SF_BROWSER_MITMDUMP="$_n2sf_mitm" N2SF_VERIFY_MITMDUMP="$_n2sf_mitm"
export N2SF_BROWSER_ANALYSIS_TIMEOUT=180 LLM_TIMEOUT_SECONDS=150 LLM_READ_TIMEOUT_SECONDS=140
unset _n2sf_root _n2sf_config _n2sf_py _n2sf_mitm
