#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
export PYTHONPATH="$root/browser-mode:$root/stack/security-engine/src:$root/stack/security-engine/scripts:$root/stack/proxy/src"
export PYTHONDONTWRITEBYTECODE=1 PYTHONUTF8=1
umask 077
core() { exec python3 "$root/browser-mode/control.py" "$@"; }
# Existing commands retain their interface. _core is used by the session supervisor.
if [[ ${1:-} == _core ]]; then shift; core "$@"; fi
py=${N2SF_BROWSER_PYTHON:-${N2SF_DEMO_PYTHON:-$root/.venv/bin/python}}
mitm=${N2SF_BROWSER_MITMDUMP:-${N2SF_VERIFY_MITMDUMP:-$root/.proxy-venv/bin/mitmdump}}
export N2SF_BROWSER_PYTHON="$py" N2SF_BROWSER_MITMDUMP="$mitm"
# Keep normal start/prepare behavior (including explicit caller environment).
windows_session() {
    local action=$1; shift
    if [[ -z ${WSL_DISTRO_NAME:-} ]] || ! command -v powershell.exe >/dev/null || ! command -v wslpath >/dev/null; then
        echo 'Windows interoperability is unavailable. No CA operation performed.' >&2; return 1
    fi
    local win_script
    win_script=$(wslpath -w "$root/browser-mode/windows/session.ps1")
    exec powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$win_script" -Action "$action" \
        -Distro "$WSL_DISTRO_NAME" -ProjectPath "$root" -PythonPath "$py" -MitmdumpPath "$mitm" "$@"
}
case ${1:-} in
    login)
        [[ $# == 1 ]] || exit 2
        echo 'Sign in from the N2SF extension after [PROTECTED]. Start with python3 n2sf.py browser --demo.' >&2
        exit 2 ;;
    demo)
        if [[ ${2:-} != --accept-temporary-user-trust ]]; then
            echo 'Usage: python3 n2sf.py browser --demo' >&2; exit 2
        fi
        shift 2
        flags=()
        while (( $# )); do
            flag=$1; shift
            case "$flag" in
                --track-b-demo) flags+=(-EnableTrackBDemo) ;;
                --route-diagnostics) flags+=(-RouteDiagnostics) ;;
                --hybrid) flags+=(-HybridReview) ;;
                --paid-key-ref)
                    [[ ${1:-} =~ ^[1-9][0-9]*:[0-9]+$ ]] || exit 2
                    flags+=(-PaidKeyRef "$1"); shift ;;
                *) echo 'Unknown Browser Mode option.' >&2; exit 2 ;;
            esac
        done
        [[ -x $py && -x $mitm ]] || { echo 'Runtime missing; run python3 n2sf.py setup or configure.' >&2; exit 1; }
        windows_session Start -AcceptTemporaryUserTrust -ModelName "${LLM_MODEL:-qwen3:4b-instruct-2507-q4_K_M}" "${flags[@]}" ;;
    stop)
        [[ $# == 1 ]] || { echo 'Usage: bash browser.sh stop' >&2; exit 2; }
        if [[ -n ${WSL_DISTRO_NAME:-} ]]; then windows_session Stop; else core stop; fi ;;
    recover)
        [[ $# == 1 ]] || exit 2
        windows_session Recover ;;
    session-status)
        [[ $# == 1 ]] || exit 2
        windows_session Status ;;
    *) core "$@" ;;
esac
