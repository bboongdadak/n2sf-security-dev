"""Start and send to one guarded WSL demo session."""

import argparse
import json
import os
import re
import signal
import socket
import subprocess
import sys
from pathlib import Path
from tempfile import mkdtemp
from threading import Event
from time import monotonic, sleep
from uuid import UUID

import httpx
from local_synthetic_demo import check_ollama, check_ports
from pydantic import ValidationError
from security_engine.api.admin_policy import load_classification_policy
from security_engine.core.llm import OllamaSettings
from security_engine.storage.admin import admin_request_id
from security_engine.synthetic_delivery.config import load_policy
from security_engine.synthetic_delivery.protocol import (
    HOST,
    MAX_CHAT_BYTES,
    RECEIVER_PORT,
    Chat,
)
from security_engine.synthetic_delivery.runtime import (
    _listen,
    local_analysis,
    run_services,
)
from synthetic_delivery import FIXTURES, call_proxy

ROOT = Path(__file__).resolve().parent
RUNS = ROOT / "runs"
SESSION_NAME = re.compile(r"run-[a-z0-9_]{8}")
VIEWER = ROOT / "showcase_api.py"
PROXY = (
    ROOT / "stack" / "security-engine" / "scripts" / "run_synthetic_delivery_proxy.py"
)
LABELS = {"ALLOW": "허용", "MASK": "마스킹", "BLOCK": "차단", "HOLD": "보류"}
REASONS = {
    "open_grade_allowed": "공개 승인과 결합 검사 통과",
    "replacement_approved": "마스킹본 재검사 통과",
    "combination_grade_restricted": "같은 수신자에게 먼저 전달된 정보와 결합 위험",
    "analysis_unavailable": "필수 분석 또는 공개 판정 근거 미확인",
    "analysis_incomplete": "필수 분석 일부 미완료",
    "original_grade_restricted": "원본 등급 제한",
}
DELIVERY = {
    "confirmed": "수신 확인",
    "not_forwarded": "전송 없음",
    "unconfirmed": "수신 미확인",
}


class UserError(Exception):
    pass


def process_stamp(pid: int, expected_script: Path) -> str | None:
    if type(pid) is not int or pid < 2:
        return None
    proc = Path(f"/proc/{pid}")
    try:
        args = (proc / "cmdline").read_bytes().split(b"\0")
        fields = (proc / "stat").read_text().rsplit(")", maxsplit=1)[1].split()
    except (OSError, IndexError):
        return None
    if fields[0] != "Z" and os.fsencode(expected_script) in args:
        return fields[19]  # Linux proc field 22, start time since boot
    return None


def selected_session(name: str | None):
    if RUNS.is_symlink():
        raise UserError("runs 폴더가 심볼릭 링크입니다.")
    if name is not None and not SESSION_NAME.fullmatch(name):
        raise UserError("시작 화면에 표시된 실행 이름을 --session에 넣어 주세요.")
    candidates = [RUNS / name] if name else sorted(RUNS.glob("run-*"))
    active = []
    for directory in candidates:
        if directory.is_symlink() or not directory.is_dir():
            continue
        try:
            if (
                directory.stat().st_uid != os.getuid()
                or directory.stat().st_mode & 0o077
            ):
                continue
            manifest = json.loads((directory / "active.json").read_text())
            path = (directory / "session").resolve(strict=True)
            if path.parent != directory.resolve() or not path.is_dir():
                continue
            owner = process_stamp(manifest["pid"], Path(__file__).resolve())
            viewer = process_stamp(manifest["viewer_pid"], VIEWER)
            proxy = process_stamp(manifest["proxy_pid"], PROXY)
            if (
                not owner
                or owner != manifest["started"]
                or not viewer
                or viewer != manifest["viewer_started"]
                or not proxy
                or proxy != manifest["proxy_started"]
            ):
                continue
            ports = json.loads((path / "ports.json").read_text())
            port = manifest["dashboard_port"]
            if (
                type(port) is not int
                or not 1 <= port <= 65535
                or type(ports["proxy"]) is not int
                or not 1 <= ports["proxy"] <= 65535
                or ports["proxy"] != manifest["proxy_port"]
            ):
                continue
            active.append((path, port, manifest))
        except (OSError, ValueError, KeyError, TypeError):
            continue
    if not active:
        raise UserError(
            "이 폴더에 실행 중인 데모가 없습니다. 첫 터미널에서 bash demo.sh를 실행하세요."
        )
    if len(active) > 1:
        names = ", ".join(path.parent.name for path, _, _ in active)
        raise UserError(
            f"실행 중인 데모가 여러 개입니다. --session으로 하나를 지정하세요. {names}"
        )
    return active[0]


def stop_viewer(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def start(port: int, stopped: Event) -> int:
    if not 1 <= port <= 65535:
        raise UserError("대시보드 포트는 1에서 65535 사이여야 합니다.")
    settings = OllamaSettings.from_env()
    mitmdump = Path(os.environ["N2SF_VERIFY_MITMDUMP"]).absolute()
    if not all(
        os.access(path, os.X_OK) for path in (mitmdump, mitmdump.with_name("python"))
    ):
        raise UserError(
            "mitmdump 실행 환경을 찾지 못했습니다. START-LOCAL-DEMO.md를 확인하세요."
        )
    if RUNS.is_symlink():
        raise UserError(
            "runs 폴더가 심볼릭 링크입니다. 새로 푼 데모 폴더에서 실행하세요."
        )
    try:
        digest = check_ollama(settings)
        check_ports({"수신기": RECEIVER_PORT, "대시보드": port})
    except (httpx.HTTPError, ValueError) as error:
        if isinstance(error, ValueError) and "포트" in str(error):
            raise UserError(str(error)) from None
        raise UserError(
            "루프백 Ollama에서 선택한 로컬 모델을 확인할 수 없습니다."
        ) from None
    RUNS.mkdir(mode=0o700, exist_ok=True)
    directory = Path(mkdtemp(prefix="run-", dir=RUNS))
    manifest = directory / "active.json"
    base = f"http://{HOST}:{port}"
    generalized = os.environ.get("N2SF_TRACK_B_GENERAL") == "1"
    prefix = "general" if generalized else "mask"
    policy = load_policy(FIXTURES / f"{prefix}-policy.json")
    classification = load_classification_policy(FIXTURES / f"{prefix}-classification.json")
    if generalized:
        print("합성 데이터 유형 정책 모드 · 테스트 범위 내 시스템명 고유성 가정", flush=True)
    print(f"로컬 모델 {settings.model} ({digest[:12]})", flush=True)
    with (
        _listen(port) as viewer_socket,
        run_services(
            directory=directory / "session",
            mitmdump=mitmdump,
            policy=policy,
            classification=classification,
            analyze=local_analysis(settings, structured_ip=True),
            proxy_port=0,
            decision_port=0,
            admin_port=0,
            dashboard_dir=ROOT / "dashboard" / "dist",
        ) as services,
        (directory / "dashboard.log").open("wb") as log,
    ):
        viewer_socket.listen(socket.SOMAXCONN)
        fd = viewer_socket.fileno()
        viewer = subprocess.Popen(
            [sys.executable, str(VIEWER), str(services.directory), str(port), str(fd)],
            pass_fds=(fd,),
            cwd=ROOT,
            stdout=log,
            stderr=log,
        )
        try:
            with httpx.Client(trust_env=False, timeout=1) as client:
                # Probe the startup route without sending a message.
                deadline = monotonic() + 10
                while (
                    monotonic() < deadline
                    and viewer.poll() is None
                    and not stopped.is_set()
                ):
                    try:
                        reply = client.get(base + "/api/console/requests")
                        if reply.status_code == 200 and reply.json() == {"items": []}:
                            break
                    except (httpx.HTTPError, ValueError):
                        pass
                    sleep(0.15)
                else:
                    if stopped.is_set():
                        return 130
                    raise UserError(
                        "팀 대시보드가 시작되지 않았습니다. 실행 폴더의 dashboard.log를 확인하세요."
                    )
            stamp = process_stamp(os.getpid(), Path(__file__).resolve())
            viewer_stamp = process_stamp(viewer.pid, VIEWER)
            proxy_stamp = process_stamp(services.proxy_pid, PROXY)
            if not stamp or not viewer_stamp or not proxy_stamp:
                raise UserError("실행 프로세스 정보를 확인할 수 없습니다.")
            ready = directory / "ready.tmp"
            ready.write_text(
                json.dumps(
                    {
                        "pid": os.getpid(),
                        "started": stamp,
                        "viewer_pid": viewer.pid,
                        "viewer_started": viewer_stamp,
                        "dashboard_port": port,
                        "proxy_port": services.proxy_port,
                        "proxy_pid": services.proxy_pid,
                        "proxy_started": proxy_stamp,
                    }
                )
            )
            ready.replace(manifest)
            print(f"팀 대시보드 {base}/", flush=True)
            print(f"실행 이름 {directory.name}", flush=True)
            print("N2SF 입력 콘솔 준비 완료" if os.environ.get("N2SF_SINGLE_CLI")=="1" else "두 번째 터미널에서 bash demo.sh --send · 종료 Ctrl+C", flush=True)
            while viewer.poll() is None and services.proxy_active():
                if stopped.wait(0.25):
                    return 0
            raise UserError("이 데모의 프록시 또는 팀 대시보드가 종료됐습니다.")
        finally:
            manifest.unlink(missing_ok=True)
            stop_viewer(viewer)


def send(name: str | None) -> int:
    path, port, manifest = selected_session(name)
    if sys.stdin.isatty():
        print("보낼 문장: ", end="", flush=True)
    text = sys.stdin.readline(MAX_CHAT_BYTES + 2).removesuffix("\n")
    if not text.strip():
        raise UserError("입력이 비어 있어 전송하지 않았습니다.")
    policy = load_policy(FIXTURES / "mask-policy.json")
    publisher = next(item for item in policy.registrations if item.name == "publisher")
    try:
        chat = Chat(prompt=text, conversation_id=publisher.conversation_id)
    except ValidationError:
        raise UserError("문장이 데모의 요청 크기 한도를 넘었습니다.") from None
    if selected_session(path.parent.name) != (path, port, manifest):
        raise UserError("입력하는 동안 데모가 종료됐거나 바뀌었습니다.")
    base = f"http://{HOST}:{port}"
    try:
        print("[*] 분석 중...", flush=True)
        response = call_proxy(path, publisher.name, chat, port=manifest["proxy_port"])
        rid = str(admin_request_id(response.json()["request_id"]))
        UUID(rid)
    except (httpx.HTTPError, KeyError, OSError, ValueError, TypeError):
        raise UserError(
            "프록시에서 요청 ID를 확인하지 못했습니다. 다시 보내기 전에 대시보드에서 전송 상태를 확인하세요."
        ) from None
    link = f"{base}/?request={rid}"
    try:
        with httpx.Client(trust_env=False, timeout=4) as client:
            detail = client.get(f"{base}/api/console/requests/{rid}")
            detail.raise_for_status()
            data = detail.json()
        if data["request"]["request_id"] != rid:
            raise ValueError
        message = data["demo_message"]
        action, reason, delivery = (
            message[key] for key in ("action", "reason_code", "delivery")
        )
    except (httpx.HTTPError, KeyError, TypeError, ValueError):
        raise UserError(
            f"판정 상세를 읽지 못했습니다. 요청 ID {rid} · {link}"
        ) from None
    colors = {
        "ALLOW": "\033[92m",
        "BLOCK": "\033[91m",
        "MASK": "\033[93m",
        "HOLD": "\033[93m",
    }
    labels = {
        "ALLOW": "전송 허용",
        "BLOCK": "전송 차단",
        "MASK": "마스킹 처리",
        "HOLD": "전송 보류",
    }
    color = colors.get(action, "") if sys.stdout.isatty() else ""
    reset = "\033[0m" if color else ""

    print(f"{color}[{action}] {labels.get(action, '미확인')}{reset}")

    if action != "ALLOW":
        print(f"사유: {REASONS.get(reason, reason)}")

    if delivery == "unconfirmed":
        print("주의: 실제 수신 여부 미확인")

    return 0 if action in LABELS else 1


def main():
    parser = argparse.ArgumentParser(description="N2SF 로컬 합성 메시지 데모")
    parser.add_argument(
        "--send", action="store_true", help="표준 입력의 한 문장을 로컬 프록시로 전송"
    )
    parser.add_argument("--session", help="--send에 사용할 실행 이름")
    parser.add_argument(
        "--dashboard-port", type=int, default=28879, help="로컬 팀 대시보드 포트"
    )
    args = parser.parse_args()
    if args.session and not args.send:
        parser.error("--session은 --send와 함께 사용하세요.")
    if sys.version_info[:2] != (3, 12):
        raise UserError("Python 3.12가 필요합니다.")
    if args.send:
        return send(args.session)
    stopped = Event()
    signal.signal(signal.SIGINT, lambda *_: stopped.set())
    signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    return start(args.dashboard_port, stopped)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except UserError as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(2) from None
    except KeyboardInterrupt:
        print(
            "\n중단했습니다. 요청을 이미 보냈다면 팀 대시보드에서 상태를 확인하세요.",
            file=sys.stderr,
        )
        raise SystemExit(130) from None
