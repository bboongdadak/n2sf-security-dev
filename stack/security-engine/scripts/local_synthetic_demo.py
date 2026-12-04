"""Start the existing guarded, loopback-only synthetic stack."""

import argparse
import json
import os
import signal
import socket
import sys
from fcntl import LOCK_EX, LOCK_NB, flock
from pathlib import Path
from tempfile import mkdtemp
from threading import Event

import httpx
from local_https_demo import verify_https
from synthetic_delivery import FIXTURES, call_proxy

from security_engine.api.admin_policy import load_classification_policy
from security_engine.core.llm import OllamaSettings
from security_engine.storage.admin import admin_request_id
from security_engine.synthetic_delivery.config import load_policy
from security_engine.synthetic_delivery.protocol import HOST, RECEIVER_PORT, Chat
from security_engine.synthetic_delivery.runtime import REPO, local_analysis, run_services
from transformation.masking import MASK_TOKEN

DASHBOARD = REPO / "dashboard" / "synthetic-review"


def check_ollama(settings: OllamaSettings) -> str:
    url = settings.base_url
    with httpx.Client(follow_redirects=False, trust_env=False, timeout=3) as client:
        response = client.get(f"{url}/api/tags")
        response.raise_for_status()
        for model in response.json()["models"]:
            if model.get("name") == settings.model:
                digest = model.get("digest", "")
                if (
                    len(digest) == 64
                    and all(character in "0123456789abcdef" for character in digest)
                    and not model.get("remote_model")
                    and not model.get("remote_host")
                ):
                    return digest
    raise ValueError("local_ollama_model_missing")


def check_ports(ports: dict[str, int]) -> None:
    nonzero = [port for port in ports.values() if port]
    if len(nonzero) != len(set(nonzero)):
        raise ValueError("서비스 포트 번호가 중복됐습니다.")
    for name, port in ports.items():
        if not 0 <= port < 65536:
            raise ValueError(f"{name} 포트 범위 오류")
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                listener.bind((HOST, port))
            except OSError as error:
                raise ValueError(f"{name} 포트 {port}를 열 수 없습니다.") from error


def configure_https_stop() -> None:
    stopping = False

    def stop(_number: int, _frame: object) -> None:
        nonlocal stopping
        if not stopping:
            stopping = True
            raise KeyboardInterrupt

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)


def start(args: argparse.Namespace) -> int:
    stage = "실행 환경"
    parent = None
    try:
        mitmdump = Path(os.environ["N2SF_VERIFY_MITMDUMP"]).absolute()
        if sys.version_info[:2] != (3, 12):
            raise ValueError("Python 3.12가 필요합니다.")
        if not all(os.access(path, os.X_OK) for path in (mitmdump, mitmdump.with_name("python"))):
            raise ValueError("mitmdump와 같은 환경의 Python 실행 파일이 필요합니다.")
        if not (DASHBOARD / "index.html").is_file():
            raise ValueError("대시보드 파일이 누락됐습니다.")
        stage = "Ollama 모델"
        settings = OllamaSettings.from_env()
        digest = check_ollama(settings)
        print(f"로컬 Ollama {settings.model} ({digest[:12]}) 확인", flush=True)
        stage = "루프백 포트"
        ports = {
            "수신기": RECEIVER_PORT,
            "판정": args.decision_port,
            "프록시": args.proxy_port,
            "대시보드": args.admin_port,
        }
        check_ports(ports)
        stage = "합성 정책 및 실행 경로"
        policy = load_policy(FIXTURES / "mask-policy.json")
        classification = load_classification_policy(FIXTURES / "mask-classification.json")
        args.run_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        parent = Path(mkdtemp(prefix="demo-", dir=args.run_root.resolve()))
        stopped = Event()
        if args.https_check:
            configure_https_stop()
        else:
            signal.signal(signal.SIGINT, lambda _number, _frame: stopped.set())
            signal.signal(signal.SIGTERM, lambda _number, _frame: stopped.set())
        stage = "프록시·판정·수신기·대시보드 기동"
        with run_services(
            directory=parent / "session",
            mitmdump=mitmdump,
            policy=policy,
            classification=classification,
            analyze=local_analysis(settings, structured_ip=True),
            proxy_port=args.proxy_port,
            decision_port=args.decision_port,
            admin_port=args.admin_port,
            dashboard_dir=REPO.parent / "dashboard" / "dist",
            team_review=True,
        ) as services:
            address = f"http://{HOST}:{services.admin_port}"
            stage = "대시보드 응답 확인"
            with httpx.Client(follow_redirects=False, trust_env=False, timeout=3) as client:
                for path in ("/", "/api/console/requests"):
                    client.get(address + path).raise_for_status()
            print(f"대시보드 {address}/", flush=True)
            print(
                f"실행 폴더 {services.directory}\n"
                f"프록시 {HOST}:{services.proxy_port} / 판정 {HOST}:{services.decision_port}\n"
                "종료 Ctrl+C",
                flush=True,
            )
            if args.https_check:
                stage = "로컬 HTTPS 검증"
                registration = next(row for row in policy.registrations if row.name == "publisher")
                text = next(
                    row.text
                    for row in classification.public_approvals
                    if row.rule_id == "exhibit-map"
                )
                verify_https(
                    Chat(prompt=text, conversation_id=registration.conversation_id),
                    lambda chat: call_proxy(services.directory, registration.name, chat),
                    services.admin_port,
                )
            else:
                while not stopped.wait(0.5):
                    if not services.proxy_active():
                        stage = "프록시 유지"
                        raise RuntimeError("synthetic_proxy_stopped")
        print("이 실행의 서비스가 종료됐습니다.", flush=True)
    except KeyboardInterrupt:
        return 130
    except Exception as error:
        print(f"{stage} 단계 실패 ({type(error).__name__}).", file=sys.stderr)
        if stage in {"실행 환경", "루프백 포트"} and isinstance(error, ValueError):
            print(str(error), file=sys.stderr)
        if stage == "Ollama 모델":
            print("로컬 Ollama 접속과 선택한 모델의 설치 상태를 확인하세요.", file=sys.stderr)
        if parent is not None:
            print(f"진단 폴더 {parent}", file=sys.stderr)
        return 2
    return 0


def samples(directory: Path) -> int:
    policy = load_policy(FIXTURES / "mask-policy.json")
    classification = load_classification_policy(FIXTURES / "mask-classification.json")
    text = {entry.rule_id: entry.text for entry in classification.public_approvals}
    (rule,) = policy.original_masks
    conversation = next(
        row.conversation_id for row in policy.registrations if row.name == rule.registration
    )
    sample_cases = (
        ("MASK", text[rule.replacement_source].replace(MASK_TOKEN, rule.target)),
        ("ALLOW", text["exhibit-map"]),
        ("BLOCK", text["exhibit-hours"]),
        ("HOLD", "어느 장치인지 확인되지 않아 아직 안내할 수 없습니다."),
    )
    port = json.loads((directory / "ports.json").read_bytes())["admin"]
    url = f"http://{HOST}:{port}/api/demo/summary"
    with httpx.Client(trust_env=False, follow_redirects=False, timeout=5) as audit:
        before = audit.get(url)
        before.raise_for_status()
        if before.json()["items"]:
            print("네 사례의 순서를 보장하려면 새 데모 실행 폴더를 사용하세요.", file=sys.stderr)
            return 2
        for expected, prompt in sample_cases:
            response = call_proxy(
                directory, rule.registration, Chat(prompt=prompt, conversation_id=conversation)
            )
            request_id = admin_request_id(response.json()["request_id"])
            summary = audit.get(f"{url}/{request_id}")
            summary.raise_for_status()
            result = summary.json()
            if expected == "MASK":
                listing = audit.get(url)
                listing.raise_for_status()
                if (
                    result["masked_text"] != text[rule.replacement_source]
                    or result["original_grade"] != "S"
                    or result["final_grade"] != "O"
                    or rule.target in summary.text
                    or rule.target in listing.text
                ):
                    print("마스킹 응답의 등급 또는 공개 범위 확인에 실패했습니다.", file=sys.stderr)
                    return 1
                legacy_paths = (
                    "/api/requests",
                    f"/api/requests/{request_id}",
                    "/api/console/requests",
                    f"/api/console/requests/{request_id}",
                    "/api/demo/export",
                )
                for path in legacy_paths:
                    restricted = audit.get(f"http://{HOST}:{port}{path}")
                    if restricted.status_code != 403 or rule.target in restricted.text:
                        print("허용 목록 외 관리자 경로가 열려 있습니다.", file=sys.stderr)
                        return 1
            delivered = expected in {"MASK", "ALLOW"}
            print(
                f"예상 {expected} / 실제 {result['action']} / HTTP {response.status_code} / "
                f"{result['reason']} / 수신확인 {result['verified_delivery']} / "
                f"{result['request_id']}",
                flush=True,
            )
            if (
                result["action"] != expected
                or result["verified_delivery"] is not delivered
                or response.status_code != (200 if delivered else 403)
            ):
                return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="demo.sh", description=__doc__)
    parser.add_argument("--run-root", type=Path, default=REPO / ".demo-runs")
    parser.add_argument("--admin-port", type=int, default=28870)
    parser.add_argument("--proxy-port", type=int, default=0)
    parser.add_argument("--decision-port", type=int, default=0)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--sample", type=Path, metavar="SESSION_DIR")
    mode.add_argument("--https-check", action="store_true", help="Verify one local HTTPS request.")
    args = parser.parse_args()
    if args.sample is not None:
        try:
            # The same session may be selected from two terminals.
            with (args.sample / "sample.lock").open("a", encoding="utf-8") as lock:
                try:
                    flock(lock, LOCK_EX | LOCK_NB)
                except BlockingIOError:
                    print("이 세션의 합성 요청을 이미 실행 중입니다.", file=sys.stderr)
                    return 2
                return samples(args.sample)
        except (OSError, ValueError, KeyError, IndexError, httpx.HTTPError) as error:
            print(f"합성 요청 단계 실패 ({type(error).__name__}).", file=sys.stderr)
            return 2
    return start(args)


if __name__ == "__main__":
    sys.exit(main())
