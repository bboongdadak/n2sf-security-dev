"""Run or call the opt-in synthetic-only delivery experiment on 127.0.0.1."""

import argparse
import json
import os
from pathlib import Path
from time import sleep

import httpx

from security_engine.api.admin_policy import load_classification_policy
from security_engine.core.llm import OllamaSettings
from security_engine.synthetic_delivery.config import load_policy
from security_engine.synthetic_delivery.protocol import (
    CALLER_HEADER,
    DESTINATION,
    HOST,
    TOKEN,
    Chat,
)
from security_engine.synthetic_delivery.runtime import ENGINE, local_analysis, run_services

FIXTURES = ENGINE / "policies" / "synthetic-delivery"


def call_proxy(
    directory: Path, name: str, chat: Chat, *, port: int | None = None
) -> httpx.Response:
    if not name or not all(
        character.isascii() and character.isalnum() or character in "_.-" for character in name
    ):
        raise ValueError("invalid_synthetic_registration_name")
    caller = (directory / f"{name}.caller-key").read_text(encoding="ascii")
    if not TOKEN.fullmatch(caller):
        raise ValueError("invalid_synthetic_caller_key")
    if port is None:
        port = int(json.loads((directory / "ports.json").read_bytes())["proxy"])
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid_synthetic_proxy_port")
    with httpx.Client(proxy=f"http://{HOST}:{port}", trust_env=False, timeout=235) as client:
        return client.post(
            DESTINATION,
            content=chat.wire(),
            headers={CALLER_HEADER: caller, "Content-Type": "application/json"},
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    serve = subcommands.add_parser("serve")
    serve.add_argument("--run-dir", required=True, type=Path)
    serve.add_argument("--mitmdump", type=Path, default=os.getenv("N2SF_VERIFY_MITMDUMP"))
    serve.add_argument("--policy", type=Path, default=FIXTURES / "closed-policy.json")
    serve.add_argument(
        "--classification-policy", type=Path, default=FIXTURES / "classification.json"
    )
    serve.add_argument(
        "--structured-ip", action="store_true", help="Use synthetic IP extraction hints."
    )
    serve.add_argument("--proxy-port", type=int, default=18080)
    serve.add_argument("--decision-port", type=int, default=18001)
    serve.add_argument("--admin-port", type=int, default=18765)
    send = subcommands.add_parser("send")
    send.add_argument("--run-dir", required=True, type=Path)
    send.add_argument("--registration", required=True)
    send.add_argument("--conversation", required=True)
    send.add_argument("--prompt", required=True, help="Use synthetic text only.")
    args = parser.parse_args()

    if args.command == "send":
        response = call_proxy(
            args.run_dir,
            args.registration,
            Chat(prompt=args.prompt, conversation_id=args.conversation),
        )
        print(json.dumps({"status": response.status_code, **response.json()}))
        return

    if args.mitmdump is None:
        parser.error("--mitmdump or N2SF_VERIFY_MITMDUMP is required")
    try:
        with run_services(
            directory=args.run_dir,
            mitmdump=args.mitmdump,
            policy=load_policy(args.policy),
            classification=load_classification_policy(args.classification_policy),
            analyze=local_analysis(OllamaSettings.from_env(), structured_ip=args.structured_ip),
            proxy_port=args.proxy_port,
            decision_port=args.decision_port,
            admin_port=args.admin_port,
        ) as services:
            print(
                f"Synthetic-only HTTP proxy 127.0.0.1:{services.proxy_port}, "
                f"read-only admin API 127.0.0.1:{services.admin_port}",
                flush=True,
            )
            while True:
                sleep(1)
    except KeyboardInterrupt:
        return


if __name__ == "__main__":
    main()
