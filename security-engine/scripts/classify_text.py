"""Classify one text using the shared local Ollama analyzer and a development policy."""

import argparse
import asyncio
import sys
from pathlib import Path
from uuid import uuid4

from pydantic import ValidationError

from security_engine.core.extraction import InformationAnalyzer
from security_engine.core.llm import LLMError, OllamaClient
from security_engine.core.models import InputContext, InputData, InputDirection
from security_engine.engines.classification import (
    ClassificationPolicy,
    ClassificationResult,
    classify,
)

_DEFAULT_POLICY = Path(__file__).resolve().parents[1] / "policies/classification/prototype.json"


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # argparse errors can include unquoted input text.
        super().error("인수를 확인하세요. 사용법은 --help에서 확인할 수 있습니다.")


async def _classify_text(text: str, policy: ClassificationPolicy) -> ClassificationResult:
    source = InputData(
        input_id=uuid4(),
        context=InputContext(
            request_id=uuid4(),
            direction=InputDirection.INPUT,
            organization_id=policy.organization_id,
        ),
        text=text,
    )
    async with OllamaClient() as client:
        analysis = await InformationAnalyzer(client).analyze(source)
    return classify(analysis, policy)


def main(argv: list[str] | None = None) -> int:
    parser = _ArgumentParser(description="텍스트의 보안등급을 분류합니다.", allow_abbrev=False)
    parser.add_argument("--text", help="분류할 텍스트. 생략하면 한 줄을 입력받습니다.")
    parser.add_argument("--policy", type=Path, default=_DEFAULT_POLICY, help="분류 정책 JSON 경로")
    args = parser.parse_args(argv)

    try:
        policy = ClassificationPolicy.model_validate_json(args.policy.read_bytes())
    except (OSError, ValueError):
        print("분류 정책 JSON을 읽거나 검증할 수 없습니다.", file=sys.stderr)
        return 2

    try:
        text = args.text
        if text is None:
            print("분류할 문장을 입력하세요.", file=sys.stderr, flush=True)
            text = input()
        if not text.strip():
            print("분류할 문장을 입력해야 합니다.", file=sys.stderr)
            return 2
        result = asyncio.run(_classify_text(text, policy))
    except (EOFError, UnicodeError):
        print("입력 문장을 읽을 수 없습니다.", file=sys.stderr)
        return 2
    except ValidationError:
        print("분류의 입력 또는 결과 형식을 검증할 수 없습니다.", file=sys.stderr)
        return 2
    except LLMError:
        print("내부 분석 모델을 준비하거나 종료할 수 없습니다.", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("분류를 취소했습니다.", file=sys.stderr)
        return 130

    print(result.model_dump_json(indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
