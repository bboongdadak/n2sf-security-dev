#!/usr/bin/env python3
"""Interactive synthetic check. No paid operation on import or without --check."""

import argparse
import json
import os
import sys
from pathlib import Path

ENGINE = Path(__file__).resolve().parents[1] / "stack/security-engine"
sys.path.insert(0, str(ENGINE / "src"))

from security_engine.engines.combination import classify, evaluate, live, prompts  # noqa: E402

LABEL = {"BLOCK": "전송 차단", "HOLD": "판정 보류", "ALLOW": "전송 허용"}
ERRORS = {
    "AUTH": "OPENAI_API_KEY 또는 ~/.config/n2sf/openai.key를 확인하세요.",
    "AUTH_IN_INPUT": "입력에 API 키가 포함되어 중단했습니다.",
    "LEDGER_MISSING": "기존 폴더에서 장부를 찾지 못했습니다. 원래 ledger.json을 확인하세요.",
    "LEDGER_INVALID": "기존 장부의 무결성을 확인하세요.",
    "BUDGET_EXCEEDED": "두 요청에 필요한 예산 또는 호출 횟수가 부족합니다.",
    "HTTP_401": "API 키의 권한을 확인하세요.",
    "HTTP_429": "API 사용량이나 요청 한도를 확인하세요.",
    "INPUT_GATE": "검토 지시로 해석될 수 있는 문구가 포함됐습니다.",
    "INPUT_LIMIT": "입력이 모델 요청 한도를 초과했습니다.",
    "MALFORMED": "검토 응답의 형식을 검증할 수 없습니다.",
    "TIMEOUT": "검토 요청 시간이 초과됐습니다.",
}


def accent(text, color="1"):
    if sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.getenv("TERM") != "dumb":
        return f"\033[{color}m{text}\033[0m"
    return text


def badge(action):
    return accent(
        f"[{action}] {LABEL[action]}", {"BLOCK": "1;31", "HOLD": "1;33", "ALLOW": "1;32"}[action]
    )


def read_lines():
    while True:
        raw = input("문장 개수 입력: ").strip()
        if (
            raw.isascii()
            and raw.isdigit()
            and len(raw) <= 3
            and prompts.MIN_LINES <= int(raw) <= prompts.MAX_LINES
        ):
            break
        print(f"  {prompts.MIN_LINES}~{prompts.MAX_LINES} 사이의 정수를 입력하세요.")
    count = int(raw)
    lines = []
    while len(lines) < count:
        text = input(f"문장 {len(lines) + 1} 입력: ")
        if text.strip() and text.isprintable() and len(text) <= prompts.MAX_LENGTH:
            lines.append(text)
        else:
            print(f"  빈 줄과 제어문자를 제외하고 {prompts.MAX_LENGTH:,}자 이내로 입력하세요.")
    return lines


def show_inputs(inputs, detail):
    print(accent("\n개별 문장"))
    groups = {}
    for i, r in enumerate(inputs, 1):
        assets = tuple(dict.fromkeys(h["asset"] for h in r["hits"] if h["confirmed"]))
        key = (r["grade"] or "미확정", r["action"], assets)
        groups.setdefault(key, []).append(i)
        if detail:
            print(f"  문장 {i}  {key[0]} · {key[1]}")
            for hit in r["hits"]:
                flag = "확인" if hit["confirmed"] else "참고"
                print(f"    {flag}  {hit['asset']} · {hit['reason']}")
    if not detail:
        for (grade, action, assets), ids in groups.items():
            suffix = (" · " + ", ".join(assets)) if assets else ""
            span = (
                f"{ids[0]}~{ids[-1]}"
                if len(ids) > 1 and ids[-1] - ids[0] + 1 == len(ids)
                else ", ".join(map(str, ids))
            )
            print(f"  문장 {span}  {grade} · {action}{suffix}")


def show_signal(s, detail):
    e = s["evidence"]
    grade = s["report"]["grade"]
    value = e["value"]["quote"]
    unit = e.get("amount", {}).get("source")
    if unit:
        value += unit["quote"]
    if grade:
        candidate = f" · 강화 후보 {s['team']}*" if s["team"] != grade else ""
        status = f"{grade} · {s['asset']}{candidate}"
    else:
        status = f"HOLD · {s['asset']} · 등급 근거 미확인"
    print(f"  {'+' if grade else '?'} {s['person']} · {e['field']['quote']}  {accent(value)}")
    print(f"    {status}")
    if detail:
        for title, items in (
            ("대상", e["identity"]),
            ("항목", e["field_sources"]),
            ("값", [e["value"]]),
            ("단위", [unit] if unit else []),
            ("맥락", e["context"]),
        ):
            refs = dict.fromkeys((r["ref"], r["quote"]) for r in items)
            for ref, quote in refs:
                print(f"    {title}  {ref}  {quote}")
        print("    효력  문장 " + ", ".join(map(str, e["effect"])) + " · " + s["reason"])


def show(result, detail=False):
    summary = result["summary"]
    confirmed = sum(bool(s["report"]["grade"]) for s in result["signals"])
    pending = len(result["signals"]) - confirmed + len(result["held"])
    extra = f"  ·  보류 후보 {pending}건" if pending else ""
    print(f"\n{badge(summary['action'])}  ·  결합 탐지 {confirmed}건{extra}")
    before = summary["before"] or "미확정"
    grade = summary["grade"] or "미확정"
    print(f"  등급  {before} → {grade}   |   상향 {summary['raised']}")
    print(accent("\n정보 결합"))
    for s in result["signals"]:
        show_signal(s, detail)
    if result["held"]:
        print(f"  ? 근거 불일치 또는 검증 실패 {len(result['held'])}건")
        if detail:
            for issue in result["held"]:
                print(f"    {issue['reason']}")
    if not result["signals"] and not result["held"]:
        print("  확정된 결합 정보가 없습니다. 공개 가능 여부는 별도 확인이 필요합니다.")
    show_inputs(result["inputs"], detail)


def show_budget(budget):
    print(
        f"  요청 예약액 ${budget.required / 1e6:.6f} · 장부 잔여 ${budget.available / 1e6:.6f}"
        f" · 남은 호출 {budget.calls_left}회"
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description="N2SF 대학 정보 결합 검사", allow_abbrev=False)
    parser.add_argument("--check", action="store_true", help="합성 문장 입력 후 유료 API 검토 2회")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--demo", action="store_true", help="저장된 합성 예시 재생 · 무료")
    mode.add_argument("--estimate", action="store_true", help="예약액과 남은 한도 확인 · 무료")
    parser.add_argument("--detail", action="store_true", help="문장별 판단과 결합 근거 표시")
    args = parser.parse_args(argv)
    if not args.check:
        parser.print_help()
        return 0 if not any(vars(args).values()) else 2

    print(accent("N2SF  /  정보 결합 검사") + "  ·  대학 분류 기준 v0.4")
    if args.demo:
        print("합성 예시 재생  ·  외부 전송 없음")
        path = ENGINE / "tests/combination/fixtures/T004.json"
        try:
            case = json.loads(path.read_text(encoding="utf8"))
            result = evaluate(case)
        except (OSError, ValueError, KeyError, TypeError):
            print("예시 파일을 확인하세요.")
            return 1
        for n, line in enumerate(case["lines"], 1):
            print(f"  {n}. {line}")
        show(result, args.detail)
        return 0

    mode_text = "예약액 확인 · 전송 없음" if args.estimate else "유료 API · 원문 최대 2회 외부 전송"
    print(f"{live.MODEL} medium  ·  {mode_text}")
    print("합성 문장만 입력하세요. 실제 개인정보, 내부 문서, API 키는 제외하세요.\n")
    run = live.LiveReview()
    lines = []
    try:
        lines = read_lines()
        if args.estimate:
            budget = live.estimate(lines)
            show_budget(budget)
            print("  장부 기준 실행 가능" if budget.allowed else "  장부 한도 부족")
            return 0 if budget.allowed else 1
        print("\n독립 검토 A/B 및 원문 대조 중…", flush=True)
        show(run.check(lines), args.detail)
        return 0
    except (ValueError, OSError, EOFError, KeyboardInterrupt) as exc:
        if isinstance(exc, (KeyboardInterrupt, EOFError)):
            print("\n검사를 중단했습니다.")
            return 130
        code = str(exc) if isinstance(exc, live.Blocked) or str(exc) in ERRORS else "LOCAL_ERROR"
        print(f"\n검사 중단  [{code}]  {ERRORS.get(code, '검토를 완료하지 못했습니다.')}")
        if run.budget and code == "BUDGET_EXCEEDED":
            show_budget(run.budget)
        if not args.estimate and lines and code != "AUTH_IN_INPUT":
            action = "BLOCK" if any(classify(s)["action"] == "BLOCK" for s in lines) else "HOLD"
            print(f"{badge(action)}  ·  결합 미검증")
        return 1
    finally:
        if not args.estimate:
            print(f"\nAPI 요청 시도 {len(run.usage)}회  ·  장부 예약 ${sum(run.usage) / 1e6:.6f}")


if __name__ == "__main__":
    raise SystemExit(main())
