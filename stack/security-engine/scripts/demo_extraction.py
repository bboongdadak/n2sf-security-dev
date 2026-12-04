"""Run the shared extraction pipeline and optionally save a standalone HTML report."""

import argparse
import asyncio
import json
import os
from collections import Counter
from html import escape
from pathlib import Path
from uuid import uuid4

from extraction_cases import load_cases

from security_engine.core.extraction import AnalysisTrace, InformationAnalyzer
from security_engine.core.llm import LLMConfigurationError, OllamaClient, OllamaSettings
from security_engine.core.models import (
    AnalysisResult,
    EntityReference,
    InputContext,
    InputData,
    InputDirection,
)

CSS = """
:root{color-scheme:light;font:16px/1.55 system-ui,sans-serif;color:#202b37;background:#edf1f3}
body{margin:0}
main{max-width:78rem;margin:auto;padding:2rem 1rem}
h1,h2{line-height:1.2;margin-top:0}
h1{font-size:2.2rem}
h2{font-size:1.15rem}
section,details{margin:1rem 0;background:white;padding:1.25rem;border:1px solid #cbd8de;
 border-radius:.65rem;overflow:auto}
summary{font-weight:700;cursor:pointer}
pre{white-space:pre-wrap;overflow-wrap:anywhere;margin-bottom:0}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:.45rem .6rem;border-bottom:1px solid #e0e7ea;
 vertical-align:top;overflow-wrap:anywhere}
mark{background:#ffe4a9;color:#202b37;border-radius:.15rem}
.status{background:#173b4c;color:white;padding:.3rem .6rem;border-radius:.25rem}
svg text{fill:#202b37;font:14px system-ui,sans-serif}
svg rect{fill:#e7f2f3;stroke:#a7c1c7}
svg path{stroke:#52636a;fill:none;stroke-width:1.5}
"""


def make_input(text: str) -> InputData:
    return InputData(
        input_id=uuid4(),
        context=InputContext(request_id=uuid4(), direction=InputDirection.INPUT),
        text=text,
    )


def mention_names(result: AnalysisResult) -> dict:
    text = result.input.text
    mentions = {item.mention_id: item.source_span for item in result.mentions}
    return {
        entity.entity_id: tuple(
            dict.fromkeys(
                text[mentions[key].start : mentions[key].end] for key in entity.mention_ids
            )
        )
        for entity in result.entities
    }


def displayed_statements(result: AnalysisResult) -> list[tuple]:
    names = mention_names(result)

    def label(key):
        return " / ".join(names[key]) or str(key)

    rows = []
    for statement in result.statements:
        is_relation = isinstance(statement.object, EntityReference)
        value = label(statement.object.entity_id) if is_relation else statement.object.value
        states = statement.polarity, statement.certainty, statement.is_hypothetical
        rows.append(
            (
                is_relation,
                label(statement.subject.entity_id),
                statement.predicate,
                value,
                *states,
                statement.source_spans,
            )
        )
    return rows


def _text(value) -> str:
    return escape(str(value), quote=True)


def _table(headings, rows) -> str:
    head = "".join(f'<th scope="col">{_text(item)}</th>' for item in headings)
    body = "".join(
        "<tr>" + "".join(f"<td>{_text(item)}</td>" for item in row) + "</tr>" for row in rows
    )
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _source(text: str, spans) -> str:
    events = Counter()
    for span in spans:
        events[span.start] += 1
        events[span.end] -= 1
    active = cursor = 0
    html = []
    for offset, change in sorted(events.items()):
        value = _text(text[cursor:offset])
        html.append(f"<mark>{value}</mark>" if active and value else value)
        active += change
        cursor = offset
    html.append(_text(text[cursor:]))
    return "".join(html)


def _graph(rows) -> str:
    edges = [row for row in rows if row[0]]
    if not edges:
        return "<p>표시할 개체 관계가 없습니다.</p>"
    height = 60 * len(edges)
    bands = []
    for index, (_, subject, predicate, value, polarity, certainty, hypothetical, _) in enumerate(
        edges
    ):
        y = 60 * index + 10
        state = f"{polarity} · {certainty}" + (" · 가정" if hypothetical else "")
        bands.append(
            f'<rect x="5" y="{y}" width="224" height="38" rx="5"/>'
            f'<text x="117" y="{y + 24}" text-anchor="middle">{_text(subject[:24])}</text>'
            f'<text x="360" y="{y + 14}" text-anchor="middle">{_text(predicate[:24])}</text>'
            f'<path d="M 234 {y + 27} H 488 M 482 {y + 22} L 488 {y + 27} L 482 {y + 32}"/>'
            f'<text x="360" y="{y + 48}" text-anchor="middle">{_text(state)}</text>'
            f'<rect x="492" y="{y}" width="224" height="38" rx="5"/>'
            f'<text x="604" y="{y + 24}" text-anchor="middle">{_text(value[:24])}</text>'
        )
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" role="img" aria-label="주어 술어 목적어 관계"'
        f' width="722" height="{height}" viewBox="0 0 722 {height}">{"".join(bands)}</svg>'
    )


def _coordinate(span) -> str:
    return f"[{span.start}, {span.end})" if span is not None else "—"


def _section(title: str, body: str) -> str:
    return f"<section><h2>{_text(title)}</h2>{body}</section>"


def _details(title: str, data: str) -> str:
    return f"<details><summary>{_text(title)}</summary><pre>{_text(data)}</pre></details>"


def _json(data) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)


def _chunk_table(trace, configured_model):
    rows = []
    for chunk in trace.chunks:
        meta = chunk.metadata
        elapsed = getattr(chunk, "elapsed_seconds", None)
        if elapsed is None and meta is not None:
            elapsed = meta.elapsed_seconds
        rows.append(
            (
                f"[{chunk.start}, {chunk.end})",
                meta.model if meta else configured_model,
                f"{elapsed:.3f}" if elapsed is not None else "—",
                "—" if meta is None or meta.input_tokens is None else meta.input_tokens,
                "—" if meta is None or meta.output_tokens is None else meta.output_tokens,
                chunk.error or "—",
            )
        )
    return _table(("분할", "모델", "초", "입력 토큰", "출력 토큰", "오류"), rows)


def render_html(
    result: AnalysisResult,
    trace: AnalysisTrace,
    *,
    configured_model: str,
    show_raw: bool = False,
) -> str:
    text = result.input.text
    rows = displayed_statements(result)
    names = mention_names(result)
    mention_spans = {item.mention_id: item.source_span for item in result.mentions}
    provenance = {item.mention_id: item.sources for item in trace.mentions}
    highlights = (
        *mention_spans.values(),
        *(span for statement in result.statements for span in statement.source_spans),
    )
    rule_rows = [
        (
            item.kind,
            _coordinate(item.source_span),
            text[item.source_span.start : item.source_span.end],
            item.normalized_value,
        )
        for item in trace.rule_candidates
    ]
    sections = [
        _section("원문", f"<pre>{_source(text, highlights)}</pre>"),
        _section("규칙 기반 후보", _table(("유형", "위치", "원문", "정규값"), rule_rows)),
        _section(
            "최종 개체",
            _table(
                ("개체 ID", "유형", "언급", "위치", "추출 출처", "식별자"),
                (
                    (
                        entity.entity_id,
                        entity.entity_type,
                        " / ".join(names[entity.entity_id]),
                        ", ".join(_coordinate(mention_spans[key]) for key in entity.mention_ids),
                        ", ".join(
                            dict.fromkeys(
                                source
                                for key in entity.mention_ids
                                for source in provenance.get(key, ())
                            )
                        ),
                        ", ".join(f"{item.namespace}={item.value}" for item in entity.identifiers),
                    )
                    for entity in result.entities
                ),
            ),
        ),
    ]
    for is_relation, title in ((False, "속성"), (True, "관계")):
        values = (
            (*row[1:7], ", ".join(_coordinate(span) for span in row[7]))
            for row in rows
            if row[0] is is_relation
        )
        headings = ("주어", "술어", "목적어", "극성", "확실성", "가정", "근거")
        sections.append(_section(title, _table(headings, values)))
    sections.extend(
        (
            _section("관계 그래프", _graph(rows)),
            _section(
                "정규화 전후",
                _table(
                    ("위치", "원문", "정규값"),
                    (
                        (
                            _coordinate(item.source_span),
                            text[item.source_span.start : item.source_span.end],
                            item.normalized_value,
                        )
                        for item in trace.normalizations
                    ),
                ),
            ),
            _section(
                "제외된 후보",
                _table(
                    ("단계", "사유", "분할 시작", "근거"),
                    (
                        (item.stage, item.reason, item.chunk_start, _coordinate(item.source_span))
                        for item in trace.rejections
                    ),
                ),
            ),
            _section(
                "분석 단계",
                _table(("단계", "상태"), ((item.stage, item.status) for item in trace.stages)),
            ),
            _section("모델 호출", _chunk_table(trace, configured_model)),
        )
    )
    if show_raw:
        sections.append(
            _details(
                "LLM 원시 구조 응답",
                _json(
                    [
                        {
                            "start": chunk.start,
                            "end": chunk.end,
                            "output": chunk.raw.model_dump(mode="json"),
                        }
                        for chunk in trace.chunks
                        if chunk.raw is not None
                    ]
                ),
            )
        )
    sections.append(_details("AnalysisResult JSON", _json(result.model_dump(mode="json"))))
    issues = ", ".join(_text(issue.value) for issue in result.issues) or "없음"
    return (
        '<!doctype html><html lang="ko"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'; "
        "base-uri 'none'; form-action 'none'\">"
        "<title>공통 정보 분석 결과</title>"
        f"<style>{CSS}</style><main><h1>공통 정보 분석 결과</h1>"
        f'<span class="status">{_text(result.status.value)}</span> '
        f"오류 코드 {issues} · 총 {trace.elapsed_seconds:.3f}초 · LLM {trace.llm_calls}회"
        f"{''.join(sections)}</main></html>"
    )


def _write_report(path: Path, content: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)


def _print_terminal(result, trace, model):
    print(
        f"{result.status.value} · {trace.elapsed_seconds:.3f}초 · "
        f"모델 {model} · LLM {trace.llm_calls}회"
    )
    for chunk in trace.chunks:
        meta = chunk.metadata
        tokens = f"{meta.input_tokens}/{meta.output_tokens}" if meta else "—"
        print(f"분할 [{chunk.start}, {chunk.end}) 입력/출력 토큰 {tokens} {chunk.error or ''}")
    text = _json(result.model_dump(mode="json"))
    print(
        "".join(
            char
            if char == "\n" or char.isprintable()
            else char.encode("unicode_escape").decode("ascii")
            for char in text
        )
    )


async def _run(text: str, case: bool, html_path: Path | None) -> None:
    capture = case and html_path is not None
    settings = OllamaSettings.from_env()
    async with OllamaClient(settings) as client:
        result, trace = await InformationAnalyzer(client).analyze_with_trace(
            make_input(text), capture_raw=capture
        )
        model = settings.model
    _print_terminal(result, trace, model)
    if html_path is not None:
        _write_report(
            html_path, render_html(result, trace, configured_model=model, show_raw=capture)
        )
        print(f"HTML {html_path}")


def main() -> None:
    cases = {case.id: case for case in load_cases()}
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--text", help="분석할 자연어 입력")
    source.add_argument("--case", choices=cases, help="합성 테스트 사례")
    source.add_argument("--list-cases", action="store_true", help="합성 사례 목록 출력")
    parser.add_argument("--html", type=Path, help="새 HTML 보고서 경로")
    args = parser.parse_args()
    if args.list_cases:
        if args.html is not None:
            parser.error("--html requires --text or --case")
        for case in cases.values():
            print(f"{case.id}\t{case.split}\t{', '.join(case.tags)}")
        return
    if args.html is not None and args.html.exists():
        parser.error("the HTML report path already exists")
    try:
        asyncio.run(
            _run(cases[args.case].text if args.case else args.text, bool(args.case), args.html)
        )
    except (LLMConfigurationError, OSError, ValueError):
        parser.exit(1, "보고서를 생성할 수 없습니다. 출력 경로와 로컬 Ollama 설정을 확인하세요.\n")


if __name__ == "__main__":
    main()
