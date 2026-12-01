import asyncio
import importlib
import json
import stat
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from pydantic import BaseModel

from security_engine.core.models import (
    AnalysisMetadata,
    AnalysisResult,
    AnalysisStatus,
    Entity,
    EntityMention,
    EntityReference,
    SourceSpan,
    Statement,
    StatementCertainty,
    StatementOrigin,
    StatementPolarity,
)


@pytest.fixture
def demo(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    return importlib.import_module("demo_extraction")


class Document(HTMLParser):
    def __init__(self, html):
        super().__init__(convert_charrefs=True)
        self.tags = []
        self.text = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.text.append(data)


class RawStub(BaseModel):
    quote: str


def test_html_keeps_source_raw_and_svg_labels_as_data(demo, tmp_path):
    subject_text = "</text><script>demo</script>"
    object_text = '<img src="local" onerror="demo">'
    raw_text = '</pre><script>demo</script><svg onload="demo">'
    text = "📎 " + subject_text + " ⇢ " + object_text
    source = demo.make_input(text)
    spans = tuple(
        SourceSpan(
            input_id=source.input_id, start=text.index(name), end=text.index(name) + len(name)
        )
        for name in (subject_text, object_text)
    )
    mentions = tuple(
        EntityMention(mention_id=uuid4(), entity_type="device", source_span=span) for span in spans
    )
    entities = tuple(
        Entity(entity_id=uuid4(), entity_type="device", mention_ids=(mention.mention_id,))
        for mention in mentions
    )
    statement = Statement(
        statement_id=uuid4(),
        subject=EntityReference(entity_id=entities[0].entity_id),
        predicate="connected_to",
        object=EntityReference(entity_id=entities[1].entity_id),
        polarity=StatementPolarity.NEGATIVE,
        certainty=StatementCertainty.UNCERTAIN,
        is_hypothetical=True,
        origin=StatementOrigin.EXTRACTED,
        source_spans=(SourceSpan(input_id=source.input_id, start=2, end=len(text)),),
    )
    result = AnalysisResult(
        input=source,
        metadata=AnalysisMetadata(analysis_id=uuid4(), analyzer="test"),
        status=AnalysisStatus.SUCCESS,
        entities=entities,
        mentions=mentions,
        statements=(statement,),
    )
    tripwire = SimpleNamespace(kind=object_text, source_span=spans[0], normalized_value=raw_text)
    trace = SimpleNamespace(
        mentions=(),
        rule_candidates=(tripwire,),
        normalizations=(tripwire,),
        rejections=(
            SimpleNamespace(
                stage="evidence",
                reason=raw_text,
                chunk_start=0,
                source_span=spans[1],
            ),
        ),
        stages=(SimpleNamespace(stage="rules", status="success"),),
        elapsed_seconds=0.125,
        llm_calls=1,
        chunks=(
            SimpleNamespace(
                start=0,
                end=len(text),
                metadata=None,
                error=object_text,
                raw=RawStub(quote=raw_text),
            ),
        ),
    )
    html = demo.render_html(result, trace, configured_model=object_text, show_raw=True)
    document = Document(html)
    tags = [tag for tag, _ in document.tags]
    assert tags.count("svg") == 1
    assert "script" not in tags and "img" not in tags and "mark" in tags
    assert all(not attribute.startswith("on") for _, attrs in document.tags for attribute in attrs)
    assert any(
        attrs.get("http-equiv") == "Content-Security-Policy"
        and "default-src 'none'" in attrs["content"]
        for tag, attrs in document.tags
        if tag == "meta"
    )
    assert "[2, " in " ".join(document.text)
    assert subject_text in document.text
    assert object_text in document.text
    assert any(raw_text in value for value in document.text)
    assert any("connected_to" in value for value in document.text)
    assert any("negative" in value for value in document.text)
    assert "LLM 원시 구조 응답" in html
    assert "LLM 원시 구조 응답" not in demo.render_html(result, trace, configured_model="test")

    report = tmp_path / "phase-5.html"
    demo._write_report(report, html)
    assert stat.S_IMODE(report.stat().st_mode) == 0o600
    assert report.read_text(encoding="utf-8") == html
    with pytest.raises(FileExistsError):
        demo._write_report(report, "NO OVERWRITE")
    assert report.read_text(encoding="utf-8") == html


@pytest.mark.parametrize(
    ("case", "html", "capture"), [(False, True, False), (True, False, False), (True, True, True)]
)
def test_raw_capture_explicit_synthetic_html_only(demo, monkeypatch, tmp_path, case, html, capture):
    calls = []

    class Analyzer:
        def __init__(self, client):
            pass

        async def analyze_with_trace(self, source, *, capture_raw):
            calls.append((source.text, capture_raw))
            return None, None

    class Client:
        def __init__(self, settings):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            pass

    monkeypatch.setattr(demo, "InformationAnalyzer", Analyzer)
    monkeypatch.setattr(demo, "OllamaClient", Client)
    monkeypatch.setattr(demo, "_print_terminal", lambda *args: None)
    monkeypatch.setattr(demo, "render_html", lambda *args, **kwargs: json.dumps(kwargs))
    destination = tmp_path / "phase-5.html" if html else None
    asyncio.run(demo._run("개발용 합성 입력", case, destination))
    assert calls == [("개발용 합성 입력", capture)]
    if destination:
        assert json.loads(destination.read_text())["show_raw"] is capture
