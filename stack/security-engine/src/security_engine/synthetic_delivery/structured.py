"""Optional exact IP-literal hints for short synthetic extraction requests."""

import json
from uuid import UUID

from pydantic import BaseModel

from security_engine.core.extraction.normalization import rule_candidates
from security_engine.core.extraction.source import sentence_ends
from security_engine.core.extraction.vocabulary import EntityType
from security_engine.core.llm import OllamaClient
from security_engine.core.llm.models import LLMMessage, LLMRequest, LLMResponse

MAX_SOURCE_BYTES = 384
MAX_IP_HINTS = 8
_HINT_SCOPE = UUID(int=0)
_GUIDANCE = (
    "ip_literals의 값은 원문에서 형식만 확인한 후보이며 사실의 증명이 아니다. "
    "명시적 IP 속성은 attributes에 쓰고 value는 일치하는 후보를 문자 그대로 적는다. "
    "evidence는 술어와 값이 있는 한 문장의 연속 원문이다. "
    "문구가 원문에 한 번만 있으면 start를 생략한다. "
    "예시 원문: 점검 중입니다. 시험기의 IP 주소는 203.0.113.8입니다. 안내를 마칩니다. "
    '예시 출력: {"entities":[{"name":"시험기","type":"device"}],'
    '"attributes":[{"subject":"시험기","predicate":"ip_address","value":"203.0.113.8",'
    '"evidence":"시험기의 IP 주소는 203.0.113.8입니다.","polarity":"positive",'
    '"certainty":"certain","is_hypothetical":false}],"relations":[]}. '
    "예시를 복사하지 말고 아래 source만 추출한다. "
    "sentence_ends는 분석 대상 source의 배타적 문장 끝 위치다."
)


def short_structured_request(request: LLMRequest) -> LLMRequest:
    system, user = request.messages
    if len(user.content.encode("utf-8")) > MAX_SOURCE_BYTES:
        return request
    source = json.loads(user.content)["source"]
    literals = [
        source[candidate.source_span.start : candidate.source_span.end]
        for candidate in rule_candidates(_HINT_SCOPE, source)
        if candidate.kind is EntityType.IP_ADDRESS
    ]
    if not literals or len(literals) > MAX_IP_HINTS:
        return request
    # Retain the source JSON and its delimiter escaping. No hint supplies semantic evidence.
    hints = json.dumps(
        {"sentence_ends": sentence_ends(source), "ip_literals": literals},
        separators=(",", ":"),
    )
    return LLMRequest(
        messages=(
            system.model_copy(update={"content": system.content + " " + _GUIDANCE}),
            LLMMessage(role="user", content=user.content[:-1] + "," + hints[1:]),
        )
    )


class StructuredOllamaClient(OllamaClient):
    """Use the established decoder and evidence verification for every model response."""

    async def generate[OutputT: BaseModel](
        self, request: LLMRequest, response_model: type[OutputT]
    ) -> LLMResponse[OutputT]:
        return await super().generate(short_structured_request(request), response_model)
