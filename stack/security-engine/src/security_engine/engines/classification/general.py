"""Illustrative positive whole-input grammars, not a general semantic classifier.

The catalog defines general intent independently of these bounded pilot patterns.
No match is not proof of safety; never search substrings or accept free text slots.
"""

import re
from typing import Literal

GeneralQueryCategory = Literal[
    "meal_recommendation",
    "programming_basics",
    "scholarship_information",
    "greeting",
    "math_basics",
    "language_basics",
    "study_methods",
    "general_knowledge",
    "creative_request",
]

_REQUEST = r"(?:설명해 *줘|설명해 *주세요|알려 *줘|알려 *주세요|설명해|뭐야|무엇인가요|무엇입니까)"
_PARTICLE = r"(?:을|를|은|는|이|가)? *"
_END = r"[?!.]{0,2}"
_FLAGS = re.ASCII | re.IGNORECASE


def _concept(prefix: str) -> re.Pattern[str]:
    return re.compile(prefix + _PARTICLE + _REQUEST + _END, _FLAGS)


_PATTERNS: dict[str, re.Pattern[str]] = {
    "meal_recommendation": re.compile(
        r"(?:오늘 +)?(?:점메추(?: *(?:해 *줘|해 *주세요|부탁해))?"
        r"|(?:아침|점심|저녁)(?: *메뉴)? *(?:추천(?:해 *줘|해 *주세요| *부탁해)?"
        r"|뭐 *먹을까|뭘 *먹을까))" + _END,
        _FLAGS,
    ),
    "programming_basics": _concept(
        r"(?:파이썬|Python)(?:(?:의)? *(?:리스트|반복문|조건문|딕셔너리|튜플|함수|변수|문법))?"
    ),
    "scholarship_information": _concept(
        r"(?:대학교 +)?(?:국가 *장학금|장학금|학자금 *대출)(?:의)? *"
        r"(?:신청 *방법|신청 *절차|지원 *방법|종류|제도)"
    ),
    "greeting": re.compile(r"(?:안녕|안녕하세요|반가워|반갑습니다|고마워|감사합니다)" + _END),
    "math_basics": _concept(
        r"(?:분수|소수|미분|적분|확률|방정식|피타고라스 *정리)(?:의)? *(?:개념|원리|정의)?"
    ),
    "language_basics": _concept(
        r"(?:영어|한국어|일본어|중국어)(?:의)? *(?:문법|시제|단어 *암기 *방법|발음|존댓말)"
    ),
    "study_methods": re.compile(
        r"(?:공부|학습|암기|복습|집중)(?:하는)? *(?:방법|법)"
        + _PARTICLE
        + r"(?:추천해 *줘|추천해 *주세요|설명해 *줘|설명해 *주세요|알려 *줘|알려 *주세요)"
        + _END,
        _FLAGS,
    ),
    "general_knowledge": _concept(
        r"(?:무지개|광합성|지구 *자전|달 *공전|조수 *간만)(?:의)? *(?:원리|개념|정의)?"
    ),
    "creative_request": re.compile(
        r"(?:짧은 +)?(?:시|동화|만화 *아이디어|이야기)(?:를|을)? *"
        r"(?:써 *줘|써 *주세요|만들어 *줘|만들어 *주세요)"
        + _END,
        _FLAGS,
    ),
}


def matches_general_query(text: str, category: str) -> bool:
    """Check the original whole input against a finite non-data-bearing grammar."""
    if not 1 <= len(text) <= 120 or not all(char.isprintable() for char in text):
        return False
    pattern = _PATTERNS.get(category)
    return pattern is not None and pattern.fullmatch(text.strip(" ")) is not None
