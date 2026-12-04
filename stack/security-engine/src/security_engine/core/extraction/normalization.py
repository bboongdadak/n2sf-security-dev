"""Parse supported value shapes while keeping coordinates in the source text."""

import ipaddress
import re
from datetime import date
from uuid import UUID

from security_engine.core.models import SourceSpan

from .trace import RuleCandidate
from .vocabulary import EntityType, Predicate

INTEGER = r"(?:[0-9]{1,3}(?:,[0-9]{3}){1,5}|[0-9]{1,18})"
NUMBER = rf"[+-]?{INTEGER}(?:\.[0-9]{{1,12}})?"
NUMERIC_VALUE = rf"{NUMBER}(?:[ \t]*점)?"
AMOUNT = rf"{INTEGER}[ \t]*(?:(?:억|만|천)[ \t]*)?원"
DATE = r"[0-9]{4}(?:[-./][0-9]{1,2}[-./][0-9]{1,2}|년[ \t]*[0-9]{1,2}월[ \t]*[0-9]{1,2}일)"
IP = r"(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]{0,38}:(?:[0-9a-fA-F.:]{0,38}[0-9a-fA-F:])?)"
CODE = (
    r"[A-Za-z가-힣][A-Za-z0-9가-힣]{0,15}"
    r"(?:[-_][A-Za-z0-9가-힣]{1,15}){0,3}[-_][A-Za-z0-9]{0,14}[0-9][A-Za-z0-9]{0,14}"
)
DATE_PARTS = re.compile(
    r"([0-9]{4})([-./])([0-9]{1,2})\2([0-9]{1,2})"
    r"|([0-9]{4})년[ \t]*([0-9]{1,2})월[ \t]*([0-9]{1,2})일"
)
AMOUNT_PARTS = re.compile(rf"({INTEGER})[ \t]*([억만천])?[ \t]*원")
MULTIPLIERS = {None: 1, "천": 1_000, "만": 10_000, "억": 100_000_000}
VALUE_PREDICATES = {
    Predicate.IDENTIFIER: EntityType.IDENTIFIER,
    Predicate.BUDGET: EntityType.AMOUNT,
    Predicate.SCHEDULED_FOR: EntityType.DATE,
    Predicate.IP_ADDRESS: EntityType.IP_ADDRESS,
    Predicate.NUMBER: EntityType.NUMBER,
}
# Restrict broad number matches before and after punctuation or identifier segments.
RULES = re.compile(
    rf"(?<![\w.+,:-])(?:(?P<date>{DATE})|(?P<ip_address>{IP})|(?P<amount>{AMOUNT})|"
    rf"(?P<identifier>{CODE})|(?P<number>{NUMERIC_VALUE}))"
    r"(?=(?:은|는|이|가|을|를|과|와|도|의|에|에서|이다|입니다|이고|이며|인데|이나|이지만)?(?:[^\w]|$))"
    r"(?![.,:+-][\w])"
)


def normalize_value(kind: EntityType, value: str) -> str | int | None:
    try:
        if kind is EntityType.AMOUNT:
            match = AMOUNT_PARTS.fullmatch(value)
            if match:
                return int(match[1].replace(",", "")) * MULTIPLIERS[match[2]]
        elif kind is EntityType.DATE:
            match = DATE_PARTS.fullmatch(value)
            if match:
                parts = (match[1], match[3], match[4]) if match[1] else match.groups()[4:]
                return date(*map(int, parts)).isoformat()
        elif kind is EntityType.IP_ADDRESS:
            if re.fullmatch(IP, value):
                return str(ipaddress.ip_address(value))
        elif kind is EntityType.NUMBER:
            if re.fullmatch(NUMERIC_VALUE, value):
                amount = value.removesuffix("점").rstrip(" \t")
                whole, dot, fractional = amount.replace(",", "").partition(".")
                integer = int(whole)
                if not dot:
                    return integer
                fraction = fractional.rstrip("0")
                if not fraction:
                    return str(integer)
                sign = "-" if whole.startswith("-") and not integer else ""
                return f"{sign}{integer}.{fraction}"
        elif kind is EntityType.IDENTIFIER and len(value) <= 80:
            if re.fullmatch(r"[A-Za-z0-9가-힣]+(?:[-_][A-Za-z0-9가-힣]+)*", value):
                return value
    except ValueError:
        return None
    return None


def normalize_literal(predicate: Predicate, value: str) -> str | int | None:
    if predicate in VALUE_PREDICATES:
        return normalize_value(VALUE_PREDICATES[predicate], value)
    # Deliberately bounded forms avoid flattening composite claims into simple values.
    if predicate is Predicate.COLOR and re.fullmatch(r"[가-힣]{1,16}색", value):
        return value
    if predicate is Predicate.EVALUATION and re.fullmatch(r"[A-E][+-]?|[가-힣]{1,12}", value):
        return value
    if predicate is Predicate.EVALUATION and value.endswith("점"):
        return normalize_value(EntityType.NUMBER, value[:-1].rstrip(" \t"))
    return None


def rule_candidates(input_id: UUID, text: str) -> tuple[RuleCandidate, ...]:
    candidates = []
    for match in RULES.finditer(text):
        kind = EntityType(match.lastgroup)
        value = match.group()
        if kind is EntityType.IDENTIFIER and not any(char.isdecimal() for char in value):
            continue
        normalized = normalize_value(kind, value)
        if normalized is not None:
            span = SourceSpan(input_id=input_id, start=match.start(), end=match.end())
            candidates.append(RuleCandidate(kind, span, normalized))
    return tuple(candidates)
