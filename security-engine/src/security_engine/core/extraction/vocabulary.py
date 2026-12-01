"""Shared domain terms. Type labels never imply a classification grade."""

from enum import StrEnum


class EntityType(StrEnum):
    PERSON = "person"
    ORGANIZATION = "organization"
    DEPARTMENT = "department"
    PROJECT = "project"
    INFORMATION_SYSTEM = "information_system"
    NETWORK = "network"
    DOCUMENT = "document"
    FACILITY = "facility"
    IDENTIFIER = "identifier"
    SCHEDULE = "schedule"
    DEVICE = "device"
    AMOUNT = "amount"
    DATE = "date"
    IP_ADDRESS = "ip_address"
    NUMBER = "number"


class Predicate(StrEnum):
    MEMBER_OF = "member_of"
    RESPONSIBLE_FOR = "responsible_for"
    OPERATES = "operates"
    USES = "uses"
    CONNECTED_TO = "connected_to"
    IDENTIFIER = "identifier"
    BUDGET = "budget"
    EVALUATION = "evaluation"
    SCHEDULED_FOR = "scheduled_for"
    IP_ADDRESS = "ip_address"
    COLOR = "color"
    NUMBER = "number"


ENTITY_ALIASES = {
    "개인": EntityType.PERSON,
    "사람": EntityType.PERSON,
    "기관": EntityType.ORGANIZATION,
    "조직": EntityType.ORGANIZATION,
    "부서": EntityType.DEPARTMENT,
    "팀": EntityType.DEPARTMENT,
    "team": EntityType.DEPARTMENT,
    "사업": EntityType.PROJECT,
    "정보시스템": EntityType.INFORMATION_SYSTEM,
    "시스템": EntityType.INFORMATION_SYSTEM,
    "네트워크": EntityType.NETWORK,
    "망": EntityType.NETWORK,
    "문서": EntityType.DOCUMENT,
    "시설": EntityType.FACILITY,
    "식별자": EntityType.IDENTIFIER,
    "일정": EntityType.SCHEDULE,
    "장치": EntityType.DEVICE,
    "금액": EntityType.AMOUNT,
    "날짜": EntityType.DATE,
    "ip 주소": EntityType.IP_ADDRESS,
    "숫자": EntityType.NUMBER,
}
PREDICATE_ALIASES = {
    "소속": Predicate.MEMBER_OF,
    "담당": Predicate.RESPONSIBLE_FOR,
    "운영": Predicate.OPERATES,
    "사용": Predicate.USES,
    "연결": Predicate.CONNECTED_TO,
    "식별자": Predicate.IDENTIFIER,
    "식별코드": Predicate.IDENTIFIER,
    "code": Predicate.IDENTIFIER,
    "예산": Predicate.BUDGET,
    "평가": Predicate.EVALUATION,
    "일정": Predicate.SCHEDULED_FOR,
    "ip 주소": Predicate.IP_ADDRESS,
    "색상": Predicate.COLOR,
    "수치": Predicate.NUMBER,
}
RELATIONS = {
    Predicate.MEMBER_OF,
    Predicate.RESPONSIBLE_FOR,
    Predicate.OPERATES,
    Predicate.USES,
    Predicate.CONNECTED_TO,
}
VALUE_TYPES = {
    EntityType.IDENTIFIER,
    EntityType.AMOUNT,
    EntityType.DATE,
    EntityType.IP_ADDRESS,
    EntityType.NUMBER,
}


def normalize_type(value: str) -> EntityType | None:
    key = value.casefold()
    return ENTITY_ALIASES.get(key) or EntityType._value2member_map_.get(key)


def normalize_predicate(value: str) -> Predicate | None:
    key = value.casefold()
    return PREDICATE_ALIASES.get(key) or Predicate._value2member_map_.get(key)
