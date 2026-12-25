"""Conservative, contextual value detectors for the university pilot.

These detectors recognize labeled values, not legal validity or identity.
No detector implies a grade; the institution's selected policy sets it.
Generic discussion, unlabeled values and unsupported variants stay unresolved.
"""

import re

_PERSON = (
    r"(?:(?:개인|학생|신청자|장학생|수혜자)[ \t]*"
    r"|(?:학생|신청자|장학생|수혜자)[ \t]+[가-힣A-Za-z0-9 _-]{1,32}의[ \t]*)"
)
_END = (
    r"(?=[ \t]*(?:$|[\r\n,;|!?)]|[.](?![0-9])"
    r"|(?:이다|입니다)(?=[ \t\r\n.,;!?)]|$)))"
)


def _field(label: str, value: str) -> re.Pattern[str]:
    """Require a typed field and a complete value; evidence covers only the value."""
    return re.compile(
        rf"(?<!\w)(?:{label})[ \t]*(?:[:：=][ \t]*|(?:은|는|이|가)[ \t]+)"
        rf"(?P<value>{value}){_END}",
        re.IGNORECASE | re.MULTILINE,
    )


_PILOT_STUDENT = r"(?:학생|신청자|장학생)[ \t]+(?:[A-Za-z][A-Za-z0-9_-]{0,15}|[0-9]{6,12})"
_SCHOLARSHIP = r"(?:(?:생활[ \t]*지원|성적[ \t]*우수|국가|교내)[ \t]*)?장학금"
_DECLARATION_END = r"(?=\.?[ \t]*\r?$)"


_INCOME_PERIOD = r"(?:(?:월|연|연간)[ \t]*)?"
_INCOME_APPROX = r"(?:(?:약|대략)[ \t]*)?"
_INCOME_NOT_A_PERSON = (
    r"(?!(?:예시|성명|이름|OOO|○○|우리|전체|모든|각|지원|대상|평균|일반|신입|재학|휴학)"
    r"(?:의|네|학생|[ \t:：]|$))"
)
_INCOME_NAME = _INCOME_NOT_A_PERSON + r"[가-힣A-Za-z0-9_-]{1,16}?"
_INCOME_SUBJECT = (
    r"(?<!\w)(?:(?:학생|신청자|장학생|수혜자)[ \t]+"
    + _INCOME_NAME
    + r"|"
    + _INCOME_NOT_A_PERSON
    + r"(?:[A-Za-z0-9_-]{1,12}|[가-힣]{2,4})[ \t]*(?:학생|신청자|장학생))"
    r"(?:네|의)?[ \t]*"
    r"(?:(?:가구|가정|가족|집|아버지|어머니|부모|보호자|형|누나|오빠|언니|동생|배우자"
    r"|조부모|할머니|할아버지)(?:의)?[ \t]*)?"
)
_INCOME_KIND = (
    _INCOME_PERIOD + r"(?:소득(?:[ \t]*(?:인정액|금액))?|총[ \t]*재산|재산(?:[ \t]*금액)?)"
)
# Keep each digit/comma run indivisible on Python 3.10 as well as 3.12.
# Attach whitespace after a scale only when that scale is present.
_KRW_PART = r"[0-9][0-9,]*(?![0-9,])[ \t]*(?:[억천백십][ \t]*)?"
_KRW = rf"(?:(?:{_KRW_PART})+|[일이삼사오육칠팔구십백천억]+[ \t]*)(?:만[ \t]*)?원"
_INCOME_END = (
    r"(?:[ \t]*(?:정도|가량|내외|쯤))?(?:[ \t]*(?:이다|입니다|이에요|예요|다|이며(?=\s)|이고(?=\s)))?"  # noqa: E501
    r"(?:(?<=이며)(?=\s)|(?<=이고)(?=\s)|(?=[ \t]*(?:$|[\r\n,;|!?)]|[.](?![0-9]))))"
)


UNIVERSITY_RAW_PATTERNS = {
    "university_resident_id": _field(r"주민[ \t]*등록[ \t]*번호", r"[0-9]{6}-?[0-9]{7}"),
    "university_personal_account": _field(
        _PERSON + r"(?:(?:은행|지급|입금)[ \t]*)?계좌[ \t]*번호",
        r"[0-9](?:[- ]?[0-9]){6,19}",
    ),
    "university_student_id": _field(r"학번", r"[0-9]{6,12}"),
    "university_birth_date": _field(
        r"생년월일", r"(?:[12][0-9]{3}[-./][0-9]{1,2}[-./][0-9]{1,2}|[12][0-9]{7})"
    ),
    "university_mobile": _field(
        r"(?:휴대[ \t]*전화|휴대[ \t]*폰)(?:[ \t]*번호)?",
        r"010[- ]?[0-9]{4}[- ]?[0-9]{4}",
    ),
    "university_personal_email": _field(
        _PERSON + r"(?:이메일|전자[ \t]*우편|email)(?:[ \t]*주소)?",
        r"[A-Z0-9.!#$%&'*+/=?^_\x60{|}~-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+",
    ),
    "university_gpa": _field(
        _PERSON + r"(?:학업[ \t]*)?(?:평점|GPA)",
        r"[0-5](?:\.[0-9]{1,2})?",
    ),
    "university_scholarship_amount": _field(
        _PERSON
        + r"(?:이번[ \t]+)?(?:장학금[ \t]*(?:수혜액|수령액|지급액)|장학[ \t]*수혜[ \t]*금액)",
        r"(?:[0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)[ \t]*(?:만[ \t]*)?원",
    ),
    "university_scholarship_status": re.compile(
        rf"^[ \t]*{_PILOT_STUDENT}(?:은|는|이|가)[ \t]+"
        rf"{_SCHOLARSHIP}(?:을|를)?[ \t]+"
        r"(?P<status>"
        r"신청(?:했다|했습니다|[ \t]*완료했다|[ \t]*완료했습니다)"
        r"|심사[ \t]*중(?:이다|입니다)"
        r"|선정(?:됐다|되었다|되었습니다)"
        r"|지급[ \t]*예정(?:[ \t]*대상)?(?:이다|입니다)"
        r"|지급(?:이)?[ \t]*완료(?:됐다|되었다|되었습니다)"
        rf"){_DECLARATION_END}",
        re.MULTILINE | re.IGNORECASE,
    ),
    "university_household_income": re.compile(
        rf"{_INCOME_SUBJECT}(?:"
        rf"{_INCOME_KIND}[ \t]*(?:[:：=][ \t]*|(?:은|는|이|가)[ \t]+|[ \t]+)"
        rf"{_INCOME_PERIOD}{_INCOME_APPROX}(?P<value>{_KRW}){_INCOME_END}"
        rf"|(?:은|는|이|가)[ \t]+{_INCOME_PERIOD}{_INCOME_APPROX}(?P<earned>{_KRW})(?:을|를)[ \t]*"
        r"(?:번다|법니다|벌고[ \t]*있다|벌고[ \t]*있습니다)(?=[ \t]*(?:$|[\r\n.,;!?)]))"
        r")",
        re.IGNORECASE | re.MULTILINE,
    ),
    "university_exam_score": re.compile(
        rf"^[ \t]*{_PILOT_STUDENT}의[ \t]+(?:시험|과목)[ \t]*(?:점수|성적)"
        r"[ \t]*(?:[:：=][ \t]*|(?:은|는|이|가)[ \t]+)"
        r"(?P<value>[0-9]{1,3}(?:\.[0-9]{1,2})?[ \t]*점)"
        rf"(?:[ \t]*(?:이다|입니다))?{_DECLARATION_END}",
        re.MULTILINE | re.IGNORECASE,
    ),
}
