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


UNIVERSITY_RAW_PATTERNS = {
    "university_resident_id": _field(
        r"주민[ \t]*등록[ \t]*번호", r"[0-9]{6}-?[0-9]{7}"
    ),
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
        _PERSON + r"(?:장학금[ \t]*(?:수혜액|수령액|지급액)|장학[ \t]*수혜[ \t]*금액)",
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
    "university_exam_score": re.compile(
        rf"^[ \t]*{_PILOT_STUDENT}의[ \t]+(?:시험|과목)[ \t]*(?:점수|성적)"
        r"[ \t]*(?:[:：=][ \t]*|(?:은|는|이|가)[ \t]+)"
        r"(?P<value>[0-9]{1,3}(?:\.[0-9]{1,2})?[ \t]*점)"
        rf"(?:[ \t]*(?:이다|입니다))?{_DECLARATION_END}",
        re.MULTILINE | re.IGNORECASE,
    ),
}
