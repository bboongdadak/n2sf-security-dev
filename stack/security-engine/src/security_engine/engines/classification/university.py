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
    r"|(?:이다|입니다)(?=[ \t\r\n.,;!?)]|$)"
    r"|(?:이야|야|이에요|예요|이고|이며|인데|이라서|라서|임)(?![가-힣A-Za-z0-9])))"
)


def _field(label: str, value: str) -> re.Pattern[str]:
    """Require a typed field and a complete value; evidence covers only the value."""
    return re.compile(
        rf"(?<!\w)(?:{label})[ \t]*(?:[:：=][ \t]*|(?:은|는|이|가)[ \t]+)"
        rf"(?P<value>{value}){_END}",
        re.IGNORECASE | re.MULTILINE,
    )


# --- 특정인 문장 규칙의 공통 부품 ---
# 사람 표지(역할 + 기호·번호·이름)와 닫힌 표현이 한 문장 안에 함께 있을 때만 잡는다.
# 이름은 흔한 성으로 시작하는 세 글자만 받는다. 그 밖의 이름은 추출 엔진의 몫이다.
_NOT_A_NAME = (
    r"(?!이용자|지원자|신청자|장학생|지원금|장학금|전형료|등록금|신입생|재학생|유학생|조교수"
    r"|지원서|신청서|성적표|이메일|주소지|기숙사|안내문|대상자|연구원|주민번|전공자|구성원"
    r"|수험생|현수막|신분증|이력서|한국인|외국인|한부모|전학생|우수자|지도교|지원팀|상담사"
    r"|장비명|신청일)"
)
_NAME = (
    _NOT_A_NAME
    + r"[가강고곽구권김나남노도류문민박방배백변서성손송신심안양"
    r"엄여오우원유윤이임장전정조주지진차채천최추하한허현홍황]"
    r"[가-힣]{2}"
)
_PERSON_ID = r"(?:[A-Za-z][A-Za-z0-9_-]{0,15}(?![A-Za-z0-9_-])|[0-9]{6,12}(?![0-9]))"


def _named(roles: str) -> str:
    """One marked individual such as '학생 A', 'A학생', '학생 김가상', '김가상 학생'."""
    return (
        rf"(?<![가-힣A-Za-z0-9])(?:(?:{roles})[ \t]*(?:{_PERSON_ID}|{_NAME})"
        rf"|(?:{_PERSON_ID}|{_NAME})[ \t]*(?:{roles}))"
    )


_STUDENT = _named(r"학생|신청자|장학생|유학생|수혜자|재학생|휴학생")
_STAFF = _named(r"교직원|직원|교수|조교|강사|연구원")
_ADMISSION = r"(?<!직)(?<!직[ \t])(?<!채용[ \t])" + _named(r"지원자|수험생|응시자")
_ANYONE = _named(
    r"학생|신청자|장학생|유학생|수혜자|재학생|휴학생|교직원|직원|교수|조교|강사|연구원"
    r"|지원자|수험생"
)
_TOPIC = r"(?:은|는|이|가)[ \t]+"
_OWNER = r"(?:(?:은|는|이|가|의)[ \t]+|[ \t]+)"
_LABEL = r"[ \t]*(?:[:：=]|은|는|이|가)?[ \t]*"


def _gap(size: int) -> str:
    """Short filler inside one sentence; conditions, exclusions and statistics stop it."""
    return (
        r"(?:(?!만약|가정|경우|기준|평균|제외|전체|이하|이상|미만|[가-힣]면[ \t,])"
        rf"[^\r\n.!?;]){{0,{size}}}?"
    )


# 같은 줄에 요청이 이어져도 문장이 끝났으면 인정한다. 질문, 가정, 인용은 인정하지 않는다.
_STOP = (
    r"(?![가-힣A-Za-z0-9])(?![ \t]*[?？])"
    r"(?![ \t]*[.\"'”’]*[ \t]*(?:라고|라는|고[ \t]*가정))"
)
# 명사로 끝나는 진술("휴학 중이다", "휴학 중인데", "휴학 중.")
_NOUN_END = (
    r"(?:[ \t]*(?:정도|가량|내외|쯤))?"
    r"(?:(?:이다|다|입니다|이에요|예요|이야|야|이고|이며|인데|이라서|이라|라서|이어서|임)" + _STOP
    + r"|(?=[ \t]*(?:$|[\r\n,;!)]|[.](?![0-9]))))"
)
# 이미 일어난 일의 서술("받았다", "받았는데"). 앞에 과거 어간이 온다.
_PAST_END = (
    r"(?:다|습니다|어|어요|는데|고|으며|지만|으니|으니까|음)" + _STOP
)
_DID = r"(?:했|하였)" + _PAST_END
_WAS = r"(?:됐|되었|당했)" + _PAST_END
_GOT = (
    r"받(?:았" + _PAST_END + r"|고[ \t]*있" + _PAST_END + r"|는[ \t]*중" + _NOUN_END
    + r"|고(?![ \t]*(?:있|싶|나))" + _STOP + r")"
)
_ONGOING = r"고[ \t]*있" + _PAST_END
_COUNT = r"(?:[0-9]{1,3}|한|두|세|네|다섯|여섯|일곱|여덟|아홉|열)[ \t]*(?:회|번|차례)"
_POINTS = r"[0-9]{1,3}(?:\.[0-9]{1,2})?[ \t]*점"
_SCHOLARSHIP = r"(?:[가-힣A-Za-z]{1,10}[ \t]*){0,2}장학금"


def _fact(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.MULTILINE)


def _strict(label: str, value: str) -> re.Pattern[str]:
    """A label followed by a value whose own format is distinctive; free text may follow."""
    return _fact(
        rf"(?<![가-힣A-Za-z0-9])(?:{label}){_LABEL}(?P<value>{value})"
        r"(?![A-Za-z0-9]|-[0-9])(?![ \t]*(?:이|가)[ \t]*아니)"
        r"(?![ \t]*번?[ \t]*(?:부터|~))"
    )


_INCOME_PERIOD = r"(?:(?:월|연|연간)[ \t]*)?"
_INCOME_APPROX = r"(?:(?:약|대략)[ \t]*)?"
_INCOME_NOT_A_PERSON = (
    r"(?!(?:예시|성명|이름|OOO|○○|우리|전체|모든|각|지원|대상|평균|일반|신입|재학|휴학)"
    r"(?:의|네|학생|[ \t:：]|$))"
)
_INCOME_NAME = _INCOME_NOT_A_PERSON + r"[가-힣A-Za-z0-9_-]{1,16}?"
_INCOME_SUBJECT = (
    r"(?<!\w)(?:(?:학생|신청자|장학생|수혜자)[ \t]+" + _INCOME_NAME
    + r"|" + _INCOME_NOT_A_PERSON + r"(?:[A-Za-z0-9_-]{1,12}|[가-힣]{2,4})"
    r"[ \t]*(?:학생|신청자|장학생))"
    r"(?:네|의)?[ \t]*"
    r"(?:(?:가구|가정|가족|집|아버지|어머니|부모|보호자|형|누나|오빠|언니|동생|배우자"
    r"|조부모|할머니|할아버지)(?:의)?[ \t]*)?"
)
_INCOME_KIND = (
    _INCOME_PERIOD
    + r"(?:소득(?:[ \t]*(?:인정액|금액))?|총[ \t]*재산|재산(?:[ \t]*금액)?)"
)
_KRW = (
    r"(?:(?=[0-9])(?:[0-9][0-9,]*[ \t]*(?:억|천|백|십)?[ \t]*)+"
    r"|[일이삼사오육칠팔구십백천억]+[ \t]*)(?:만[ \t]*)?원"
)
_INCOME_END = (
    r"(?:[ \t]*(?:정도|가량|내외|쯤))?"
    r"(?:(?:[ \t]*(?:이다|입니다|이에요|예요|다))?"
    r"(?=[ \t]*(?:$|[\r\n,;|!?)]|[.](?![0-9])))"
    r"|(?:이야|야|이고|이며|인데|이라서|라서|임)(?![가-힣A-Za-z0-9]))"
)


UNIVERSITY_RAW_PATTERNS = {
    "university_resident_id": _strict(
        r"주민[ \t]*(?:등록[ \t]*)?번호", r"[0-9]{6}-?[0-9]{7}"
    ),
    "university_personal_account": _fact(
        rf"(?<!\w){_PERSON}(?:(?:은행|지급|입금)[ \t]*)?계좌[ \t]*번호"
        r"[ \t]*(?:[:：=][ \t]*|(?:은|는|이|가)[ \t]+)"
        rf"(?P<value>[0-9](?:[- ]?[0-9]){{6,19}}){_END}"
        rf"|{_ANYONE}{_OWNER}(?:계좌(?:번호)?{_LABEL})?[가-힣]{{1,8}}은행[ \t]*(?:계좌"
        rf"(?:번호)?{_LABEL})?"
        r"(?P<bank>[0-9](?:-?[0-9]){6,19})(?![0-9])"
    ),
    "university_student_id": _strict(
        r"학번", r"[0-9]{6,12}|[0-9](?:[ \t][0-9]){5,11}(?![ \t]?[0-9])"
    ),
    "university_birth_date": _field(
        r"생년월일", r"(?:[12][0-9]{3}[-./][0-9]{1,2}[-./][0-9]{1,2}|[12][0-9]{7})"
    ),
    "university_mobile": _strict(
        r"(?:휴대[ \t]*전화|휴대[ \t]*폰|핸드폰|폰)(?:[ \t]*번호)?",
        r"010[- ]?[0-9]{4}[- ]?[0-9]{4}",
    ),
    "university_personal_email": _field(
        _PERSON + r"(?:이메일|전자[ \t]*우편|email)(?:[ \t]*주소)?",
        r"[A-Z0-9.!#$%&'*+/=?^_\x60{|}~-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+",
    ),
    "university_gpa": _field(
        _PERSON + r"(?:학업[ \t]*)?(?:평점|GPA|학점(?=[ \t]*[:：=은는이가][ \t]*[0-5]\.))",
        r"[0-5](?:\.[0-9]{1,2})?",
    ),
    "university_scholarship_amount": _field(
        _PERSON + r"(?:장학금[ \t]*(?:수혜액|수령액|지급액)|장학[ \t]*수혜[ \t]*금액)",
        r"(?:[0-9]{1,3}(?:,[0-9]{3})+|[0-9]+)[ \t]*(?:만[ \t]*)?원",
    ),
    "university_scholarship_status": _fact(
        rf"{_STUDENT}(?:은|는|이|가|에게|한테)[ \t]+{_gap(15)}{_SCHOLARSHIP}(?:을|를|에|이"
        rf"|가)?[ \t]+"
        r"(?P<status>"
        rf"신청(?:[ \t]*완료)?{_DID}"
        rf"|심사[ \t]*중{_NOUN_END}"
        rf"|(?:선정|탈락)(?:{_WAS}|{_DID})"
        rf"|지급(?:할)?[ \t]*예정(?:[ \t]*대상)?{_NOUN_END}"
        rf"|지급(?:이)?[ \t]*(?:완료)?(?:{_WAS}|{_DID})"
        rf"|{_GOT}"
        r")"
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
    "university_exam_score": _fact(
        rf"{_STUDENT}{_OWNER}{_gap(15)}(?:"
        rf"(?:점수|성적)[ \t]*(?:[:：=][ \t]*|(?:은|는|이|가)[ \t]+)(?P<value>{_POINTS}){_NOUN_END}"
        rf"|(?:시험|고사|과목|퀴즈)(?:에서|에)[ \t]+(?P<scored>{_POINTS})(?:을|를)?[ \t]*"
        rf"(?:받았|맞았|기록했|얻었){_PAST_END})"
    ),
    # 12/22 추가: 필요한 근거가 '특정인 연결'이나 '식별값'뿐인 자산만 올렸다.
    # 비공개 여부나 작성된 서류 확인이 필요한 자산은 policy_only로 남는다.
    "university_credential_value": _fact(
        r"(?<![A-Za-z가-힣])(?:"
        r"(?:(?:access|api|secret)[ _-]?(?:key|token)|token|API[ \t]*키|토큰|시크릿|비밀[ \t]*키)"
        r"[ \t]*(?:[:：=]|은|는|이|가)[ \t]*[\"']?"
        r"(?P<token>(?=[A-Za-z._~+/-]*[0-9])[A-Za-z0-9._~+/-]{20,}=*)"
        r"|(?:비밀[ \t]*번호|비번|패스워드|password|passwd)"
        r"[ \t]*(?:[:：=]|은|는|이|가)[ \t]*[\"']?"
        r"(?P<password>(?!https?:)(?=[!-~]*[0-9])(?=[!-~]*[A-Za-z])[!-~]{8,}))"
    ),
    "university_foreign_identifier": _fact(
        r"(?<![가-힣A-Za-z0-9])(?:"
        rf"여권[ \t]*번호{_LABEL}(?P<passport>[A-Z][0-9]{{8}}|[A-Z]{{2}}[0-9]{{7}}"
        rf"|[A-Z][0-9]{{3}}[A-Z][0-9]{{4}})"
        rf"|(?:외국인[ \t]*등록[ \t]*번호|국내[ \t]*거소[ \t]*신고[ \t]*번호){_LABEL}"
        r"(?P<arc>[0-9]{6}-?[5-8][0-9]{6}))(?![A-Za-z0-9])"
    ),
    "university_applicant_number": _strict(
        r"수험[ \t]*번호", r"[A-Z]{0,2}-?[0-9]{5,12}"
    ),
    "university_health": _fact(
        rf"{_ANYONE}{_TOPIC}{_gap(20)}(?P<value>"
        r"(?:[가-힣]{1,8}(?:장애|증|병|암|염|질환)|고혈압|저혈압|당뇨|결핵|천식)(?:을|를|으로"
        r"|로)?[ \t]*(?:"
        rf"진단(?:을)?[ \t]*{_GOT}|(?:치료|수술)(?:를|을)?[ \t]*(?:{_GOT}|중{_NOUN_END})"
        rf"|(?:투병|입원|치료)[ \t]*중{_NOUN_END}|입원{_DID}|앓(?:았{_PAST_END}|{_ONGOING}))"
        r"|(?:청각|시각|지체|뇌병변|발달|지적|언어)[ \t]*장애"
        rf"(?:인{_NOUN_END}|가[ \t]*있{_PAST_END}))"
    ),
    "university_loan_balance": _fact(
        rf"{_STUDENT}{_OWNER}{_gap(12)}대출(?:[ \t]*(?:잔액|금액|원금|금))?"
        rf"(?:[ \t]*[:：=][ \t]*|(?:은|는|이|가)?[ \t]+){_gap(8)}(?P<value>{_KRW})"
        rf"(?:{_NOUN_END}|(?:이|을|를)?[ \t]*(?:남았|남아[ \t]*있|있|받았){_PAST_END})"
    ),
    "university_north_korean_defector": _fact(
        rf"{_STUDENT}{_TOPIC}{_gap(12)}(?P<value>(?:북한[ \t]*이탈[ \t]*주민|탈북민|새터민)"
        rf"(?:[ \t]*(?:장학생|학생|출신))?(?:{_NOUN_END}|(?:으로|에)[ \t]*(?:선정|등록)(?:{_WAS}"
        rf"|{_DID})))"
    ),
    "university_department_year": _fact(
        r"(?:"
        rf"{_STUDENT}{_TOPIC}(?P<value>[가-힣]{{2,12}}(?:과|학부|전공)[ \t]*[1-6]학년){_NOUN_END}"
        rf"|(?<![가-힣])(?P<prefix>[가-힣]{{2,12}}(?:과|학부|전공)[ \t]*[1-6]학년)[ \t]+{_STUDENT}"
        rf"|^[ \t]*(?P<row>{_NAME}[ \t]*[,\t|][ \t]*[가-힣]{{2,12}}(?:과(?<![결효성통초사]과)"
        rf"|학부|전공))"
        rf"(?=[ \t]*[,\t|][ \t]*(?:{_KRW}|[0-9]{{6,12}}|[1-6]학년))(?![^\r\n]*(?:교수|강사)))"
    ),
    "university_home_address": _fact(
        rf"{_ANYONE}(?:"
        rf"{_OWNER}{_gap(6)}(?:주소|거주지|자택){_LABEL}(?P<value>[가-힣0-9 \t]{{1,30}}(?:로|길"
        rf"|동)[ \t]*[0-9]+)"
        rf"|{_TOPIC}(?P<lives>[가-힣0-9 \t]{{1,30}}(?:로|길"
        rf"|동)[ \t]*[0-9]+[^\r\n.!?]{{0,15}}?)에서?[ \t]*"
        rf"(?:산다{_STOP}|삽니다{_STOP}|살아{_STOP}|살{_ONGOING}|거주[ \t]*중{_NOUN_END}"
        rf"|거주한다{_STOP}))"
    ),
    "university_enrollment_status": _fact(
        rf"{_STUDENT}{_TOPIC}{_gap(20)}(?P<value>"
        rf"(?:재학|휴학)[ \t]*중{_NOUN_END}|(?:휴학|자퇴|복학|졸업|수료){_DID}"
        rf"|(?:제적|퇴학){_WAS}|(?:휴학|복학|졸업)[ \t]*예정(?:자)?{_NOUN_END})"
    ),
    "university_work_study": _fact(
        rf"{_STUDENT}{_TOPIC}{_gap(20)}(?P<value>(?:"
        rf"[0-9]{{1,3}}[ \t]*시간[ \t]*(?:국가[ \t]*근로|근로[ \t]*장학)"
        rf"|(?:국가[ \t]*근로|근로[ \t]*장학){_gap(10)}[0-9]{{1,3}}[ \t]*시간))"
        rf"(?:을|를)?[ \t]*(?:근무|일)?{_DID}"
    ),
    "university_attendance": _fact(
        rf"{_STUDENT}{_OWNER}{_gap(20)}(?P<value>"
        rf"{_COUNT}[ \t]*(?:이나[ \t]*)?(?:무단[ \t]*)?(?:결석|지각|조퇴|결강){_DID}"
        rf"|(?:결석|지각|조퇴|결강)(?:을|를)?[ \t]*{_COUNT}[ \t]*{_DID}"
        rf"|(?:결석|지각)(?:[ \t]*(?:횟수|일수))?{_LABEL}[0-9]{{1,3}}[ \t]*(?:회|번|일){_NOUN_END}"
        rf"|출석률{_LABEL}[0-9]{{1,3}}(?:\.[0-9]+)?[ \t]*(?:%|퍼센트){_NOUN_END})"
    ),
    "university_submission": _fact(
        rf"{_STUDENT}{_TOPIC}{_gap(15)}(?P<value>(?:과제|과제물|답안지?|보고서|레포트|리포트)"
        rf"(?:을|를)?[ \t]*"
        rf"{_gap(12)}(?:제출(?:{_DID}|하지[ \t]*(?:않았|못했){_PAST_END})|미제출{_NOUN_END}"
        rf"|(?:안|못)[ \t]*냈{_PAST_END}))"
    ),
    "university_counseling": _fact(
        rf"{_STUDENT}{_TOPIC}{_gap(25)}(?P<value>상담(?:을|를)?[ \t]*(?:{_COUNT}[ \t]*)?{_GOT})"
    ),
    "university_student_discipline": _fact(
        rf"{_STUDENT}{_TOPIC}{_gap(20)}(?P<value>"
        rf"학사[ \t]*경고(?:(?:을|를)?[ \t]*{_gap(8)}{_GOT}|[ \t]*대상(?:자)?{_NOUN_END})"
        rf"|(?:유기정학|무기정학|정학|근신|퇴학|징계)(?:[ \t]*처분)?(?:을|를)?[ \t]*{_GOT}"
        rf"|징계(?:[ \t]*위원회)?에[ \t]*회부{_WAS})"
    ),
    "university_admission_result": _fact(
        rf"{_ADMISSION}{_OWNER}{_gap(25)}(?P<value>"
        rf"(?:불합격|합격|탈락)(?:{_NOUN_END}|{_DID}|{_WAS})"
        rf"|예비[ \t]*(?:순위[ \t]*)?[0-9]{{1,3}}[ \t]*(?:번|순위){_NOUN_END}"
        rf"|(?:면접|서류|논술|실기)(?:[ \t]*(?:평가|전형))?(?:[ \t]*점수)?(?:은|는|이|가|에서"
        rf"|:)[ \t]*{_POINTS}"
        rf"(?:{_NOUN_END}|(?:을|를)[ \t]*받았{_PAST_END}))"
    ),
    "university_staff_salary": _fact(
        rf"{_STAFF}{_OWNER}{_gap(12)}(?:월급|급여|기본급|연봉|수당|성과급|봉급|보수)"
        rf"(?:[ \t]*[:：=][ \t]*|(?:은|는|이|가)?[ \t]+)(?P<value>{_KRW}){_NOUN_END}"
    ),
    "university_staff_discipline": _fact(
        rf"{_STAFF}{_OWNER}{_gap(20)}(?P<value>"
        rf"(?:견책|감봉|정직|강등|해임|파면|직위[ \t]*해제|징계)(?:[ \t]*처분)?"
        rf"(?:(?:을|를)?[ \t]*(?:[0-9]{{1,2}}[ \t]*개월(?:을)?[ \t]*)?{_GOT}|{_WAS})"
        rf"|(?:근무[ \t]*평정|(?:근무|인사|업무|성과)[ \t]*평가){_LABEL}(?:[SABCDE][ \t]*등급"
        rf"|{_POINTS}){_NOUN_END})"
    ),
    "university_recruitment_result": _fact(
        rf"(?<![가-힣])(?:채용"
        rf"|[가-힣]{{1,6}}직)[ \t]*{_named('지원자').replace('(?<![가-힣A-Za-z0-9])', '', 1)}"
        rf"{_OWNER}{_gap(20)}(?P<value>"
        rf"{_POINTS}(?:{_NOUN_END}|(?:을|를)[ \t]*받(?:았{_PAST_END}|아[ \t]))"
        rf"|(?:불합격|합격|탈락)(?:{_NOUN_END}|{_DID}|{_WAS}))"
    ),
    "university_tuition_payment": _fact(
        rf"{_STUDENT}{_OWNER}{_gap(12)}등록금(?P<value>{_gap(18)}(?:"
        rf"(?:미납|체납)(?:[ \t]*(?:상태|중))?(?:{_NOUN_END}|{_DID})"
        rf"|(?:안|못)[ \t]*냈{_PAST_END}|(?:납부|환불)(?:{_DID}|하지[ \t]*(?:않았|못했){_PAST_END})"
        rf"|(?:환불|납부|미납)(?:액|금)?{_LABEL}{_KRW}{_NOUN_END}))"
    ),
    "university_dormitory": _fact(
        rf"{_STUDENT}{_TOPIC}{_gap(10)}(?P<value>(?:[가-힣A-Za-z0-9]{{1,10}}(?:관|동)"
        rf"|기숙사)[ \t]*[0-9]{{1,4}}호실?)"
        rf"(?:에|에서|로|으로)?[ \t]*(?:배정(?:{_WAS}|{_GOT})|(?:입사|입실|퇴사|퇴실){_DID}"
        rf"|산다{_STOP}|살아{_STOP}|살{_ONGOING}|거주[ \t]*중{_NOUN_END})"
    ),
}
