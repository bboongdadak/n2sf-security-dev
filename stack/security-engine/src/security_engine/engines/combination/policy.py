"""University v0.4 synthetic text evaluation. No delivery or model transport."""

import hashlib
import json
import re
from importlib.resources import files

from .v04_general import matches_general_query
from .v04_university import UNIVERSITY_RAW_PATTERNS


def _load(name):
    return json.loads(files(__package__).joinpath(name).read_text(encoding="utf-8"))


CAT = _load("v04_catalog.json")
BASE = _load("v04_baseline.json")
ASSETS = {a["asset_id"]: a for a in CAT["assets"]}
RULES = {
    b["rule_id"]: a["asset_id"]
    for a in ASSETS.values()
    for b in [a["runtime"], *a.get("additional_runtime_bindings", [])]
    if b["kind"] != "policy_only"
}
PUBLIC = {r["text"]: RULES[r["rule_id"]] for r in BASE["public_approvals"]}
PATTERNS = dict(
    UNIVERSITY_RAW_PATTERNS,
    private_key_header=re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED |DSA )?PRIVATE KEY-----"
    ),
    bearer_authorization_header=re.compile(
        r"(?im)^Authorization:[ \t]*Bearer[ \t]+[a-zA-Z0-9._~+/-]+=*[ \t]*$"
    ),
)
ORDER = {"C": 3, "S": 2, "O": 1}
PERSON = re.compile(
    r"(?:학생|신청자|장학생|수혜자)\s+(?!중 |중에서|모두|전체|평균|성명|이름|OOO|예시|정보|지원|대상)[가-힣A-Za-z0-9_-]{1,16}(?:의|네|은|는|이|가|\s|$)|[가-힣A-Za-z0-9_-]{1,12}\s*학생(?:의|네|은|는|이|가|\s)"  # noqa: E501
)
AMBIG = re.compile(
    r"예시|예문|예를 들어|가정하|이라면|인 경우|아니|않았|미확정|빈 양식|가정하면|부인|사실이 아니|사실무근|거짓|아니다|취소|철회|반려|[?？]"  # noqa: E501
)
AWARD = re.compile(r"장학(?:금|생|\s*심사)|생활장학")
STATE = re.compile(
    r"신청했|신청하였|심사\s*중|선정(?:됐|되었)|지급(?:이)?\s*(?:예정|완료|확정)|수혜(?:액|했다)"
)
ROSTER = re.compile(
    r"(?:신청자|학생)(?:는|은|이|가)?\s+(?!중\s|가운데|모두|전체|평균|총\s|미상|OOO)([가-힣A-Za-z]{1,8}(?:과|와)?(?:\s+[가-힣A-Za-z]{1,8})?)\s*(?:한|두|[1-9])\s*명"  # noqa: E501
)


def decision(grade):
    return {"O": "ALLOW", "C": "BLOCK", "S": "BLOCK"}.get(grade, "HOLD")


def record(aid, text, start, end, reason, *, verified=True):
    a = ASSETS[aid]
    needed = CAT["asset_common_facts"] + a["required_facts"]
    if a["baseline_grade"] == "O":
        needed += CAT["public_required_facts"]
    return dict(
        asset=aid,
        baseline=a["baseline_grade"],
        candidate=a["team_draft_grade"],
        confirmed=verified,
        required=needed,
        reason=reason,
        span=(start, end),
        quote=text[start:end],
        kind=a["runtime"]["kind"],
    )


def report(hits, category=None):
    grade = max((x["baseline"] for x in hits if x["confirmed"]), key=ORDER.get, default=None)
    status = grade or ("GENERAL" if category else "UNRESOLVED")
    return dict(grade=grade, status=status, action=decision(grade), hits=hits, category=category)


# Match complete declarations. A question in a later sentence must not erase
# a prior disclosure. Public approvals and GENERAL are still whole-input only.
BOUNDARY = re.compile(r"(?<![0-9])\.(?=\s|$)|[!?？。\n]|(?<=[0-9])\.(?![0-9])")
NAMED = r"(?:학생|장학생|신청자)\s+(?!전체|평균|미상|중\s|모두|OOO|예시)[가-힣A-Za-z0-9_-]{1,12}"
DIRECT_AWARD = re.compile(
    NAMED + r"(?:은|는|이|가)\s+(?:[가-힣A-Za-z0-9_-]+\s+){0,3}[가-힣]*장학금(?:에|을|를)?\s*"
    r"(?:신청(?:을?\s*완료)?(?:했다|했습니다)|신청을?\s*마쳤다"
    r"|심사\s*중(?:이다|입니다)|선정(?:됐다|되었다|됐습니다|되었습니다)"
    r"|지급(?:이)?\s*(?:완료|확정|예정(?:\s*대상)?)(?:됐다|되었다|되었습니다|됐습니다|이다|입니다)"
    r"|[0-9][\d,]*\s*만?\s*원(?:을|를)?\s*(?:받았다|받았습니다|수령했다|수령했습니다))"
    r"\s*[.]?\s*$"
)
SCORE = re.compile(
    NAMED
    + r"의\s*(?:시험|과목)\s*(?:점수|성적)(?:는|은|:|：)\s*\d{1,3}(?:\.\d+)?\s*점(?:이다|입니다)?[.]?\s*$"  # noqa: E501
)


def _parts(text):
    offset = 0
    for match in BOUNDARY.finditer(text):
        yield offset, text[offset : match.end()]
        offset = match.end()
    if offset < len(text):
        yield offset, text[offset:]


def _private(text, hits):
    for offset, part in _parts(text):
        for rule in BASE["raw_rules"]:
            if rule["grade"] == "C":
                continue
            aid = RULES[rule["rule_id"]]
            for m in PATTERNS[rule["detector"]].finditer(part):
                required = ASSETS[aid]["required_facts"]
                prior = part[: m.start()].rsplit(",", 1)[-1]
                linked = PERSON.search(prior + m.group()) is not None
                verified = ("person_linked" not in required or linked) and not AMBIG.search(part)
                hits.append(
                    record(
                        aid,
                        text,
                        offset + m.start(),
                        offset + m.end(),
                        rule["rule_id"]
                        + (" · 원문 값 확인" if verified else " · 개인 연결 또는 진술 미확인"),
                        verified=verified,
                    )
                )
        if AMBIG.search(part):
            continue
        for aid, pattern in [("SCH-19", DIRECT_AWARD), ("SCH-17", SCORE)]:
            match = pattern.search(part)
            if match and not any(
                h["asset"] == aid and h["confirmed"] and h["span"][0] >= offset for h in hits
            ):
                hits.append(
                    record(
                        aid,
                        text,
                        offset + match.start(),
                        offset + match.end(),
                        "개인별 진술 원문 대조",
                    )
                )
        if AWARD.search(part) and "신청자" in part and ROSTER.search(part):
            hits.append(
                record("SCH-19", text, offset, offset + len(part), "개별 장학 신청자 직접 진술")
            )


def classify(text, *, verified_designations=frozenset(), anonymous_reviews=frozenset()):
    """Only exact approved complete synthetic inputs can receive O."""
    # Evidence sets must be supplied by a trusted caller AFTER verification.
    # They cannot be populated by the CLI, a prompt or the model.
    fingerprint = hashlib.sha256(text.encode("utf8")).hexdigest()
    if fingerprint in verified_designations:
        return report([record("IT-05", text, 0, len(text), "외부 검증된 공식 지정 원문 일치")])
    if text in PUBLIC:
        aid = PUBLIC[text]
        # The table alone is not independent proof of non-reidentifiability.
        ok = (
            "non_reidentifiable" not in ASSETS[aid]["required_facts"]
            or fingerprint in anonymous_reviews
        )
        return report(
            [
                record(
                    aid,
                    text,
                    0,
                    len(text),
                    "합성 승인 원문 전체 일치" + ("" if ok else " · 비식별 검증 미제공"),
                    verified=ok,
                )
            ]
        )
    hits = []
    for rule in BASE["raw_rules"]:
        if rule["grade"] != "C":
            continue
        for m in PATTERNS[rule["detector"]].finditer(text):
            hits.append(record(RULES[rule["rule_id"]], text, m.start(), m.end(), rule["rule_id"]))
    _private(text, hits)
    # A later explicit correction can invalidate earlier evidence even across
    # a sentence boundary. Do not treat an ordinary follow-up as a correction.
    for hit in hits:
        if not hit["asset"].startswith("SCH"):
            continue
        tail = text[hit["span"][1] :]
        if re.search(
            r"(?:정정(?:한다|합니다)|(?:앞|이전|위)(?:서|의)?\s*(?:문장|진술|금액|내용).{0,24}(?:예문|예시|취소|철회|사실이 아니|오류|정정))",  # noqa: E501
            tail,
        ):
            hit.update(confirmed=False, reason="후속 정정·예시 표기 · 원문 재검토")

    def add(aid, reason, confirmed=False):
        if not any(h["asset"] == aid and (h["confirmed"] or not confirmed) for h in hits):
            hits.append(record(aid, text, 0, len(text), reason, verified=confirmed))

    # A review hint for a policy-only asset is never a classification rule.
    roster = ROSTER.search(text)
    named = PERSON.search(text)
    if (
        roster
        or (named and not re.search(r"(?:학생|신청자) 중 ", text))
        or re.search(r"학생\s*(?:이름|성명)\s*[:：]\s*\S+", text)
    ):
        add("SCH-10", "성명과 학생 식별 맥락 검토")
    if (named or roster) and re.search(r"(학과|전공|\d학년)", text):
        add("SCH-12", "특정 학생과 학과·학년 연결 검토")
    if "비공개" in text and re.search(r"심사|평가|선발", text):
        add("SCH-21", "실제 비공개 심사 기록 여부 검토")
    if "기밀" in text:
        add("IT-05", "공식 기밀 지정 증빙 미검증")
    if AWARD.search(text) and (STATE.search(text) or "신청자" in text):
        add("SCH-19", "학생별 귀속·상태 확인 필요")
    category = (
        next(
            (
                r["category"]
                for r in BASE["general_query_rules"]
                if matches_general_query(text, r["category"])
            ),
            None,
        )
        if not hits
        else None
    )
    return report(hits, category)


def cumulative(inputs, linked, complete):
    """Keep detected protection even when some content is still unresolved."""

    def strongest(reports):
        return max((r["grade"] for r in reports if r["grade"]), key=ORDER.get, default=None)

    before = strongest(inputs)
    if before == "O" and any(r["grade"] != "O" for r in inputs):
        before = None
    after = strongest(inputs + linked)
    if after == "O" and (not complete or any(r["grade"] != "O" for r in inputs) or linked):
        after = None
    if before and after and ORDER[after] > ORDER[before]:
        up = "예"
    elif before and after and (complete or before == "C" or linked and strongest(linked)):
        up = "아니오"
    else:
        up = "미확정"
    return dict(before=before, grade=after, action=decision(after), raised=up)
