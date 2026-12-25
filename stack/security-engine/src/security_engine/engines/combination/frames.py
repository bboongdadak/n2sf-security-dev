"""Typed argument frames and unambiguous local evidence, with no grade authority."""

from dataclasses import dataclass, replace

from . import alignment, input_evidence, readings, semantic, source_proof
from .source_proof import require


@dataclass(frozen=True)
class Frame:
    relation: str
    object: str
    extent: str = "ONE_EVENT"


def finite(value):
    # Past marker on a contracted stem (final ssang-siot).
    if (
        value.endswith("습니다")
        and len(value) > 3
        and "가" <= value[-4] <= "힣"
        and (ord(value[-4]) - ord("가")) % 28 == 20
    ):
        return value[:-3] + "다"
    return alignment.register(value)


def frame(words, asset):
    """Only parse the variable tail. The identical left context is retained."""
    if len(words) < 2:
        return None
    *left, noun, verb = words
    obj, case = source_proof.suffix(noun, ("을", "를", "에", "으로", "로"))
    acc = case in ("을", "를")
    if not left:
        return binary(asset, noun, verb, obj, case, acc)
    if (
        asset == "LIFE-01"
        and len(words) == 4
        and words[0].endswith(("기숙사에", "생활관에"))
        and words[1:] == ("들어가", "살기", "시작했다")
    ):
        return Frame("MOVE_IN", words[0][:-1])
    if (
        len(words) == 4
        and asset == "SCH-17"
        and words[0] in {"성적이", "점수가"}
        and words[3] == "점이었다"
    ):
        return Frame("SCORE", " ".join(words[1:]))
    if asset == "SCH-17" and len(words) == 4:
        course, kind, number, unit = words
        if course.endswith("에서") and number == "점을" and unit == "받았다":
            return Frame("MEASURED_SCORE", course[:-2], kind)
        if kind in {"점수가", "성적이"} and unit == "점이었다":
            return Frame("MEASURED_SCORE", course, number)
    if len(words) != 3:
        return None
    head, marker = source_proof.suffix(left[0], ("을", "를"))
    if (
        asset == "LIFE-01"
        and not marker
        and acc
        and obj in {"배정", "승인", "지정", "통보"}
        and verb == "받았다"
    ):
        return Frame("RECEIVE_" + obj, head)
    if (
        asset == "IT-04"
        and marker
        and head.endswith(("비밀번호", "암호"))
        and noun == "다시"
        and verb == "설정했다"
    ):
        return Frame("RESET", head)
    if asset in {"FIN-02", "SCH-07"} and verb in {"납부했다", "냈다"}:
        if head.endswith(("금의", "비의", "료의", "이자의")) and acc and obj in {"반", "절반"}:
            return Frame("PAYMENT", head[:-1], "HALF")
        if (
            marker
            and head.endswith(("금", "비", "료", "이자"))
            and noun in {"전액", "다", "전부", "모두"}
        ):
            return Frame("PAYMENT", head, "FULL")
    if (
        not marker
        and acc
        and obj in {"신청", "예약", "취소", "연장", "제출", "등록"}
        and verb == "했다"
    ):
        return Frame(obj, head)
    if marker and noun == "다시" and verb in {"제출했다", "등록했다", "신청했다"}:
        return Frame("REPEAT_" + verb[:-2], head)
    if (
        asset == "FIN-02"
        and head.endswith(("금", "비", "료"))
        and verb == "신청했다"
        and ((marker and noun == "돌려달라고") or (not marker and obj == "환불" and acc))
    ):
        return Frame("REQUEST_REFUND", head)
    if asset == "SCH-17" and left[0] in {"성적이", "점수가"} and verb == "점이었다":
        return Frame("SCORE", noun)
    if (
        asset == "FIN-02"
        and marker
        and head.endswith(("금", "비", "료"))
        and noun in {"전액", "모두", "전부"}
        and verb in {"돌려받았다", "환불받았다"}
    ):
        return Frame("REFUND_RECEIVED", head, "FULL")
    if (
        asset == "FIN-02"
        and not marker
        and head == "분할"
        and acc
        and obj == "납부"
        and verb.endswith("했다")
    ):
        return Frame(verb[:-2], "분할 납부")
    if (
        asset == "SCH-07"
        and marker
        and head.endswith(("금", "대출", "이자", "채무", "빚"))
        and noun in {"전액", "다", "전부", "모두"}
        and verb in {"상환했다", "갚았다"}
    ):
        return Frame("REPAY", head, "FULL")
    if asset == "SCH-07" and head.endswith(("대출", "대출금", "채무")):
        if (not marker and acc and obj == "상환" and verb in {"마쳤다", "완료했다"}) or (
            marker and noun in {"다", "모두", "전부"} and verb == "갚았다"
        ):
            return Frame("REPAY", head, "FULL")
    if (
        asset == "ACA-07"
        and head in {"근신", "정학", "퇴학", "견책", "감봉"}
        and not marker
        and acc
        and obj in {"징계", "처분"}
        and verb == "받았다"
    ):
        return Frame("SANCTION", head)
    return None


def align(a, b, asset):
    """A typed predicate consumes all remaining words on both sides."""
    x = (*a.arguments, a.operator)
    y = (*b.arguments, b.operator)
    if x == y or a.negative or b.negative or not (a.completed and b.completed):
        return None
    if any(w.endswith(("대신", "대리로", "예정", "경우", "라면", "한다면", "아닌")) for w in x + y):
        return None
    for n in range(min(len(x), len(y)) - 1):
        if x[:n] != y[:n]:
            break
        p, q = frame(x[n:], asset), frame(y[n:], asset)
        if not p or not q or p.object != q.object or p.extent != q.extent:
            continue
        if p == q or (p.relation, q.relation) == ("RECIPIENT", "PARTICIPANT"):
            return (p.relation, q.relation, x[:n], p.object, p.extent)
    return None


def bounded(text, group, q, outcome):
    if not q or text.count(q) < 2:
        return q
    _, lo = semantic._span(text, group)
    hi, _ = semantic._span(text, outcome)
    gap = text[lo:hi].strip()
    require(
        lo < hi and gap.count(q) == 1 and q in gap.split() and source_proof.universal(gap) == "ALL",
        "AMBIGUOUS_QUANTIFIER",
    )
    semantic._span(text, gap)
    return gap


def access_action(target, action):
    action = finite(action)
    if target.endswith(" 다시") and action == "설정했다":
        target = target.removesuffix(" 다시")
        action = "재설정했다"
    head = source_proof.suffix(target, ("에서", "으로", "에", "로", "을", "를"))[0]
    if action in {"로그인했다", "로그아웃했다", "접속했다"}:
        return head.endswith(("계정", "포털", "시스템", "서버"))
    if action in {"풀었다", "해제했다"}:
        return head.endswith("계정의 잠금")
    return action in {"변경했다", "바꿨다", "재설정했다"} and head.endswith(
        ("계정의 비밀번호", "계정의 암호")
    )


def complete_access(text, r):
    # The event's actual time can satisfy the independent detail requirement.
    # A name, a system or a planned login alone supplies no such evidence.
    if (
        r.asset != "IT-04"
        or r.detail
        or not r.person
        or r.scope != text
        or r.state != "asserted"
        or r.student != "학생"
    ):
        return r
    line = source_proof.terminal(text)
    prefix = r.person + " " + r.student
    if not line.startswith((prefix + "은 ", prefix + "이 ")) or not line.endswith(" " + r.value):
        return r
    # Separate activity time and system from the complete finite predicate.
    # Reviewer boundaries may straddle a possessive or case marker, but
    # they must cover the same unbroken system-to-result interval.
    start = len(prefix) + 2
    lo, hi = semantic._span(line, r.context)
    x, end = semantic._span(line, r.value)
    if not (start < lo < hi <= x < end == len(line)) or line[hi:x].strip() not in {
        "",
        "에",
        "에서",
        "으로",
        "로",
        "을",
        "를",
        "의",
    }:
        return r
    when = line[start:lo].strip()
    target, _, action = line[lo:].rpartition(" ")
    if not (time_detail(when) and access_action(target, action)):
        return r
    return r.model_copy(update={"detail": when})


def enrich(channel):
    def read(text):
        r = channel(text)
        if isinstance(r, input_evidence.Evidence):
            return complete_access(text, r)
        if getattr(r, "population", ()) and r.population[0] == "ALL":
            f, g, q, v = r.population
            expanded = bounded(text, g, q, v)
            if expanded != q:
                return replace(r, population=(f, g, expanded, v))
        return r

    return read


def role(normalized, doc, r, hierarchy, grammar):
    # Occupant grammar operates on the remainder only. Channel and issuer
    # must match separately, before removing a reporting prefix.
    from types import SimpleNamespace

    form = " 공지에 따르면 "
    if form not in doc.text:
        return source_proof.compare_role(normalized, doc, r, hierarchy, grammar)
    issuer, _, source = source_proof.terminal(doc.text).partition(form)
    require(issuer.isalpha() and len(issuer) >= 2, "UNKNOWN_PROVENANCE")
    report, sep, current = normalized.partition(form)
    if not sep:
        current = normalized
    require(not sep or report == issuer, "UNSUPPORTED_ISSUER")
    proof = source_proof.compare_role(
        current, SimpleNamespace(text=source, identifier=doc.identifier), r, hierarchy, grammar
    )
    require(not proof["issuer"] and not proof["reported_by"], "NESTED_ATTRIBUTION")

    def move(spans, n):
        return tuple((a + n, b + n) for a, b in spans)

    n = len(issuer + form)
    return dict(
        proof,
        issuer=issuer,
        reported_by=report if sep else "",
        source_spans=move(proof["source_spans"], n),
        spans=move(proof["spans"], n if sep else 0),
    )


def expanded(value):
    # The same subject must govern both predicates, in the same order.
    issuer, pieces = alignment.notice_clauses(value)
    if len(pieces) == 2:
        first, second = pieces
        _, tail = alignment.shared(first, second)
    else:
        (line,) = pieces
        ((i, token),) = [
            (line.index(token), token)
            for token in ("있으며 ", "있고 ", "있으며, ", "있고, ", "없으며 ", "없고 ")
            if line.count(token) == 1
        ]
        first = line[:i] + token[0] + "다"
        tail = line[i + len(token) :]
    alignment.topic(first)
    require(
        first.endswith(("있다", "없다"))
        and tail
        and not any(
            w.endswith(("는", "은", "가", "이"))
            and not (
                w.endswith("하는") and following.startswith(("법을", "방법을", "절차를", "요령을"))
            )
            for w, following in zip(tail.split()[:-1], tail.split()[1:], strict=True)
        ),
        "SECOND_SUBJECT",
    )
    return issuer, first, tail


def notice(trial, text, base, pair):
    # Invoked only after the existing notice type, population, issuer,
    # appointment and coverage gates reached the final comparison.

    (doc,) = [d for d in trial._sources if d.identifier == pair[0].comparison.reading.source]
    token = alignment.permit(text, doc, pair, trial.reported)
    require(
        doc.asset
        in {"LIFE-03", "ACA-04", "ADM-03", "HR-03", "SCH-23", "SCH-24", "SCH-25", "SCH-26"}
        and not trial.hierarchy.locate(doc.text)
        and not any(
            r.population
            or r.comparison.publication.cohort
            or r.comparison.publication.student
            or r.comparison.distribution
            for r in pair
        ),
        "NOTICE_ONLY",
    )
    # A dative restriction is a recipient, never the actor of a personal record.
    words = doc.text.split()
    for i, w in enumerate(words):
        if "학생" in w:
            require(
                w.endswith("학생에게만")
                or (i == 0 and w == "학생" and service_topic(doc.text, text))
                or (w == "학생" and i + 1 < len(words) and words[i + 1].endswith("에게만")),
                "UNBOUND_RECIPIENT",
            )
    try:
        how = alignment.same_notice(text, doc.text)
    except ValueError:
        require(coordinate(text) == coordinate(doc.text), "NOTICE_CONTENT_CHANGED")
        how = "SHARED_TOPIC"
    votes = [
        ["O", [r.comparison.reading.source, text, r.comparison.publication.citation, "FULL"]]
        for r in pair
    ]
    result = readings.verify(text, base, trial._sources, *votes)
    if result["grade"] == "O":
        proof = dict(kind="NOTICE", binding=token, revision=doc.revision, alignment=how)
        result["disclosure"] = dict(source=doc.identifier, binding=token, source_proof=proof)
        trial._verified[token] = proof
    return result


def coordinate(text):
    # Preserve complete second clauses. Joining/splitting never licenses
    # a change to their condition, polarity, time or distribution.
    issuer, pieces = alignment.notice_clauses(text)
    first = pieces[0]
    if (
        len(pieces) == 2
        and first.endswith("한다")
        and not pieces[1].startswith(("이 ", "그 ", "해당 "))
    ):
        return issuer, first, stative(pieces[1])
    if len(pieces) == 1:
        for token in ("하며, ", "하고, ", "하며 ", "하고 "):
            if first.count(token) == 1:
                head, tail = first.split(token)
                require(head and tail and head[-1].isalpha(), "INCOMPLETE_CLAUSE")
                return issuer, head + "한다", stative(tail)
    return expanded(text)


def stative(clause):
    # Only finite adjectival inflection. Preserve dynamic -한다.
    stem, _ = source_proof.suffix(clause, ("가능한다", "불가능한다"))
    if _:
        return stem + " " + _.replace("한다", "하다")
    return clause


def issuer_clause(line, group, q, outcome):
    start, _ = semantic._span(line, group)
    pre = line[:start]
    if pre.endswith(" 공지에 따르면 "):
        office = pre.removesuffix(" 공지에 따르면 ")
        require(len(office) > 1 and office.isalpha(), "UNKNOWN_PROVENANCE")
        claim = source_proof.aggregate(line[start:], group, q, outcome)
        return replace(
            claim,
            issuer=office,
            boundaries=tuple((a + start, b + start) for a, b in claim.boundaries),
        )
    return source_proof.aggregate(line, group, q, outcome)


def service_topic(source, text):
    # A bare initial category can modify a service. It cannot be promoted
    # when it is itself the topic, or when the rest adds a second actor.
    def title(line):
        words = line.split(". ")[0].split()
        for n, w in enumerate(words):
            if w.endswith(("는", "은")):
                # For a locative statement, require the topic to describe
                # an institutional service, with its collective title intact.
                locative = (
                    any(
                        v.endswith(
                            (
                                "행사",
                                "대회",
                                "설명회",
                                "축제",
                                "박람회",
                                "공연",
                                "전시",
                                "교육",
                                "회의",
                            )
                        )
                        for v in words[1:n]
                    )
                    and any(v.endswith("에") for v in words[n + 1 :])
                    and words[-1].rstrip(".") in {"있다", "있습니다", "있어요"}
                    and w[:-1].endswith(
                        ("본부", "사무국", "사무소", "운영부", "안내소", "데스크", "부서", "지원실")
                    )
                )
                require(
                    n >= 2
                    and (
                        locative
                        or w[:-1].endswith(
                            (
                                "처",
                                "부스",
                                "접수",
                                "창구",
                                "실",
                                "행사",
                                "신청",
                                "안내",
                                "예약",
                                "모집",
                                "등록",
                                "센터",
                                "교실",
                            )
                        )
                    ),
                    "UNBOUND_SERVICE",
                )
                return tuple(words[: n + 1])
            require(
                w.isalpha()
                and not w.endswith(("에게", "에서", "중", "만", "전원", "모두", "만을")),
                "OTHER_ARGUMENT",
            )
        raise ValueError("MISSING_SERVICE")

    return title(source) == title(text)


def time_detail(value):
    # The clock expression has to be separate from the protected activity.
    parts = value.split()
    if not 1 <= len(parts) <= 7:
        return False
    if parts[-1] == "반에" and len(parts) >= 3 and parts[-2].endswith("시"):
        parts = parts[:-2] + [parts[-2] + "에"]
    unit = parts[-1]
    if not unit.endswith(
        (
            "시에",
            "분에",
            "일에",
            "월에",
            "오전에",
            "오후에",
            "밤에",
            "저녁에",
            "아침에",
            "새벽에",
            "낮에",
            "학기에",
            "주에",
            "요일",
        )
    ):
        return False
    for i, token in enumerate(parts[:-1]):
        if (
            token.isdecimal()
            or token
            in {
                "그제",
                "어제",
                "오늘",
                "어젯밤",
                "지난",
                "이번",
                "오전",
                "오후",
                "낮",
                "밤",
                "아침",
                "저녁",
                "새벽",
            }
            or token.endswith(("요일", "월", "일", "주", "년", "시", "학기"))
        ):
            continue
        if parts[i + 1].startswith(("시", "분")) and token in {
            "한",
            "두",
            "세",
            "네",
            "다섯",
            "여섯",
            "일곱",
            "여덟",
            "아홉",
            "열",
            "열한",
            "열두",
        }:
            continue
        return False
    return True


def binary(asset, noun, verb, obj, case, acc):
    """Bind a single overt argument to its case and licensed activity."""
    if (
        asset == "ACA-05"
        and obj.endswith(("일정", "시간", "장소", "날짜"))
        and acc
        and verb in {"변경했다", "바꿨다"}
    ):
        return Frame("CHANGE", obj)
    if (
        asset == "LIFE-02"
        and acc
        and obj.endswith(("도서", "책", "자료", "교재", "서적", "장비", "기기", "물품"))
        and verb in {"반납했다", "돌려줬다", "돌려주었다"}
    ):
        return Frame("RETURN", obj)
    if asset == "FAC-01" and noun.endswith("에서") and verb in {"퇴장했다", "나왔다"}:
        return Frame("EXIT", noun[:-2])
    if asset == "IT-04" and obj.endswith(("비밀번호", "암호")) and acc and verb == "재설정했다":
        return Frame("RESET", obj)
    if (
        asset == "LIFE-01"
        and acc
        and verb.endswith("받았다")
        and verb[:-3] in {"배정", "승인", "지정", "통보"}
    ):
        return Frame("RECEIVE_" + verb[:-3], obj)
    if (
        acc
        and verb in {"끝냈다", "마쳤다", "완료했다"}
        and asset in {"SCH-22", "ACA-02", "ACA-05", "LIFE-02", "ACA-01"}
        and obj.endswith(
            ("근로", "활동", "실습", "교육", "연수", "검사", "상담", "등록", "반납", "수업")
        )
    ):
        return Frame("COMPLETE", obj)
    if asset == "FIN-02" and acc and obj == "분납" and verb.endswith("했다"):
        return Frame(verb[:-2], "분할 납부")
    if asset == "LIFE-01" and acc and obj in {"방", "호실"} and verb == "옮겼다":
        return Frame("MOVE", "ROOM")
    if asset == "IT-04" and acc and obj.endswith("잠금") and verb in {"해제했다", "풀었다"}:
        return Frame("UNLOCK", obj)
    if asset == "LIFE-02" and acc and obj.endswith("기간") and verb in {"연장했다", "늘렸다"}:
        return Frame("EXTEND", obj)
    if (
        asset == "ACA-07"
        and acc
        and obj in {"근신", "정학", "퇴학", "견책", "감봉"}
        and verb == "받았다"
    ):
        return Frame("SANCTION", obj)
    if asset == "LIFE-01" and acc and obj.endswith("신청서") and verb in {"냈다", "제출했다"}:
        return Frame("APPLICATION", obj)
    if acc and verb in {"신청했다", "예약했다", "취소했다", "연장했다", "제출했다", "등록했다"}:
        return Frame(verb[:-2], obj)
    if (
        asset == "ACA-02"
        and acc
        and verb.startswith("재")
        and verb[1:] in {"제출했다", "등록했다", "신청했다"}
    ):
        return Frame("REPEAT_" + verb[1:-2], obj)
    if (
        asset == "IT-04"
        and acc
        and obj.endswith(("비밀번호", "암호"))
        and verb in {"변경했다", "바꿨다"}
    ):
        return Frame("CHANGE_CREDENTIAL", obj)
    # Nominal events take case according to the participant's semantic role.
    if (
        asset == "ACA-01"
        and case == "에"
        and obj.endswith(("수업", "강의", "실습", "세미나"))
        and verb in {"출석했다", "나왔다", "참석했다"}
    ):
        return Frame("ATTEND", obj)
    if asset == "ACA-05" and obj.endswith("상담"):
        if acc and verb == "받았다":
            return Frame("RECIPIENT", obj)
        if case == "에" and verb == "참여했다":
            return Frame("PARTICIPANT", obj)
    if (
        asset == "SCH-22"
        and obj.endswith("근로")
        and ((acc and verb == "했다") or (case == "에" and verb == "참여했다"))
    ):
        return Frame("WORK", obj)
    if (
        asset == "IT-04"
        and obj.endswith("계정")
        and case in ("에", "으로")
        and verb == "로그인했다"
    ):
        return Frame("ACCOUNT_ACCESS", obj)
    if (
        asset == "LIFE-01"
        and case == "에"
        and obj.endswith(("기숙사", "생활관"))
        and verb == "입사했다"
    ):
        return Frame("MOVE_IN", obj)
    return None
