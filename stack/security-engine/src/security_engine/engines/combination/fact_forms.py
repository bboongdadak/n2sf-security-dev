"""Partial, deterministic Korean equivalence for public administrative facts.

This is a veto-only language layer, independent of reader-supplied frame
values. It does not decide publicity, asset types, identity, or permission.
Unrecognized arguments are retained verbatim and in order."""


def suffix(value, endings):
    for tail in sorted(endings, key=len, reverse=True):
        if value.endswith(tail):
            return value[: -len(tail)].strip(), tail
    return value, ""


def declarative(value):
    # Preserve polarity, aspect and modality. Only speech register changes.
    for old, new in (
        ("다고 합니다", "다"),
        ("다고 해요", "다"),
        ("되었습니다", "됐다"),
        ("되었다", "됐다"),
        ("했습니다", "했다"),
        ("됐습니다", "됐다"),
        ("았습니다", "았다"),
        ("었습니다", "었다"),
        ("았어요", "았다"),
        ("었어요", "었다"),
        ("했어요", "했다"),
        ("였어요", "였다"),
        ("입니다", "이다"),
    ):
        if value.endswith(old):
            return value[: -len(old)] + new
    return value


# Low-ambiguity, reusable administrative verb senses. No entity, document,
# academic course, test identifier, amount, date or complete claim is listed.
def verb_form(tokens):
    end = tokens[-1]
    stem, tense = suffix(end, ("했다", "됐다"))
    if stem and tense == "했다" and not stem.endswith(("못", "안")):
        return *tokens[:-1], stem, "했다"
    if stem and tense == "됐다":
        return *tokens[:-1], stem, "됐다"
    return tokens


def action(tokens):
    """A conservative administrative-register normal form. Keep every argument."""
    words = verb_form(tokens)
    if len(words) >= 3 and words[-1] == "했다" and words[-2].endswith(("을", "를")):
        words = (*words[:-2], words[-2][:-1], "했다")
    if len(words) >= 2 and words[-1] == "했다":
        # Constrain word senses to university administrative actions.
        senses = {"출석": "참석", "결석": "불참"}
        return (*words[:-2], senses.get(words[-2], words[-2]), "했다")
    return words


def measured(tokens):
    """Bind comparison direction, inclusivity, past/present and amount together."""
    if len(tokens) < 3:
        return None
    end = tokens[-1]
    operators = {
        "이상이다": (">=", "present"),
        "이하이다": ("<=", "present"),
        "초과다": (">", "present"),
        "미만이다": ("<", "present"),
        "초과한다": (">", "present"),
        "넘었다": (">", "past"),
        "많다": (">", "present"),
        "많았다": (">", "past"),
        "적다": ("<", "present"),
        "적었다": ("<", "past"),
    }
    if end in operators:
        args = list(tokens[:-1])
        if end.startswith(("많", "적")):
            if not args[-1].endswith("보다"):
                return None
            args[-1] = args[-1][:-2]
        elif end in ("초과한다", "넘었다"):
            args[-1] = suffix(args[-1], ("을", "를"))[0]
        op, tense = operators[end]
    elif tokens[-2:] == ("못", "미친다") and tokens[-3].endswith("에"):
        args = [*tokens[:-3], tokens[-3][:-1]]
        op, tense = "<", "present"
    elif end.endswith("이다") and len(tokens) >= 4 and tokens[-3] in {"적어도", "최소", "최대"}:
        args = [*tokens[:-3], tokens[-2], end[:-2]]
        op, tense = ("<=" if tokens[-3] == "최대" else ">="), "present"
    else:
        return None
    if not args or args[-1] not in {"원", "명", "점", "시간", "건", "회", "일", "개월"}:
        return None
    return ("measure", tuple(args), op, tense)


def result_frame(words):
    """Closed alternations for an affected subject and the same completed event."""
    if len(words) < 2:
        return None
    *prefix, obj, verb = words
    noun, case = suffix(obj, ("을", "를", "이", "가", "에"))
    # An ordered decision is not an application or a future event.
    if (
        case
        and (
            (case in ("을", "를") and verb == "받았다")
            or (case in ("이", "가") and verb == "내려졌다")
        )
        and noun.endswith(("경고", "처분", "명령", "징계", "판정"))
    ):
        return "order", tuple(prefix), noun
    # Distinguish the assigned site from a completed move into it.
    if (case == "에" and verb == "배정됐다") or (case in ("을", "를") and verb == "배정받았다"):
        return "assignment", tuple(prefix), noun
    if prefix and case in ("을", "를") and noun == "승인" and verb == "받았다":
        return "authorization", tuple(prefix)
    if case in ("이", "가") and noun == "승인" and verb == "됐다":
        return "authorization", tuple(prefix)
    if (
        prefix
        and case in ("을", "를")
        and noun in {"등급", "학점", "평점", "만점", "점수"}
        and verb == "받았다"
    ):
        if prefix[-1].endswith("에서"):
            return "score", tuple(prefix[:-1]), prefix[-1][:-2], noun
        if len(prefix) >= 2 and prefix[-2].endswith("에서"):
            return "score", tuple(prefix[:-2]), prefix[-2][:-2], prefix[-1] + " " + noun
    if prefix and verb.endswith("이었다") and verb[:-3] in {"등급", "학점", "평점", "만점", "점수"}:
        if obj in {"점수가", "성적이"}:
            return "score", tuple(prefix[:-1]), prefix[-1], verb[:-3]
        if len(prefix) >= 2 and prefix[-1] in {"점수가", "성적이"}:
            return "score", tuple(prefix[:-2]), prefix[-2], obj + " " + verb[:-3]
    if case in ("을", "를") and verb == "철회했다" and noun.endswith(("신청", "요청", "청구")):
        return "withdrawal", tuple(prefix), noun
    if case in ("을", "를") and verb == "취소했다" and noun.endswith(("신청", "요청", "청구")):
        return "withdrawal", tuple(prefix), noun
    if (case in ("을", "를") and verb == "입금받았다") or (
        case in ("이", "가") and verb == "입금됐다"
    ):
        return "credit", tuple(prefix), noun
    if prefix and verb == "끝났다" and noun == "환급" and case in ("이", "가"):
        return "reimbursement", tuple(prefix)
    if case in ("을", "를") and verb == "환급받았다":
        return "reimbursement", (*prefix, noun)
    # Quantified refund phrases retain the full object and the exact fraction.
    if prefix and verb in {"돌려받았다", "환불받았다", "환급받았다"}:
        value = suffix(obj, ("을", "를"))[0]
        scale = {"반": "half", "절반": "half", "일부": "partial", "전액": "full", "다": "full"}
        if value in scale:
            thing = suffix(prefix[-1], ("을", "를", "의"))[0]
            head = prefix[:-1]
            if head and head[0] == "낸" and thing.endswith(("비", "료", "금")):
                head = head[1:]
            return "refund", tuple(head), thing, scale[value]
    if (
        prefix
        and obj.endswith("에서")
        and verb in {"근무했다", "일했다"}
        and prefix[-1].endswith("근로로")
    ):
        return "work", tuple(prefix[:-1]), prefix[-1][:-1], obj
    if (
        prefix
        and prefix[-1].endswith("에서")
        and noun.endswith("근로")
        and case in ("을", "를")
        and verb == "했다"
    ):
        return "work", tuple(prefix[:-1]), noun, prefix[-1]
    return None


ENROLLMENT = frozenset("재학 휴학 제적 졸업 복학 전학 퇴학 자퇴 전과 입학".split())


def event_frame(words):
    """Closed event phase operators. No normalization of plans or decisions into execution."""
    if len(words) < 2:
        return None
    *head, subject, verb = words
    noun, marker = suffix(subject, ("으로", "에서", "이", "가", "을", "를", "로"))
    # Authorization and failed review are distinct outcomes.
    # A student-status record is often expressed in either the passive
    # voice or as completion of an administrative process.
    if (
        marker in ("으로", "로")
        and head
        and head[-1] in {"학적이", "학적은"}
        and verb == "처리됐다"
        and noun in ENROLLMENT
    ):
        return "recorded_status", tuple(head[:-1]), noun
    if (
        marker == "가"
        and noun == "처리"
        and verb in {"끝났다", "완료됐다"}
        and head
        and head[-1] in ENROLLMENT
    ):
        return "recorded_status", tuple(head[:-1]), head[-1]
    if marker in ("이", "가") and verb == "승인됐다":
        return "authorization", (*head, noun)
    if marker == "에서" and verb == "탈락했다":
        return "not_passed", (*head, noun)
    if len(head) >= 1 and subject == "통과하지" and verb == "못했다":
        exam, case = suffix(head[-1], ("을", "를"))
        if case:
            return "not_passed", (*head[:-1], exam)
    if marker in ("으로", "로") and noun == "수혜자" and verb == "뽑혔다":
        return "selected_recipient", tuple(head)
    if head and head[-1] == "지급" and subject == "대상에" and verb in {"선정됐다", "선정되었다"}:
        return "selected_recipient", tuple(head[:-1])
    if marker in ("을", "를") and verb == "신청했다":
        return "application", (*head, noun)
    if marker in ("을", "를") and noun == "신청서" and verb in {"냈다", "제출했다"}:
        return "application", tuple(head)
    if marker in ("을", "를") and noun == "절차" and verb in {"마쳤다", "완료했다"}:
        return "completed", tuple(head)
    if verb.endswith("했다") and verb[:-2] in {
        "졸업",
        "휴학",
        "입학",
        "복학",
        "등록",
        "전입",
        "전출",
    }:
        return "completed", (*head, subject, verb[:-2])
    return None


def time_arguments(words):
    # Case-marked calendar expressions and a bounded deadline adjunct.
    tokens = []
    limit = None
    index = 0
    while index < len(words):
        word = words[index]
        if (
            index + 1 < len(words)
            and word in {"기한", "기간", "마감"}
            and words[index + 1] in {"안에", "내에"}
        ):
            if limit:
                raise ValueError("AMBIGUOUS_DEADLINE")
            limit = word
            index += 2
            continue
        if (
            tokens
            and tokens[-1] in {"이번", "지난", "다음", "해당"}
            and word in {"달에", "학기에", "주에", "분기에"}
        ):
            word = word[:-1]
        tokens.append(word)
        index += 1
    return limit, tuple(tokens)


def predicate(value):
    limit, words = time_arguments(tuple(declarative(value).split()))
    if not words:
        raise ValueError("NO_RESULT")
    return (limit, event_frame(words) or payload(words))


def payload(words):
    """Only value-preserving grammatical or lexical rewrites are supported."""
    if not words:
        raise ValueError("NO_RESULT")
    # Preserve all modifiers including dates, amounts and conditionals.
    # A verbal noun and its light verb may also be written together.
    frame = measured(words) or result_frame(words)
    if frame:
        return frame
    tail = words[-1]
    if len(words) >= 3 and tail in {"대출했다", "빌렸다"}:
        # Move *only* an explicit location and a case-marked object.
        x, y = words[-3:-1]
        if x.endswith(("을", "를")) and y.endswith("에서"):
            words = (*words[:-3], y, x, tail)
    if len(words) >= 2:
        before = words[-2]
        noun, marker = suffix(before, ("을", "를"))
        if marker and noun:
            if tail == "갚았다" and noun.endswith(("대출", "채무", "빚")):
                return *words[:-1], "상환", "했다"
            if tail == "냈다" and noun.endswith(("이자", "세금", "요금", "회비")):
                return *words[:-1], "납부", "했다"
            if tail == "냈다" and noun.endswith(("평가지", "일지", "신청서", "과제", "보고서")):
                return *words[:-1], "제출", "했다"
            if tail == "빌렸다":
                return *words[:-1], "대출", "했다"
            if tail in {"드나들었다", "출입했다"}:
                return *words[:-1], "출입", "했다"
            if tail == "대출받았다":
                return *words[:-2], noun, "대출", "받았다"
        if marker and noun == "대출" and tail == "받았다":
            return *words[:-2], "대출", "받았다"
        if before.endswith("에") and tail == "들어갔다":
            return *words[:-1], "입장", "했다"
        if before.endswith("에") and tail == "늦었다":
            return *words[:-1], "지각", "했다"
        if before.endswith("에서") and tail == "일했다":
            return *words[:-1], "근무", "했다"
    return action(words)


def alternation(value):
    """Retain the full complement and its direction under voice changes.

    Restrict support verbs to their object class. For example, receiving
    a notice does not mean using a service. A plan or refusal has no rule.
    """
    words = declarative(value).split()
    if len(words) < 2:
        return None
    *head, obj, verb = words
    noun, case = suffix(obj, ("을", "를", "에", "이", "가"))
    if not noun:
        return None
    if (
        case in {"을", "를"}
        and noun in {"상담", "지도", "돌봄", "코칭", "컨설팅", "치료", "교육"}
        and verb in {"받았다", "이용했다"}
    ):
        return ("service", tuple(head), noun)
    if case in {"에", "을", "를"} and verb in {"드나들었다", "출입했다"}:
        return ("movement", tuple(head), noun)
    # Nominalized passive event; never strip a separate condition.
    if case == "에" and verb.endswith("됐다"):
        return ("passive", tuple(head), noun, verb[:-2])
    if case in {"이", "가"} and verb in {"이뤄졌다", "이루어졌다"} and head:
        return ("passive", tuple(head[:-1]), head[-1], noun)
    return None
