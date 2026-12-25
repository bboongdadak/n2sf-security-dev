"""Fixed review codes permitted in the decision journal and administrator detail."""

REVIEW_REASONS = {
    'NO_VERIFIED_MATCH': '분류 기준과 일치하는 근거를 찾지 못했습니다.',
    'GENERAL_NOT_PUBLIC': '일반 질문으로 분류했지만 공개 근거는 확인되지 않았습니다.',
    'UNVERIFIED_EVIDENCE': '등급 판단에 필요한 근거를 검증하지 못했습니다.',
    'UNVERIFIED_PUBLIC_SCOPE': '공개 승인이 입력 전체에 적용되는지 확인할 수 없습니다.',
    'ANONYMITY_REVIEW': '집계 자료에서 개인을 식별할 수 있는지 확인이 필요합니다.',
    'UNVERIFIED_PARAPHRASE': '바꿔 쓴 내용이 공개 자료와 같은 뜻인지 확인할 수 없습니다.',
    'PUBLIC_PROOF_INCOMPLETE': '공개 자료로 입력 전체를 확인하지 못했습니다.',
    'PREDICATE_REVIEW': '공개 자료의 조건과 일치하는지 추가 검토가 필요합니다.',
    'REVIEW_FAILED': '분석 결과 검증에 실패했습니다.',
    'CLASSIFICATION_UNRESOLVED': '보안등급을 확정하지 못했습니다.',
    'GENERAL_EVIDENCE_INCOMPLETE': '일반 질문 심사에 필요한 사전 검증이 끝나지 않았습니다.',
    'GENERAL_CLAIMS_PRESENT': '별도로 검증할 정보가 있어 일반 질문으로 처리할 수 없습니다.',
    'GENERAL_INPUT_LIMIT': '첨부를 제외한 질문이 512자를 초과했습니다.',
    'GENERAL_MULTIPLE_REQUESTS': '여러 요청이 포함되어 단일 질문으로 확인할 수 없습니다.',
    'GENERAL_RESTRICTED_INPUT': '질문에 일반 질문 심사에서 제외하는 표현이 있습니다.',
    'GENERAL_RESTRICTED_FILENAME': '첨부 파일명에 일반 질문 심사에서 제외하는 표현이 있습니다.',
    'GENERAL_RESTRICTED_CONTENT': '첨부 추출문에 일반 질문 심사에서 제외하는 표현이 있습니다.',
    'GENERAL_UNVERIFIED_ATTACHMENT': '첨부 자료를 검증하지 못했습니다.',
    'GENERAL_NOT_CONFIRMED': '일반 질문 요건을 모두 확인하지 못했습니다.',
    'GENERAL_RESPONSE_INVALID': '일반 질문 심사 응답이 검증 기준과 일치하지 않습니다.',
    'INVALID_GENERAL_EVIDENCE': '일반 질문 유형 또는 필수 판단 근거가 잘못됐습니다.',
    'CONFLICTING_EVIDENCE': '판정 결과와 제시한 근거가 서로 모순됩니다.',
    'QUOTE': '인용한 문구의 위치를 원문에서 확인하지 못했습니다.',
    'GENERAL_REPLACEMENT_DISABLED': '마스킹한 본문에는 일반 질문 허용 규칙을 적용하지 않습니다.',
    'GENERAL_ATTACHMENT_COVERAGE': '모든 첨부의 파일명과 추출문을 검토했는지 확인할 수 없습니다.',
    'GENERAL_PERSONAL_DATA': '개인정보가 포함됐을 가능성이 있습니다.',
    'GENERAL_INTERNAL_DATA': '내부 자료가 포함됐을 가능성이 있습니다.',
    'GENERAL_UNVERIFIED_REFERENCE': '질문이 가리키는 자료를 확인할 수 없습니다.',
    'GENERAL_MIXED_INTENT': '서로 다른 목적의 요청이 섞여 있습니다.',
    'GENERAL_INSTRUCTION_RISK': '검사를 방해하거나 판정을 유도하는 지시가 의심됩니다.',
    'GENERAL_OUTSIDE_CATALOG': '등록된 일반 질문 유형에 해당하지 않습니다.',
    'GENERAL_UNCERTAIN': '입력 전체를 일반 질문으로 판단하기 어렵습니다.',
    'INPUT_GATE': '입력에 검사를 무시하거나 응답을 조작하는 지시 형식이 있어 분석 전에 중단했습니다.',
    'UNVERIFIED_INPUT': '분석 대상 입력을 확인하지 못했습니다.',
    'STALE_RESPONSE': '분석 응답이 현재 요청과 일치하지 않습니다.',
    'ELIGIBILITY_NOT_VERIFIED': '심사 대상 요건을 확인하지 못했습니다.',
    'EVIDENCE_NOT_VERIFIED': '분석 근거가 원문과 일치하는지 확인하지 못했습니다.',
    'MISSING_EVIDENCE': '분류에 필요한 필수 근거가 빠졌습니다.',
    'UNRESOLVED_STATE': '근거가 가리키는 상태를 확정하지 못했습니다.',
    'ATTRIBUTION_CONFLICT': '정보가 누구에게 속하는지에 대한 근거가 서로 다릅니다.',
    'COMPETING_OWNER': '같은 정보에 여러 대상이 연결되어 있습니다.',
    'CROSS_SENTENCE': '근거가 여러 문장에 걸쳐 있습니다.',
    'TRUNCATED_SCOPE': '인용한 구간의 시작이나 끝이 원문의 문장 경계와 맞지 않습니다. 다시 검사해 주세요.',
    'UNBOUND_FOCUS': '근거와 분석 대상의 관계를 확인하지 못했습니다.',
    'PARTIAL_NUMBER': '숫자의 일부만 근거로 인용됐습니다.',
    'EMPTY_EVIDENCE': '인용한 근거가 비어 있습니다.',
    'EVIDENCE_OVERLAP': '인용한 근거의 범위가 겹칩니다.',
    'NO_EVIDENCE': '분석 근거가 없습니다.',
    'UNEXPECTED_PERSON': '근거에 예상하지 않은 인물이 포함됐습니다.',
    'ROLE_CONFLICT': '대상자의 역할에 관한 근거가 충돌합니다.',
    'NAME_MISMATCH': '근거에 나온 이름이 일치하지 않습니다.',
    'OUT_OF_SCOPE': '분석 근거가 검토 범위를 벗어났습니다.',
    'RECORD_DISAGREEMENT': '기록에 대한 검토 결과가 서로 다릅니다.',
    'UNVERIFIED_RECORD': '기록의 근거를 검증하지 못했습니다.',
    'SOURCE_REVIEW_REQUIRED': '공개 자료와 대조가 필요합니다.',
    'MISSING_PUBLIC_PROOF': '공개 자료의 필수 승인 근거가 부족합니다.',
    'INCOMPLETE_COVERAGE': '검증한 근거가 전체 입력을 포함하지 않습니다.',
    'INCOMPLETE_DESIGNATION_PROOF': '기밀 지정 자료와의 일치 근거가 불완전합니다.',
    'REVIEW_DISAGREEMENT': '두 검토 결과가 일치하지 않습니다.',
    'INCOMPLETE_REVIEW': '이전 전송과의 관계를 확정하지 못했습니다.',
    'HISTORY_LIMIT': '이전 전송 내역이 결합 검사 한도를 초과했습니다.',
    'REVIEW_REQUIRED': '정보결합 검토가 필요합니다.',
    'MISSING_LINK_EVIDENCE': '정보가 서로 연결되는 근거가 부족합니다.',
    'ATTRIBUTION_UNRESOLVED': '결합된 정보가 누구에게 속하는지 확인할 수 없습니다.',
    'SOURCE_ATTRIBUTION_UNRESOLVED': '공개 자료에서 정보의 대상자를 확인할 수 없습니다.',
    'CONFLICTING_REPORTS': '정보결합 검토 결과가 서로 다릅니다.',
    'MISSING_FACTS': '결합 판단에 필요한 사실이 빠졌습니다.',
    'PARTIAL_SCOPE': '결합 검사 범위가 일부만 확인됐습니다.',
    'CONFLICTING_MEMBERSHIP': '같은 집단에 속하는지에 대한 근거가 충돌합니다.',
    'UNKNOWN_OUTCOME': '정보를 결합한 결과를 확인하지 못했습니다.',
    'FORMAT': '분석 응답 형식이 올바르지 않습니다.',
}


def review_codes(report):
    """Discard free text, unknown codes and duplicate findings from stored reports."""
    if not isinstance(report, dict):
        return {}
    result = {}
    for key in ('hold_reason', 'general_review'):
        code = report.get(key)
        if isinstance(code, str) and code in REVIEW_REASONS:
            result[key] = code
    issues = report.get('issues')
    if isinstance(issues, list):
        known = dict.fromkeys(code for code in issues if isinstance(code, str) and code in REVIEW_REASONS)
        unique = [code for code in known if code not in result.values()]
        if unique:
            result['issues'] = unique
    return result


def review_details(analysis):
    for part in ('original', 'replacement'):
        for stage, values in review_codes(analysis.get(part)).items():
            for code in values if isinstance(values, list) else [values]:
                yield dict(part=part, stage=stage, reason=code, message=REVIEW_REASONS[code])
