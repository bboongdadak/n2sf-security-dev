# GENERAL 질의 — 분류 기준 담당 v0.3

GENERAL은 보안등급이 아니라 분류 상태다. C/S/O 등급과 보호 근거 우선 원칙을 유지한다. 등급이 정해지지 않았다고 자동으로 GENERAL을 부여하지 않는다.

대학 정보자산·GENERAL의 정본은 [university-asset-criteria-v0.3.json](../criteria/university-asset-criteria-v0.3.json), 설명은 [UNIVERSITY-CRITERIA-v0.3.md](../criteria/UNIVERSITY-CRITERIA-v0.3.md)이다. 12유형의 의미·조건 중 9유형만 제한된 전체 문구 시범 패턴으로 동작한다. 다른 유형과 자유로운 문장 표현에 대한 확인은 분류 엔진 담당이 근거 검증과 함께 연동해야 한다.

- 분석 완료, 입력 전체의 독립적 일반 의도, 보호 데이터 없음, 내부 자료 조회·미확인 참조 없음 등 필수 근거가 모두 확인되어야 한다.
- 미확인, 분석 실패, 보호정보 혼합 입력은 GENERAL로 분류하지 않는다.
- C/S 보호 근거 및 O 공개 승인 판단을 우선한다. GENERAL의 recommended_grade는 null이며 general_evidence로 분류 근거를 전달한다.
- 분류, 결합 추론, 흐름 통제의 역할을 구분한다. **어떤 전송 정책이나 브라우저·감사 어댑터도 이 기준에 의해 자동 변경되지 않는다.** 엔진·흐름 담당자가 분류 상태 계약을 별도로 연동한다.
