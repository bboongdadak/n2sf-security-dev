# 개발 계획 반영안

Phase 6.3의 증거 저장소 명세는 최신 로컬 Phase 5.7 구현과 채택된 Phase 6 알고리즘 설계를 기준으로 보완했다. 전체 진행 상태는 기존 개발 계획에서 관리한다. [개발 진행 계획](development-plan.md#phase-6-정보-결합-위험-탐지)

## Phase 6. 정보 결합 위험 탐지

- [x] 6.1 선행연구의 증거 채택과 출처 추적 원칙 및 Phase 5.7 호환성 검토 ([연구](phase-6-research.md) · [채택 연구](aggregation-research.md))
- [x] 6.2 위협 모델·알고리즘·정책 경계 설계 및 Phase 6.3 구현 경계 확정 ([설계](phase-6-design.md) · [채택 설계](aggregation-design.md))
- [x] 6.3 입력 간 증거 참조, 누적 범위, 노출 이벤트 및 인메모리 저장소 구현과 독립 재검토 ([구현 명세](phase-6-evidence-store.md) · [검증 기록](development-plan.md#phase-63-정보-누적과-증거-저장소))
- [x] 6.4 동일 개체 식별, 충돌 처리, 보류 및 링크 철회 ([구현 명세 및 독립 평가](phase-6-entity-resolution.md))
- [x] 6.5 출처 보존 그래프, 제한된 증분 결합 후보 탐색 및 스냅샷 무효화 ([구현 명세 및 독립 평가](phase-6-knowledge-graph.md))
- [x] 6.6.1 등록 규칙 추론, 독립 신규성 비교와 근거 DAG ([설계 및 검증](phase-6-rule-inference-design.md))
- [x] 6.6.2 로컬 LLM 의미 제안, 원본 검증과 독립 규칙 증명 대조 ([설계](phase-6-semantic-inference-design.md) · [독립 평가](phase-6-semantic-inference-evaluation.md))
- [ ] 6.7 기관 정책에 따른 위험 및 권고 등급 평가, 검사 범위 상태 반환
- [ ] 6.8 Developer Demo 다중 입력 및 그래프 시각화 개선 (라이브러리 도입 전 별도 승인)
- [ ] 6.9 독립 합성 평가, 보안 회귀, 실제 Ollama 실측, 독립 검토

## 검토 경계

Phase 6.3은 신뢰 호출자의 합성 이벤트로 증거 저장소와 스냅샷 동시성을 검증한다. 실제 수신 증빙, 기관별 등급 판단 및 운영 보존 계약은 전송·정책 연동에서 확정한다. 전체 검증과 독립 검토 결과는 개발 진행 계획에 기록한다.
