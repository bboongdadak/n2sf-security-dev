# 설계 결정 기록

## ADR-001. 공통 모듈과 보안 엔진의 분리

상태: 채택

공통 모듈은 개별 엔진에 의존하지 않는다.
등급 분류, 정보 결합, 정보 흐름 통제는 독립적으로 관리한다.

## ADR-002. Python 개발 환경

상태: 채택

Python 3.12, uv, Pydantic v2, HTTPX, pytest, Ruff를 사용한다.

## ADR-003. 구조화된 정보 표현

상태: 설계 검토 예정

Triple 기반 Statement와 원문 근거 추적 방식을 검토한다.
Entity와 EntityMention을 분리한다.

## ADR-004. 정보 결합 위험 탐지

상태: 설계 방향 채택, 세부 구현 미확정

규칙 기반 탐지와 내부 LLM 기반 의미 추론을 결합한다.
실제로 외부에 전송된 정보와 차단된 정보를 구분한다.

## ADR-005. 내부 LLM 실행 환경

상태: 검토 예정

Ollama 및 Qwen3 계열 모델을 초기 후보로 검토한다.

## ADR-006. Multi-Agent 개발 방식

상태: 설정 작성 완료, 읽기 전용 병렬 실행 검증 완료

Codex 메인 에이전트를 Supervisor로 사용한다.
Researcher, Architect, Developer, Reviewer에게 작업을 분담한다.

초기 동시 실행 에이전트 수는 3개로 제한한다.
중요한 설계 변경 및 Git 반영에는 사용자 승인이 필요하다.
