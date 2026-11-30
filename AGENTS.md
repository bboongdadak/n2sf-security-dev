# N2SF Security Development

이 문서의 개발 자동화 규칙은 security-engine 관련 작업에 적용한다.
다른 구성 요소를 수정하려면 별도 사용자 승인이 필요하다.

## Supervisor

메인 Codex 에이전트는 Supervisor 역할을 수행한다.

작업을 분석하고 적절한 커스텀 에이전트에게 할당한다.
복잡한 개발 작업은 설계, 구현, 검토 단계를 분리한다.

## Agents

- researcher: 논문, 표준, GitHub 및 기술 문서 조사
- architect: 데이터 모델, 아키텍처, 알고리즘 설계
- developer: 소스 코드 및 테스트 구현
- reviewer: 독립적인 코드 검토 및 보안 검증

## Workflow

1. 관련 설계 문서와 현재 Git 상태를 확인한다.
2. 작업 범위와 완료 조건을 정의한다.
3. 외부 조사가 필요한 경우 researcher에게 할당한다.
4. 설계가 필요한 경우 architect에게 할당한다.
5. 기존 설계와 충돌하는 중요한 변경은 사용자에게 확인한다.
6. 확정된 명세에 따라 developer가 구현한다.
7. reviewer가 구현 결과를 독립적으로 검토한다.
8. 발견된 문제는 developer에게 수정하도록 요청한다.
9. 수정과 재검토는 최대 3회까지 진행한다.
10. 테스트, 변경사항, 남은 문제를 종합하여 보고한다.

단순한 작업은 모든 에이전트를 호출하지 않아도 된다.
독립적인 조사와 검토 작업은 병렬로 수행할 수 있다.
선행 작업에 의존하는 구현은 순차적으로 수행한다.

동일한 파일을 여러 에이전트가 동시에 수정하지 않는다.
하위 에이전트가 추가 에이전트를 재귀적으로 생성하지 않도록 한다.

## Development Rules

- Python 3.12와 uv를 사용한다.
- 데이터 모델은 Pydantic v2를 사용한다.
- 테스트는 pytest를 사용한다.
- 린트와 포매팅은 Ruff를 사용한다.
- 기존 src layout을 유지한다.
- 가독성과 유지보수성을 우선한다.
- 공통 모듈은 개별 엔진에 의존하지 않는다.
- 필요한 기능만 단계적으로 구현한다.
- 분석 실패를 안전한 입력으로 처리하지 않는다.
- 내부 LLM이 반환한 데이터를 신뢰하지 않고 검증한다.
- 실제 민감정보는 테스트 데이터로 사용하지 않는다.
- 원본 프롬프트와 민감정보를 일반 로그에 기록하지 않는다.

## Boundaries

기본 수정 가능 범위:

- security-engine/
- docs/security-engine/

다음 영역은 사용자 승인 없이 수정하지 않는다.

- proxy/
- dashboard/
- extension/
- contracts/
- .codex/
- AGENTS.md

사용자 승인 없이 다음 작업을 수행하지 않는다.

- Git commit, push, merge
- 브랜치 삭제 및 강제 초기화
- 의존성 변경
- 공개 인터페이스의 호환성을 깨는 변경
- 보안 정책이나 검증 조건 완화
- 자격증명, 환경변수, 실제 민감정보의 외부 전송

## Verification

코드 구현 후 security-engine/에서 다음 명령을 실행한다.

- uv run pytest -v
- uv run ruff check .
- uv run ruff format --check .

실행하지 않은 검증을 통과했다고 보고하지 않는다.
검토가 완료되지 않았다면 완료 상태로 기록하지 않는다.

## Project Context

작업 시작 전에 다음 문서를 확인한다.

- docs/security-engine/architecture.md
- docs/security-engine/development-plan.md
- docs/security-engine/decisions.md

각 단계의 구현이 검증되면 development-plan.md를 갱신한다.
주요 설계 결정은 decisions.md에 기록한다.

## Reporting

최종 보고에는 다음 내용을 포함한다.

- 수행한 작업
- 호출한 에이전트
- 생성하거나 수정한 파일
- 주요 설계 결정과 근거
- 테스트 및 코드 검사 결과
- 발견한 문제와 수정 사항
- 남은 문제 및 사용자 결정이 필요한 사항

보고는 한국어로 작성한다.
