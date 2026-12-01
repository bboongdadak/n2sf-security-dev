# 관리자 DB·대시보드 검증 기록

검증일: 2026-12-01. 기준 엔진 커밋: `2c4c5f945bf88b1b170780ae46458f9cb3413767`.
Windows, CPython 3.12.15, Node 24.22.3, pnpm 11.25.0에서 수행했다.

## 결과

| 검사 | 결과 |
|---|---|
| 관리자 DB/API pytest | SQLite + 실제 PostgreSQL 58개 통과 |
| 전체 pytest | 515 통과, 기존 Windows 실패 2개, Ollama 통합 4개 미활성화 |
| 프런트엔드 JSON 테스트 | 6개 통과 |
| TypeScript 검사 / Vite 빌드 | 통과 |
| Ruff lint / format | 통과 |
| 실제 Proxy B HTTP 검증 | SQLite/PostgreSQL에서 각각 6개 시나리오 통과 |
| 독립 코드 검토 | 발견한 두 문제 수정 후 재검토, 추가 차단 문제 없음 |

PostgreSQL은 WSL에 별도 생성한 테스트 클러스터 18.6을 사용했다. 기존 사용자 클러스터는 변경하지
않았다. Alembic upgrade/downgrade/upgrade, ORM 메타데이터 일치, 영속 재시작, 동시 재수신,
ID 충돌·잘못된 연결·범위 격리·MASK 원본 제외·불확실 전달 유지·Host/Origin·인증을 검증했다.
제공하는 Docker Compose는 이 환경에서 실행하지 않았다.

Proxy B는 고정 커밋 `bb9a48e48a06edacf7606a2f945e3c3553ddec0f`를 수정 없이 실행했다.
허용 200, 마스킹 200, 차단 403, 타임아웃/잘못된 판정/잘못된 마스킹 각각 503을 확인했다.
허용·마스킹 수신 본문을 직접 비교하고 실제 JSONL을 API로 두 번 적재해 중복 제거를 확인했다.
MASK 범위의 누적 기록에는 원본 프롬프트가 없고 실제 마스킹 본문만 있었다.
연결 메타데이터와 분석·판정은 합성 fixture가 공급하므로 실제 LLM/정책 엔진의 종단 통합은 아니다.

브라우저에서는 합성 8건 현황, 마스킹 필터, 요청 상세, 원본/마스킹 선택, 주장 근거 강조,
검색 빈 결과, 전송 불확실 필터 및 confirmed=0/uncertain=1 표시를 확인했다.
누락된 등급은 미수신, HTTP 응답은 응답 관측으로 표시했다.

## 독립 검토 보완

1. SQLite가 timezone offset을 버리는 문제: 판정·전송 시각을 UTC로 정규화해 저장·응답·멱등 지문을
   통일했다. +09:00/UTC 혼합 판정 정렬과 동등 시각 재입력을 양쪽 DB에서 검증했다.
2. JavaScript가 큰 정수를 반올림하는 문제: 안전 범위 밖 정수를 bigint로 파싱하고 API 응답 원문을
   JSON 보기·다운로드에 그대로 사용했다. 양/음수 4,300자리, 문자열·소수·중첩 구조를 검증했다.

## 기존 Windows 실패와 미실행 범위

아래 두 테스트는 수정 전 HEAD를 `.runtime/baseline-check`에 따로 추출한 후 동일 환경에서 다시
실행해 같은 실패를 확인했다. 기존 엔진·테스트는 이 작업에서 변경하지 않았다.

- `test_demo_extraction.py::test_html_keeps_source_raw_and_svg_labels_as_data`: Windows의 파일 모드가
  POSIX 0600 기대와 달라 실패한다(실측 0666).
- `test_llm_ollama.py::test_generate_reuses_client_and_returns_metadata`: 즉시 반환하는 MockTransport에서
  이벤트 루프 시간 차가 0.0으로 측정되어 `elapsed_seconds > 0` 단언이 실패한다.

Starlette TestClient의 httpx 사용 폐기 예정 경고가 1건 있다. 이번 기능의 테스트 실패는 아니다.
실제 Ollama 통합 4건은 실행하지 않았으며 모델 정확도·운영 부하·공개 서비스 배포를 검증하지 않았다.
관리자 감사 DB와 기존 EvidenceStore의 스냅샷/예약·영속 복구 통합은 후속 작업이다.

## 분류기 연동 후 검증 (2026-12-01)

분류기 커밋 `259261d`의 구성과 단위 테스트를 사용했다. SQLite 및 PostgreSQL에서
0001 데이터 보존, 마이그레이션 왕복, 분석 수집 시 자동 분류, 별도 결과 수신, 동일 키 재수신 및
다른 입력의 근거 거절을 확인했다. 독립 검토에서 분류 실패 시 요청·분석 저장의 롤백을 확인했다.

전체 엔진 테스트 결과는 534개 통과, 기존 Windows 실패 2개, Ollama 통합 4개 미실행이며
분류기 하위 테스트 22개도 통과했다. 대시보드 테스트 8개, TypeScript, 프로덕션 빌드,
Ruff 린트와 포맷 검사를 통과했다.

기존 데모 DB에 합성 요청을 두 번 적재해 권고 등급 C·S·O와 미결정을 확인했다.
브라우저에서 같은 요청의 원본은 C와 해당 규칙의 원문 근거, 마스킹본은 미결정 및 검토 필요로
표시됐다. 정책 판정의 최종 등급은 미수신 상태였다.
