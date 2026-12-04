# Track B: 미등록 문장 처리 (합성 테스트 전용)

## 실행

기존 서버를 정상 종료한 뒤 WSL에서 `N2SF_TRACK_B_GENERAL=1 N2SF_TRACK_B_HYBRID=1 bash demo.sh` 실행. 다른 터미널에서 `bash demo.sh --send`로 합성 문장을 입력한다. 같은 실행에서 첫 요청의 수신 확인 후 두 번째 요청을 전송한다. 기존 실행 옵션은 그대로 유지된다.

예시 (정책에 문장이나 이름을 등록하지 않음):

- 한빛연구원은 통합관리시스템을 운영한다.
- 통합관리시스템의 점검 일정은 2031년 3월 12일이다.

기대: ALLOW/수신 확인 → BLOCK/전송 없음. 순서를 바꾸어도 같은 결합 결과가 기대된다. 별도 시스템명은 같은 대상으로 결합하지 않는다. 실제 모델 추출 실패나 의미 추론 오류는 HOLD를 유발할 수 있다.

## 정책 및 한계

- `general-classification.json`: 기존 보호 규칙 우선, 추가 보호 규칙(Bearer 헤더/예산/평가), 운영 및 일정 유형의 합성 공개 승인. 두 유형은 전체 원문 문법과 검증된 단일 추출 주장, 개체 위치, 날짜 값, 긍정/확정 여부를 독립적으로 대조한다. 연도가 명시된 날짜만 지원한다. 문장/개체 이름을 미리 등록할 필요는 없다.
- `general-policy.json`: 개별 그래프 시연 문장과 개체 등록 목록을 제거. 합성 수신 범위 내 정확히 같은 시스템 이름을 유일하다고 명시적으로 가정하고, 이름으로 결정적인 식별 키를 만든다. 운영 주체가 충돌하면 HOLD. 이는 실제 기관의 권위 있는 자산 식별 증거가 아니다. 별칭/대명사/동명이체는 해결하지 않는다.
- 실제 공개 여부는 문장 표현만으로 알 수 없다. 이 정책은 `synthetic-local` 조직의 로컬 합성 수신기에서만 사용한다. 외부 LLM/Browser Mode에 적용하지 않는다. 일반 자유 문장/다중 주장/연도 생략/지원 밖 표현은 계속 HOLD. 기존 마스킹 승인 범위와 RiskEngine 진단용 동작 유지.
- 대시보드는 공개 유형에 부합한 원본 및 결합 차단을 표시하고, `graph_review.identity_basis`로 이름 고유성 가정을 구분한다. 실제 기밀 원문 공개는 하지 않는다.

## 검증

`export PYTHONPATH="$PWD/stack/security-engine/src:$PWD/stack/security-engine/scripts"`

`"$N2SF_DEMO_PYTHON" -m pytest -q -p no:cacheprovider stack/security-engine/tests browser-mode/tests`

`node --test browser-mode/tests/test_pac.cjs`

테스트는 실제 분석/검증/그래프/판정/수신/조회 모듈을 호출하며 LLM HTTP 응답은 모의 응답이다. 새 이름 6쌍, 역순, 비일치 시스템, 운영 주체 충돌, 원문과 불일치한 추출, 부분 분석, 민감 정보, 미지원 문장, 기존 대학 시나리오 등을 검사한다. 실제 Qwen/Ollama 및 Chrome 연동은 별도 검증 대상이다.
