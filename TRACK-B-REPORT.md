# Track B — 1차 통합 결과

기준: `n2sf-browser-mode-added.zip`. Browser Mode의 파일, 프록시, 확장 프로그램, 인증서와 네트워크 설정은 수정하지 않았다. 기존 Local Mode의 HTTP 전송 경로를 유지하고 보안 엔진의 판정 경로만 확장했다.

## 변경 사항

- `synthetic_delivery/graph_review.py`: 실제 `KnowledgeGraphRetriever`와 `RuleInferenceEngine`을 연결한다. 폐쇄형 로컬 수신기의 인증된 수신 기록만 재생하며, 현재 분석을 별도 pending 상태로 추가한다. 승인된 합성 자료의 명시적 등록부에 근거해 동일 개체를 연결한다. 단순히 이름이 같다고 동일 개체로 확정하지 않는다.
- `synthetic_delivery/service.py`: 기존 금지 조합 검사에 그래프 판정을 추가한다. 설정된 추론 규칙이 새 결합을 증명하면 C 등급으로 DIFC에 전달하고, 확인할 수 없는 경우 HOLD한다. 기존 고정 금지 조합은 계속 차단된다. 수신 티켓과 본문 검증 로직은 유지했다.
- `synthetic_delivery/config.py`, `ledger.py`: 선택적 합성 그래프 정책 및 범위별 추론 요약 저장을 추가했다. 그래프 정책을 설정하지 않은 기존 정책은 기존 경로를 사용한다.
- `mask-policy.json`, `mask-classification.json`: 기존 합성 시나리오를 유지하면서 운영 주체/운영 일정 예제를 추가했다. 예제의 두 문장은 개별적으로 공개 승인되어 있으나 결합한 운영 일정은 합성 정책상 C로 분류한다. 기관의 공식 분류 기준을 의미하지 않는다.
- `team_review.py`, `showcase_api.py`: 수신까지 검증된 공개 승인 분석(마스킹인 경우 최종 대체 본문)만 분석 배열에 표시한다. 차단/보류 원문과 제한 등급 원문은 표시하지 않는다. 그래프 검사의 상태·규칙·이전 수신 건수는 `graph_review`로 반환한다. 실제 기록에 저장된 정책으로 조회하고 읽기 전용 뷰어에서 스키마 생성 작업을 하지 않는다.
- `demo_cli.py`: 추론 요약을 출력한다.

## 실행 및 검증

새 폴더에서 ZIP을 해제한다. `START-LOCAL-DEMO.md`의 기존 환경 설정을 그대로 사용한다. 기존 실행을 종료하고 새 세션에서 시험한다.

터미널 1:

```bash
bash demo.sh
```

터미널 2에서 아래 순서대로 전송한다.

```bash
printf '%s\n' '해오름부서는 달무리정보시스템을 운영한다.' | bash demo.sh --send
printf '%s\n' '달무리정보시스템의 일정은 2034년 8월 19일이다.' | bash demo.sh --send
```

기대 결과: 첫 문장 O/ALLOW, 두 번째 O→C/BLOCK. 두 번째는 `operating_schedule` 추론과 이전 수신 1건이 출력된다. 실제 모델의 추출 실패, 불완전한 근거 또는 등록부 불일치가 발생하면 HOLD한다. 이 경우 실패 원인을 조사해야 하며 임의로 허용하지 않는다. 순서를 바꾸려면 새 실행 세션을 사용한다.

기존 시험 문장:

```bash
printf '%s\n' '가상 박람회 안내 책자입니다.' | bash demo.sh --send
printf '%s\n' '가상 전시회 운영 시간입니다.' | bash demo.sh --send
printf '%s\n' '공지. 솔잎장치의 IP 주소는 192.0.2.73이다. 일반 안내.' | bash demo.sh --send
```

대시보드의 분석 결과 탭과 공개용 JSON에서 승인 및 수신이 확인된 원문 분석을 조회할 수 있다. `graph_review.status`는 그래프 검사만의 상태이며 최종 DIFC 판정과 동일하지 않을 수 있다(예: 기존 금지 조합으로 차단된 경우). 그래프 요약은 JSON/API와 CLI에서 확인할 수 있다. 빌드된 대시보드 UI의 별도 그래프 전용 화면은 추가하지 않았다.

테스트 명령 (프로젝트 루트):

```bash
export PYTHONPATH="$PWD/stack/security-engine/src:$PWD/stack/security-engine/scripts"
"${N2SF_DEMO_PYTHON:-.venv/bin/python}" -m pytest -q -p no:cacheprovider stack/security-engine/tests/test_track_b_graph.py browser-mode/tests
node browser-mode/tests/test_pac.cjs
sha256sum -c FILE-SHA256SUMS.txt
```

## 검증 결과

이 작업 환경은 Python 3.13.5, Pydantic 2.13.5, HTTPX 0.28.1, FastAPI 0.128.2, SQLAlchemy 2.0.50, pytest 9.0.2였다. 프로젝트 지정 환경(Python 3.12 및 고정 의존성)과 다르다.

- Track B 테스트 17/17: 그래프 규칙 추론, 순서 반전, 불완전/부정 주장, 등록부 불일치, 수신 이력 누락, 다른 범위, 기존 공개 시나리오, ASGI 기반 판정 API→수신기→SQLite→대시보드 API, 기존 마스킹, 미등록 및 기밀 문장, 부분 분석 차단.
- 기존 Browser Mode Python 테스트 46/46(모의 프록시 훅 및 단위 테스트).
- 기존 PAC 테스트 14/14.
- 실제 Ollama 모델 대신 HTTPX MockTransport로 구조화 출력 응답을 공급했다. ASGI 테스트에서는 네트워크 소켓 없이 실제 분석기, 분류기, 추론 엔진, DIFC, 수신 핸들러, SQLite 및 조회 API를 실행했다. 실시간 모델 성능과 mitmproxy 실통신 테스트는 수행하지 못했다.

## 아직 완료되지 않은 범위

1. 이 작업은 폐쇄형 합성 Local Mode에서 기존 규칙 추론 엔진을 연결한 첫 단계다. 전체 `RiskEngine`의 기관 정책/권한/유효기간/공개 범위 근거와 `HybridInferenceEngine`의 의미 기반 추론은 이 전송 경로에 연결하지 않았다.
2. Browser Mode의 외부 LLM 결합 판단은 신뢰 가능한 사용자·세션·수신 범위와 확인된 전송 결과를 공급하는 프로바이더가 필요하다. 이 작업에서는 확인되지 않은 외부 전송을 성공으로 간주하는 공급자를 만들지 않았다. 따라서 Browser Mode의 기존 결합 공급자 미설정 HOLD 동작은 유지된다.
3. C/S/O 분류의 공개 승인 기준과 기존 마스킹 승인 정책을 완화하지 않았다. 범용 분류 및 마스킹 정확도와 실시간 LLM 처리 지연은 별도 평가가 필요하다.
4. 외부 LLM 응답 방향의 DIFC 및 SSE 분석은 미구현 범위다.
5. 브라우저 UI 실측 및 Windows/WSL의 실제 네트워크, CA 신뢰는 이 작업의 범위가 아니다.
