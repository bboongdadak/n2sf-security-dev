# 통합 구현 및 검증 보고서

## 소스 기준
- Track A: 사용자 첨부 `track-a-current.zip`에서 이후 제공한 compatibility/editor/mask-confirmation/rerender/edit-event/auto-mask-followup 패치를 재적용한 0.3.9. 실제 사용자의 최종 WSL 파일 전체를 새로 복사한 것은 아니다. 마지막 패치의 예상 소스 해시 일치 확인. 이전 JS mock test의 DOM 환경만 최신 코드에 맞춰 보정했다.
- Track B: `n2sf-track-b-v178-final-20261204-045329.zip` (분석기 1.7.8). 첨부 원본에 들어 있던 과거 live 보고서는 그대로 보존하며 통합 실측 결과가 아니다.
- 통합본: Track B를 기반으로 Browser Mode와 browser.sh를 A에서 병합. Local Mode 코드 및 B 모델/추출/분류 구현 유지. 공유 코드 변경은 `policy/decisions.py`의 선택형 목적지/마스킹 의존성, `synthetic_delivery/graph_review.py`의 선택형 가정 이력 검토 인터페이스. 기본 Local Mode 동작 유지. Windows session.ps1은 A의 파일 그대로 유지.

## 구현 단계
1. 소스 비교 및 병합: 완료. 기존 Python 테스트 330건 통과.
2. 계약: 요청 ID, 분석 근거, 분류/결합, 마스킹 본문, 일회성 승인, 목적지/세션/채팅, 해시, 만료/재사용 검증. 기존 fixture와 실제 Track B 모드 분리.
3. 실제 Track B 연결: InformationAnalyzer → classify → graph review → 기존 DIFC decide. 실제 모델 응답 필수. 공개 근거 부족 또는 오류는 HOLD. 합성 외부 승인 정책은 별도, 문자열별 고정 예문 없음. S 구절 제거 후 재분석 및 결합 검증. C 차단. 이전 고정 예문은 regression only.
4. 전송 이력: 실제 외부 서버의 인증된 영수증을 확보할 수 없으므로 승인된 최종 합성 본문의 잠재 노출 이력을 영속적으로 기록하고 그래프에 가정 이력으로 제공한다. 승인 전 DB 기록 실패/이력 경쟁/스코프 변경/승인 만료 시 차단. 실제 로컬 영수증 DB와 분리. 동일 사용자·목적지에 대한 프로젝트 내 합성 이력을 보수적으로 사용. 이력 범위가 완전한 실제 기관 이력이라는 주장은 하지 않는다.
5. 대시보드: 최근 100개 판정과 실제 프록시 이벤트를 요청 ID로 연결. 원본/대체 등급, 분석 상태/ID, 추출 술어, 근거 규칙, 결합 상태와 관련 분석 ID, 처리 시간 및 네트워크 증거를 제공. 원문 및 인증정보를 화면에 노출하지 않는다.
6. 종단 간 검증: 로컬 ASGI/모의 Ollama/모의 mitmproxy와 실제 Chromium 로컬 DOM 시험 통과. 실제 Windows Chrome+Ollama+ChatGPT 종단 간 검증 미실시.
7. 안정화: 기존/신규 회귀 및 ZIP 해시 검사, 실행 문서 제공. 최종 실환경 검증 전까지 배포 완료/운영 적합성으로 판정하지 않는다.

## 실행한 검증 (개발 컨테이너)
- Python 3.13.5, 전체 pytest 353 passed (기존 330 + 통합 23). 실제 Track B 분석 코드 실행, Ollama 응답은 모의 transport. 기존 Local Mode 수신 경로도 모의 검증. 새 운영 문장 허용, 이전 운영+동일 시스템 점검 일정 차단(두 순서), 제한 구절 삭제 후 재분석, 알 수 없는 문장 보류, 과거 노출 이력 영속성, 일회성/목적지/본문/동시 이력 변경/모드 변경/실패 검증, 대시보드 ID 연결. 실제 Ollama 모델 정확도는 이 수치에 포함되지 않는다.
- Node JavaScript 5개 test suite 통과. PAC 14개 경로/소유권, Chrome API mock ON/OFF, guard 이벤트 및 승인 취소 mock. 이전 DOM mock이 실제 선택자/API를 구현하지 않아 테스트 모형을 고친 뒤 통과.
- Chromium 실제 편집 API + 로컬 테스트 페이지 3/3. native input MASK 제출 성공, DOM만 수정 또는 편집 실패 시 제출 안 함. 실제 Chrome 확장 설치/ChatGPT DOM 시험 아님.
- HTTP 합성 PAC: 수정 후 6/6 경로, 비대상 프록시 요청 차단 2건. Node 평가 및 실제 로컬 HTTP 요청; Chrome 아님.
- 제출 로컬 lab 20/20 HTTP 검사.
- 실제 로컬 Uvicorn: decision health 200, 인증 누락 401. Dashboard root 307 → /integration 200, /integration/api 200, /legacy-dashboard 200. 실제 Chrome, Windows CA, mitmproxy 프로세스, Ollama 실행은 이 컨테이너에서 검증 불가.
- Bash 구문 검증. ZIP 내부 파일 SHA-256 목록 재작성 및 추출 일치 검증.

## 안전 및 한계
- Browser 외부 전송 정책은 운영자 승인 합성 데이터 전용. 실제 기관 공개 근거를 대신하지 못한다. 불투명 세션 제어 요청 옵션은 합성 시연에서만 명시적으로 활성화하며 해당 본문에 대한 DLP는 입증되지 않았다. 기존 세션 인증 자체는 변경하지 않는다.
- 분석기의 증명 범위는 제한되어 있으며 임의 문장의 정확한 의미/등급 판정이나 실제 기관의 공개 여부를 보장하지 않는다. 새로운 입력에도 일반적인 정책을 적용하지만 분석 실패/미검증 유형은 HOLD한다.
- 그래프는 규칙 기반 operating_schedule 결합 및 합성 이름 유일성 가정을 사용한다. hybrid는 별도 opt-in. 별칭, 동명이체, 기관 경계, 모든 관계의 추론은 미완성. 브라우저 채팅 연결은 URL 관찰 기반으로 실제 서버 인증 대화 신원 증명은 아니다.
- MASK는 제한 증거 구절 삭제 후 남은 본문을 재분석한다. 자동 편집을 신뢰할 수 없는 경우 수동 확인으로 돌아간다. 원본 공개 승인 없음이나 전체 마스킹 후 내용 없음은 HOLD/BLOCK. 일회성 본문 검증은 그대로 유지.
- HTTP 응답 헤더와 완료 상태를 분리. 스트림 완료가 불확실하면 UPSTREAM_UNCONFIRMED 유지. 실제 답변 수신/응답 DLP는 실환경 검증 필요.
- 외부 노출 가정 이력은 상한 추정이며 인증 수신 기록이 아니다. 과거 다른 계정, 기기, OFF 시점 등의 외부 이력은 미확인. 100건 상한 및 정책 해시 변경 시 안전하게 보류.
- 기존 Browser Mode 제한: 지원되는 ChatGPT 내부 API의 변경에 취약. 파일 업로드, WebSocket, 응답 본문 DIFC, 다른 LLM 서비스, 프록시 범위 외 채널은 현재 완전 통제/검증하지 않는다.
- CA 설치는 현재 Windows 사용자 Root 범위에 영향을 준다. 정상 종료 및 복구 코드 유지, 강제 종료/전원 차단 시 제거 보장 없음. 통합본의 실제 Windows 재검증 필요.
