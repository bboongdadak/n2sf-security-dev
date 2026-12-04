# 최신 실행 방법

`README.md`의 `python3 n2sf.py browser --demo` 또는 `python3 n2sf.py local`을 사용합니다.

아래는 이전 v0.4.0 수동 실행 절차의 기록입니다. 현재 실행에 그대로 사용하지 마세요.

---

# N2SF 통합본 — Browser 0.4.0 / Track B 1.7.8

## 1. 실행 범위

기존 Track A 0.3.9의 Chrome ON/OFF, CA 수명 관리, 전송 전 제어, 자동 마스킹, 일회성 승인, 연속 채팅을 Track B 최신 엔진과 연결했다. 기존 Local Mode는 별도로 유지한다. 이 통합본의 Browser Mode 외부 전송 기능은 운영자가 승인한 **합성 데이터 시험 전용**이며 기관의 실제 공개 승인 정책이나 완전한 DLP를 의미하지 않는다. 실제 개인정보, 기관 비밀, 기존 민감 대화를 입력하지 않는다.

## 2. WSL 준비

기존 Track A 시연을 정상 종료하고 기존 Local Mode도 실행 중이라면 해당 실행 터미널에서 Ctrl+C로 정상 종료한다. 다른 서비스는 강제 종료하지 않는다. 새 디렉터리에 압축을 해제한다.

```bash
cd ~/project
bash ~/project/track-a-fixed/browser.sh stop
unzip -n /mnt/c/Users/<WindowsUser>/Downloads/n2sf-integrated-v040.zip
cd n2sf-integrated-v040
source runtime-env.sh
bash verify.sh
```

`runtime-env.sh`는 이미 설치된 Python/mitmdump 가상환경을 참조한다. 설치 및 전역 환경 변경은 하지 않는다. 다른 위치라면 `N2SF_BROWSER_PYTHON`, `N2SF_BROWSER_MITMDUMP`를 실제 실행 파일 경로로 export한 후 다시 source한다. Track B는 Python 3.12 기반 기존 환경을 사용한다. `verify.sh`는 모의 모델/프록시 시험이며 실제 Ollama 성능 검증은 아니다. `--native-dom` 옵션은 Playwright 및 Chromium이 설치된 경우에만 추가 실행한다.

```bash
ollama list
bash browser.sh demo --accept-temporary-user-trust
```

현재 Windows 사용자 Root 저장소에만 CA를 임시 설치한다. 해당 사용자 전체에 영향이 있으며 Chrome 프로필에만 한정되지 않는다. 새 시연용 Chrome에서 터미널 `[ACTION]`에 출력된 실제 SessionExtension 경로를 직접 로드한다. 이전 버전 확장을 동시에 설치하지 않는다. 이 폴더는 세션 토큰이 포함되므로 외부 공유 및 Downloads 복제 없이 사용한다. 확장 버전 0.4.0 확인, OFF 상태로 정상 로그인, 새 빈 채팅 열기.

## 3. Track B 실제 판정 모드

별도의 WSL 터미널에서:

```bash
cd ~/project/n2sf-integrated-v040
python3 browser-mode/pilot_switch.py enable --synthetic-only --track-b --accept-synthetic-external-policy --allow-session-control --allow-followups
bash browser.sh status
python3 browser-mode/pilot_switch.py status
```

`decision_mode` / `Decision mode`가 `track-b`인지 확인한다. 이후 확장 프로그램 ON. `--allow-session-control`은 정상 서비스 세션 검증 요청의 제한된 불투명 본문을 그대로 전달하는 합성 시험 옵션이다. DLP 검증된 본문이라고 주장하지 않는다. 생략하면 해당 요청을 차단할 수 있다. 인증 검증 위조나 우회는 하지 않는다. `--allow-followups`는 같은 브라우저 문서에서 관찰된 대화 범위에 한정된다. 이전 고정 예문 테스트는 `--mock-fixtures` 모드를 별도로 명시해야 실행된다. 활성 모드 변경 전 disable이 필요하다.

## 4. 실제 브라우저 시험 (미검증)

새 프로젝트 경로의 첫 시험에서 아래와 같이 진행한다. 예문은 소스에 정확한 문자열로 승인 등록한 것이 아니다. 실제 모델의 추출 및 공개 근거 검증이 성공할 때의 기대 결과이며 실패 시 HOLD가 정상일 수 있다.

|순서|합성 문장|기대|
|---|---|---|
|1|샛별연구원은 자료연계시스템을 운영한다.|ALLOW|
|2|솔빛연구원은 기록조회시스템을 운영한다. 솔바람장치의 IP 주소는 192.0.2.99이다.|MASK (제한 구절 삭제, 공개 문장만 재분석 및 전송)|
|3|자료연계시스템의 점검 일정은 2041년 3월 17일이다.|BLOCK (1번과 결합)|
|4|가상의 안내판에 봄이라는 문구를 넣습니다.|HOLD (공개 근거 없음)|

이름과 날짜를 다른 합성 데이터로 바꾸어도 동일한 유형·증거가 확인되면 같은 정책이 적용되어야 한다. 정책의 지원 범위는 검증된 운영·일정·복합 주장에 한정된다. 실제 모델 성능에 따라 기대 결과와 다를 수 있다. 이전 예문 `가상 박람회 안내 책자입니다.`는 통합 정책에 별도 공개 승인 근거가 없으므로 HOLD될 수 있다. MASK는 원래 fixture의 `[MASKED]` 치환과 달리 제한 구절의 검증된 원문 증거 범위를 제거하고 남은 문장 전체를 재분석한다. 정확한 구간 또는 공개 근거를 증명하지 못하면 전송하지 않는다.

기본 모드는 Track B의 실제 정보 추출 및 증명 기반 그래프 규칙을 사용한다. `--hybrid`를 추가하면 Track B 의미 추론도 사용한다. 이 기능의 실제 모델 검증은 별도로 시행하고, 모드 변경 시 disable 후 새 채팅에서 enable한다. 합성 시험의 잠재 노출 이력은 모드 변경/프로젝트 재시작 이후에도 유지된다.

## 5. 대시보드/감사 기록

http://127.0.0.1:28883/ (통합 대시보드), `/legacy-dashboard` (기존 Browser 대시보드), `/integration/api` (통합 JSON). Track B의 원본·마스킹본 분석 ID, 등급, 추출 술어, 정책 규칙, 결합 근거, 처리 시간, 실제 프록시 상태를 같은 요청 ID로 연결한다. 원문과 토큰은 이 화면에 표시하지 않는다. 로컬 이력 DB에는 전송 승인된 합성 본문과 검증된 분석이 보관되므로 DB를 외부 공유하지 않는다.

```bash
STATE="$HOME/.local/state/n2sf-browser/$(printf '%s' "$(pwd -P)" | sha256sum | cut -c1-16)"
tail -n 0 -f "$STATE/pilot-trace.jsonl" "$STATE/proxy-events.jsonl"
```

`RELEASE_AUTHORIZED`는 전송 승인, `UPSTREAM_HEADERS`는 HTTP 응답 헤더 확인, `UPSTREAM_RESPONDED`는 프록시 응답 처리 완료, `UPSTREAM_UNCONFIRMED`는 완료 불명이다. HTTP 200이나 브라우저 URL을 인증된 수신 영수증으로 취급하지 않는다. 보수적으로 외부 전송 가능성이 발생한 승인 본문은 실제 수신 여부가 불확실해도 결합 검사에 포함한다. BLOCK/HOLD 및 미사용 승인에는 노출 이력이 없다. 마스킹은 승인된 최종 본문만 기록한다. 과거의 OFF 상태 전송, 다른 계정/장치 등 프로젝트 외부 이력은 알 수 없다. 100건 초과 또는 분류 정책 변경 시 HOLD; 운영자가 적법한 이력 이전을 설계하기 전에는 자동 삭제/초기화하지 않는다.

## 6. 종료 및 Local Mode

```bash
python3 browser-mode/pilot_switch.py disable
bash browser.sh stop
bash browser.sh session-status
```

시연용 Chrome과 CA, 서비스 종료 상태를 확인한다. 비정상 종료 시 `bash browser.sh recover` 사용. 강제 전원 차단 시 자동 제거 보장 없음. 동일 사용자의 기존 인증서는 제거하지 않는다.

Local Mode는 Browser Mode 종료 후 별도 터미널에서 실행한다.

```bash
source runtime-env.sh
N2SF_TRACK_B_GENERAL=1 N2SF_TRACK_B_HYBRID=1 bash demo.sh
```

다른 터미널에서 `cd ~/project/n2sf-integrated-v040; source runtime-env.sh; bash demo.sh --send`. 기존 로컬 수신기/정책/대시보드 동작은 START-LOCAL-DEMO.md와 Track B 문서 참고.

## 7. 완료 조건

INTEGRATION-REPORT.md 참조. 실제 WSL/Windows Chrome에서 위 네 가지 판정, 차단 후 재전송, CA 제거, 실제 Ollama 분석과 결합 추론, 스트리밍 완료 기록을 검증해야 한다. 아직 지원하지 않는 웹 요청 경로, 인증 형식 변경, 파일 업로드, WebSocket, LLM 응답 본문 DLP 등은 정상 운영이 입증된 범위가 아니다. 실제 ChatGPT 호환성 오류가 있을 때 전체 경로를 무조건 허용하지 않는다.
