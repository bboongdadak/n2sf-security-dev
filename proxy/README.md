# N2SF 인터셉션 B

`mitmproxy`가 로컬 수신 서버의 `POST /chat` 요청을 검사함. 프롬프트와 선택적 대화 ID로 엔진에 판정을 요청함. 허용 시 원문을 전송하고, 마스킹 시 프롬프트를 교체한 뒤 전송함. 이 코드는 모의 서비스와 로컬 HTTP를 대상으로 함.

## 실행

아래 명령은 모두 레포 루트에서 실행함. `.venv`를 처음 준비할 때는 Python 3.12 환경에서 다음 명령을 실행함.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r proxy/requirements.txt
```

### 자동 통합 테스트

일반 WSL 터미널에서 `127.0.0.1`의 `18000`, `18001`, `18080` 포트가 비어 있을 때 실행함.

```bash
.venv/bin/python proxy/test_integration.py
```

세 서비스를 시작한 뒤 프록시를 거쳐 아래 표의 요청 7건을 보내고, 응답 상태·수신 본문·수신 서버의 `POST /chat` 로그 2건·JSONL 7건을 검증함. 실행마다 임시 디렉터리에 로그와 프록시 설정을 생성하고, 성공 여부와 관계없이 시작한 프로세스를 종료한 뒤 임시 파일을 정리함. 실패하면 서비스 로그를 출력하고 0이 아닌 코드로 종료함.

### 수동 실행

레포 루트를 연 서로 다른 터미널에서 아래 명령을 각각 실행함.

```bash
# 터미널 1: 모의 수신 서버
.venv/bin/python -m uvicorn mock_services:receiver --app-dir proxy/src \
  --host 127.0.0.1 --port 18000

# 터미널 2: 모의 판정 API
.venv/bin/python -m uvicorn mock_services:engine --app-dir proxy/src \
  --host 127.0.0.1 --port 18001

# 터미널 3: 프록시
ENGINE_DECISION_URL=http://127.0.0.1:18001/decisions \
.venv/bin/mitmdump --mode regular --listen-host 127.0.0.1 --listen-port 18080 \
  --set confdir=./proxy-conf --set connection_strategy=lazy -s proxy/src/intercept.py
```

다른 터미널에서 프록시로 테스트 요청을 전송함.

```bash
for prompt in demo-allow demo-mask demo-block demo-hold demo-timeout demo-invalid-decision demo-invalid-mask; do
  curl -sS --max-time 10 --noproxy "" -x http://127.0.0.1:18080 \
    http://127.0.0.1:18000/chat \
    -H 'Content-Type: application/json' \
    -d "{\"prompt\":\"$prompt\",\"conversation_id\":\"demo-1\"}" \
    -w ' HTTP %{http_code}\n'
done

tail -n 7 history_events.jsonl
```

| 테스트 입력 | HTTP 상태 | 수신 서버 도착 |
|---|---|---|
| `demo-allow` | 200 | 원문 도착 |
| `demo-mask` | 200 | 교체된 문구 `[마스킹됨]` 도착 |
| `demo-block` | 403 | 미도착 |
| `demo-hold` | 403 (임시) | 미도착 |
| `demo-timeout` | 503 | 미도착 |
| `demo-invalid-decision` | 503 | 미도착 |
| `demo-invalid-mask` | 503 | 미도착 |

이번 테스트에서 모의 수신 서버의 `POST /chat` 로그는 두 건임. 마스킹 건은 이력에 `MASK`와 `UPSTREAM_RESPONDED`로 기록됨.

## 임시 판정 계약

- 요청 필드는 `request_id`, `destination`, `prompt`, 선택적 `conversation_id`임.
- 응답 필드는 `action`(`ALLOW`, `MASK`, `BLOCK`, `HOLD`)과 `reason_code`임.
- `MASK` 판정은 교체 문구인 `masked_prompt`가 필요함. 교체 문구가 없거나 공백뿐이거나 원문과 같으면 프록시가 `503`을 반환하고 전송을 중단함.
- `HOLD` 판정은 전송을 중단하고 `request_id`와 엔진의 `reason_code`를 응답함. HTTP 상태는 팀 합의 전까지 임시로 `403`을 사용함. 이력에는 `HOLD`, `NOT_FORWARDED`, 엔진의 `reason_code`를 기록함.
- API 주소는 `ENGINE_DECISION_URL`, 판정 제한 시간은 `ENGINE_TIMEOUT_SECONDS`로 설정함. 기본 제한 시간은 1.5초임.
- 팀 계약이 확정되면 필드는 `proxy/src/contracts.py`, API 호출과 요청 매핑은 `proxy/src/intercept.py`에서 조정함.

## 전송 이력

`history_events.jsonl`에 요청 ID, 목적지, 사유 코드, 판정과 전송 결과를 기록함. 저장 위치는 `HISTORY_EVENTS_PATH`로 변경할 수 있음.

| 결과 | 의미 |
|---|---|
| `NOT_FORWARDED` | 차단·보류 판정, 입력 오류 또는 엔진 오류로 프록시가 전송을 중단함. |
| `UPSTREAM_RESPONDED` | 수신 서버가 응답했으며 응답 상태도 기록함. |
| `UPSTREAM_UNCONFIRMED` | 허용 또는 마스킹 판정 후 수신 서버 응답을 확인할 수 없음. |

프롬프트와 대화 ID는 이력 파일에 기록하지 않음. 이력 담당과 API 계약을 확정하기 전까지 JSONL을 예시로 사용함.
