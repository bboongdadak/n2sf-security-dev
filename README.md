# N2SF Security Dev

## 관리자 대시보드 · DB

요청별 원본·마스킹본 분석, 보안등급 분류, 정책 판정과 전송 관측을 PostgreSQL 또는 SQLite에 저장한다.

```powershell
cd dashboard
pnpm install --frozen-lockfile
pnpm build
cd ../security-engine
uv sync --group dev --python 3.12
uv run python scripts/serve_admin.py --demo
```

브라우저에서 `http://127.0.0.1:8765`를 연다. 합성 요청 10건을 대상으로 팀 분류기가
권고 등급과 근거를 산출한다. 최근 요청에서 마스킹 사례를 열면 원본과 마스킹본의 분류 결과를
확인할 수 있다. 허용·마스킹 등의 정책 판정과 전송 기록은 시연용 데이터다.

[DB·실행·연동 가이드](docs/security-engine/admin-dashboard.md) ·
[API 계약](contracts/admin-api.md)

## Chrome 확장 시연

보호 스위치를 ON으로 켜면 ChatGPT·Claude·Gemini 세 사이트의 지원 채팅 입력창에서 전송할 때 시연용 문장 규칙을 적용한다. 스위치는 ON일 때 녹색, OFF일 때 빨간색으로 표시한다.
공유 코드 예문은 한 번 보내면 확장이 `공유 코드 [마스킹됨]`으로 바꾸고 재검사한 뒤 사이트의 보내기 동작을 실행한다.
별도의 로컬 채팅 시연에서는 프록시의 분류·마스킹·차단 결과와 실제 수신 기록을 관리자 DB에서 확인할 수 있다.
[설치·실행·DB 연결 가이드](extension/README.md)

## Developer Demo

로컬 Ollama에 Qwen3 모델을 설치한 뒤 실행한다.

```bash
cd security-engine
uv run python scripts/serve_dev_demo.py
```

브라우저에서 `http://127.0.0.1:8080`을 연다. [실행 가이드](docs/security-engine/extraction-guide.md#브라우저-developer-demo)
