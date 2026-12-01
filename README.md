# N2SF Security Dev

## 관리자 대시보드 · DB

요청별 원본·마스킹본 분석, 보안등급 분류, 정책 판정과 전송 관측을 PostgreSQL 또는 SQLite에 저장한다.

```powershell
cd dashboard
pnpm install --frozen-lockfile
pnpm build
cd ../security-engine
uv sync --group dev --python 3.12
uv run python scripts/serve_admin.py --local
```

브라우저에서 `http://127.0.0.1:8765`를 열고 **관리자로 입장**을 선택한다. 기존 감사 DB에서 수집된 요청을 날짜별로 조회하고, 같은 요청의 서버 판정·확장 처리·전송 관측을 비교한다. 새 요청은 자동으로 반영된다.

[DB·실행·연동 가이드](docs/security-engine/admin-dashboard.md) ·
[API 계약](contracts/admin-api.md)

## Chrome 확장 시연

보호를 켜면 ChatGPT·Claude·Gemini의 지원 입력창에서 전송 전에 로컬 판정 서버를 호출한다. 허용된 마스킹 결과는 같은 입력창에 반영되고, 차단·보류 사유는 해당 채팅에서 확인한다. 판정 서버와 관리자 API를 같은 감사 DB에 연결하면 대시보드에서 확장 처리와 함께 볼 수 있다.

[설치·실행·DB 연결 가이드](extension/README.md)

## Developer Demo

로컬 Ollama에 Qwen3 모델을 설치한 뒤 실행한다.

```bash
cd security-engine
uv run python scripts/serve_dev_demo.py
```

브라우저에서 `http://127.0.0.1:8080`을 연다. [실행 가이드](docs/security-engine/extraction-guide.md#브라우저-developer-demo)
