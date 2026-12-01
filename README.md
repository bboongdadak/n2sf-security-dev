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

## Developer Demo

로컬 Ollama에 Qwen3 모델을 설치한 뒤 실행한다.

```bash
cd security-engine
uv run python scripts/serve_dev_demo.py
```

브라우저에서 `http://127.0.0.1:8080`을 연다. [실행 가이드](docs/security-engine/extraction-guide.md#브라우저-developer-demo)
