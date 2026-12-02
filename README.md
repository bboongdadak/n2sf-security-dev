# N2SF 관리자 대시보드와 Chrome 확장

이 브랜치에서 대시보드를 빌드하고, PostgreSQL 감사 DB를 사용하는 관리자 API와 브라우저 판정 서버를 실행할 수 있다. 두 서버는 Chrome을 사용하는 PC의 루프백 주소에서 실행한다.

## 실행 환경

- 대시보드 빌드에 Node.js와 pnpm, 서버에 Python 3.12와 uv가 필요하다.
- `N2SF_ADMIN_DATABASE_URL`에 PostgreSQL 접속 주소를 설정하고, `N2SF_ADMIN_INGEST_TOKEN`에 임의로 생성한 32자 이상의 수집 토큰을 설정한다. 두 서버와 마이그레이션은 같은 DB를 사용한다. [.env.example](.env.example)에 변수 형식이 있다. 각 서버를 시작할 셸에 변수를 설정한다.
- 브라우저 판정에는 로컬 Ollama에 설치한 Qwen3 모델과 기관의 보안등급 분류 정책 JSON이 필요하다. `LLM_MODEL`에 설치한 모델 태그를, `N2SF_ADMIN_CLASSIFICATION_POLICY`에 정책 파일의 절대 경로를 설정한다. 정보결합 결과와 목적지 전송 권한은 팀 연동 모듈이 제공한다. 해당 모듈을 사용하는 배포에서는 `N2SF_BROWSER_COMBINATION_PROVIDER`를 설정한다.

## 빌드와 DB 준비

저장소 루트에서 실행한다. 동봉한 PostgreSQL을 사용할 때는 먼저 `N2SF_POSTGRES_PASSWORD`를 설정하고 `docker compose -f compose.admin.yaml up -d`로 DB를 시작한다. 기존 PostgreSQL을 사용할 때는 해당 DB의 접속 주소를 사용한다.

```powershell
cd dashboard
pnpm install --frozen-lockfile
pnpm build
cd ../security-engine
uv sync --frozen --no-dev --python 3.12
uv run --frozen --no-dev alembic upgrade head
```

이전 배포본에서 갱신할 때도 기존 감사 DB에 같은 마이그레이션을 적용한 뒤 관리자 API와 브라우저 판정 서버를 다시 시작한다. `0011_browser_notice_links`까지 적용하면 요청별 확장 처리 기록을 수집하고, 차단된 원문과 별도로 검사한 안내문의 관계를 조회할 수 있다.

## 서비스 실행

`security-engine` 디렉터리에서 두 셸을 열고 각각 한 명령을 실행한다.

```powershell
uv run --frozen --no-dev python scripts/serve_admin.py
```

```powershell
uv run --frozen --no-dev python scripts/serve_browser_decision.py
```

관리자 API는 빌드 결과인 `dashboard/dist`와 감사 기록을 `http://127.0.0.1:8765/`에서 제공한다. Chrome 확장은 `http://127.0.0.1:18001/decisions`에 판정을 요청한다. [Chrome 확장 설치](extension/README.md)

팀 프록시용 DIFC API를 같은 PC에서 별도로 실행할 때는 `uv run --frozen --no-dev python scripts/serve_difc_admin.py --port 18002`로 시작하고 프록시 판정 주소를 `http://127.0.0.1:18002/decisions`로 설정한다. 프록시의 전송 기록을 가져올 때는 `scripts/import_proxy_history.py`에 프록시 로그와 해당 판정 ID를 연결하는 `--bindings` 파일을 전달한다.
