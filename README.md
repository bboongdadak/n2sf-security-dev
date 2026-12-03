# N2SF 관리자 대시보드와 Chrome 확장

이 브랜치에는 Chrome 확장 0.8.0, 관리자 대시보드 0.2.0과 PostgreSQL 감사 DB 마이그레이션 0014가 들어 있다. 보호를 켜면 Chrome이 지정된 AI 서비스 요청을 팀 프록시로 보내고, 프록시가 판정 서버에 검사를 요청한다.

## 실행 환경

- 대시보드 빌드에 Node.js와 pnpm, 서버에 Python 3.12와 uv가 필요하다.
- `N2SF_ADMIN_DATABASE_URL`에 PostgreSQL 접속 주소를 설정하고, `N2SF_ADMIN_INGEST_TOKEN`에 임의로 생성한 32자 이상의 수집 토큰을 설정한다. 두 서버와 마이그레이션은 같은 DB를 사용한다. [.env.example](.env.example)에 변수 형식이 있다. 각 서버를 시작할 셸에 변수를 설정한다.
- 기관 관리에는 `N2SF_ADMIN_ORGANIZATION`과 `N2SF_ADMIN_MANAGER_KEYS`를 설정한다. 기관 ID는 판정 정책의 `organization_id`와 일치시킨다. 관리자 키 설정은 기관 ID를 키로, 해당 기관의 무작위 관리자 키(32자 이상)를 값으로 갖는 JSON 객체다. 기관마다 독립된 관리자 키를 발급하고 수집 토큰은 별도로 관리한다.
- 브라우저 판정에는 로컬 Ollama에 설치한 Qwen3 모델과 기관의 보안등급 분류 정책 JSON이 필요하다. `LLM_MODEL`에 설치한 모델 태그를, `N2SF_ADMIN_CLASSIFICATION_POLICY`에 정책 파일의 절대 경로를 설정한다. 정보결합 결과와 목적지 전송 권한은 팀 연동 모듈이 제공한다. 해당 모듈을 사용하는 배포에서는 `N2SF_BROWSER_COMBINATION_PROVIDER`를 설정한다.

## 빌드와 DB 준비

저장소 루트에서 실행한다. 동봉한 PostgreSQL을 사용할 때는 먼저 `N2SF_POSTGRES_PASSWORD`를 설정하고 `docker compose -f compose.admin.yaml up -d`로 DB를 시작한다. 기존 PostgreSQL을 사용할 때는 해당 DB의 접속 주소를 사용한다.

```powershell
cd extension-ui
pnpm install --frozen-lockfile
pnpm build
cd ../dashboard
pnpm install --frozen-lockfile
pnpm build
cd ../security-engine
uv sync --frozen --no-dev --python 3.12
uv run --frozen --no-dev alembic upgrade head
```

이전 배포본에서도 같은 순서로 기존 DB에 마이그레이션을 적용한 뒤 관리자 API와 판정 서버를 다시 시작한다. 0013은 기관별 정책 버전·클라이언트 상태·합성 평가 이력을 추가한다. 0014는 기관·사용자·LLM 세션이 확인된 기존 요청과 새 요청을 사용자 명부 및 이용 세션에 연결한다. 신원을 제공받지 못한 브라우저 관측은 요청 상세에 미확인으로 표시한다.

## 서비스 실행

`security-engine` 디렉터리에서 두 셸을 열고 각각 한 명령을 실행한다.

```powershell
uv run --frozen --no-dev python scripts/serve_admin.py
```

```powershell
uv run --frozen --no-dev python scripts/serve_browser_decision.py
```

관리자 API는 `dashboard/dist`와 감사 기록을 `http://127.0.0.1:8765/`에서 제공한다. 정책 관리·클라이언트 관리·성능 평가는 기관 관리자 세션을 사용한다. 프록시는 `127.0.0.1:18081`에서 보호 대상의 지원되는 텍스트 요청을 받고 `http://127.0.0.1:18001/decisions`로 판정을 요청한다. 프록시에 관리자 API와 같은 수집 토큰을 설정하면 실제 처리 결과와 연결 상태를 보고한다. [Chrome 확장 설치](extension/README.md)

프록시는 별도 Python 환경에 `proxy/requirements.txt`를 설치한 후 저장소 루트에서 `python proxy/src/web_proxy.py`로 시작한다. 실제 AI 사이트에서 시험할 때는 해당 프록시의 공개 인증서를 신뢰하도록 준비된 브라우저를 사용한다.

로컬 시연에서 기관 로그인을 버튼 하나로 열려면 관리자 서버 기동 명령에 `--local --local-manager-login`을 함께 지정한다. 설정한 DB·기관·키를 그대로 사용하며, 이 모드를 켠 동안에는 같은 PC에서 `http://127.0.0.1:8765/`에 직접 접속한 사용자가 해당 기관의 관리자 세션을 열 수 있다. 기본 기동은 기관 ID와 관리 키를 요구한다.

기관 관리 API에서 `GET /api/manage/users`와 `GET /api/manage/llm-sessions`로 명부와 세션을 조회한다. `PUT /api/manage/users/profile`은 확인된 사용자 ID에 표시 이름과 역할을 등록한다. 로그인 권한은 기관 인증으로 관리한다.

팀 프록시용 DIFC API를 같은 PC에서 별도로 실행할 때는 `uv run --frozen --no-dev python scripts/serve_difc_admin.py --port 18002`로 시작하고 프록시 판정 주소를 `http://127.0.0.1:18002/decisions`로 설정한다. 프록시의 전송 기록을 가져올 때는 `scripts/import_proxy_history.py`에 프록시 로그와 해당 판정 ID를 연결하는 `--bindings` 파일을 전달한다.
