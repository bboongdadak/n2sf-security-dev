> 구버전 개발·검증 절차입니다. 일반 실행은 README.md의 단일 CLI를 사용하세요.

# 로컬 한글 전송 데모

Ubuntu WSL에서 ZIP을 새 폴더에 풀고 두 터미널을 같은 폴더에 엽니다. 이 데모의 목적지는 이 PC의 합성 루프백 수신기입니다. 시험용 문장만 입력하세요.

## 시작과 전송

첫 터미널에서 실행합니다.

```bash
bash demo.sh
```

둘째 터미널에서 실행하고 `보낼 문장:` 뒤에 한글 한 줄을 입력한 뒤 Enter를 누릅니다.

```bash
bash demo.sh --send
```

아래 두 예문은 각각 별도의 `--send` 호출로 시험할 수 있습니다.

- 공개 승인 시험용 `가상 박람회 안내 책자입니다.`
- 미등록 시험용 `가상의 안내판에 ‘봄, 여름!’이라는 문구를 넣습니다.`

Bash에서 표준 입력으로 보내도 같은 동작을 합니다.

```bash
printf '%s\n' '가상 박람회 안내 책자입니다.' | bash demo.sh --send
```

성공·마스킹·차단·보류 각각에서 판정, 사유, 수신 확인 또는 미전송, 요청 ID와 팀 대시보드 상세 링크를 출력합니다. 일반 미등록 문장은 실제 분석을 거치더라도 공개 승인 근거가 없으면 보류될 수 있습니다. 허용된 문장과 인증된 수신 기록이 일치할 때만 팀 화면에 실제 전송 문장을 표시합니다. 입력 앞뒤 공백은 요청에 그대로 남으므로 공개 승인 예문을 그대로 보낼 때에는 공백을 덧붙이지 마세요.

현재 폴더의 실행 프로세스와 대시보드 프로세스를 검사해 활성 실행이 하나일 때 자동 연결합니다. 다른 실행을 선택하려면 시작 화면의 실행 이름을 사용합니다.

```bash
bash demo.sh --send --session 실행이름
```

대시보드는 기본 28879, 합성 수신기는 38004을 사용합니다. 대시보드 포트가 사용 중이라면 `bash demo.sh --dashboard-port 28880`로 변경할 수 있습니다. 수신기 포트가 이미 사용 중이면 충돌 없이 시작을 멈춥니다. 종료는 첫 터미널에서 Ctrl+C입니다. `runs/`의 SQLite와 실행 로그는 로컬 진단 자료입니다.

## 실행 환경

Python 3.12, 팀 엔진 의존성, 별도 mitmdump 환경, WSL 루프백에서 실행 중인 Ollama가 필요합니다. 기본 모델은 `qwen3:4b-instruct-2507-q4_K_M`입니다. 기본 실행 파일 경로는 이 폴더의 `.venv/bin/python`, `.proxy-venv/bin/mitmdump`입니다.

이 PC에 이미 검증한 환경을 재사용하려면 두 터미널에서 아래를 실행합니다.

```bash
export N2SF_DEMO_PYTHON='/path/to/engine/.venv/bin/python'
export N2SF_VERIFY_MITMDUMP='/path/to/proxy/.proxy-venv/bin/mitmdump'
```

새 환경이 필요한 경우에만 별도로 설치합니다. 데모 시작 명령은 소프트웨어를 설치하지 않습니다.

```bash
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r stack/TEAM-REQUIREMENTS.txt
uv venv --python 3.12 .proxy-venv
uv pip install --python .proxy-venv/bin/python -r stack/proxy/requirements.txt
```

```bash
sha256sum -c FILE-SHA256SUMS.txt
```

## Track B 결합 추론 시나리오

추가된 그래프 기반 결합 판정 예문과 테스트 방법은 `TRACK-B-REPORT.md`를 참조하세요. 기존 금지 조합 및 마스킹 승인 정책은 유지됩니다.

### 대학교 명칭을 사용한 추가 합성 시연

아래 문장은 실제 기관의 운영 현황이나 점검 일정에 관한 확인된 사실이 아니라, 로컬 수신기 전용 가상 시연 데이터입니다. 같은 신규 세션에서 첫 요청의 수신 확인 후 둘째 요청을 전송합니다.

```bash
printf '%s\n' '대구대학교는 보안정보시스템을 운영한다.' | bash demo.sh --send
printf '%s\n' '보안정보시스템 점검 일정은 2026년 12월 5일이다.' | bash demo.sh --send
```

기대 결과는 각각 ALLOW 및 BLOCK이며, 실제 LLM의 분석 상태에 따라 HOLD될 수 있습니다. 기존 합성 예문과 규칙은 그대로 유지됩니다.
