> 구버전 개발·검증 절차입니다. 일반 실행은 README.md의 단일 CLI를 사용하세요.

# N2SF Browser Mode — 실험용 추가 모듈

기존 `bash demo.sh` / `bash demo.sh --send`는 변경하지 않았습니다. Browser Mode는 별도 실행 포트, CA, SQLite 및 감사 로그를 사용합니다. 이 버전은 ChatGPT 웹 인터셉트의 제한적 구현입니다. 실제 서비스와의 호환성이 검증된 릴리스가 아닙니다.

## 1. 적용 범위와 설치 전 주의사항

- 일상적으로 쓰는 Windows 계정에 설치하지 마세요. **별도 Windows VM** 안의 WSL과 Chrome을 권장하며, VM 안에서도 기존 시스템 프록시/PAC/WPAD가 없는 직접 연결 환경이어야 합니다. CA 등록은 VM의 `CurrentUser\Root`에 영향을 주므로 같은 VM의 다른 앱에도 신뢰 범위가 확대될 수 있습니다. Chrome 프로필 분리만으로 인증서 신뢰를 격리할 수 없습니다. 설치 스크립트의 격리 확인 옵션은 사용자가 해당 조건을 충족했음을 확인하는 것이며 VM을 자동 생성하거나 검증하지 않습니다.
- Chrome의 지정 프로필에서 ON을 누르면 PAC가 `chatgpt.com`만 `127.0.0.1:28881`로 전달하고 나머지 호스트는 DIRECT를 반환합니다. 다른 브라우저, OS 전역 프록시, 환경 변수, DNS, 라우팅, VPN 설정은 수정하지 않습니다. 기존 프록시가 감지되면 ON을 거부합니다. Windows WPAD/관리형 정책까지 완벽히 탐지하는 기능은 아직 검증되지 않았습니다.
- 지원 대상으로 등록되지 않은 Gemini, Claude, ChatGPT 하위/별도 도메인은 현재 직접 연결됩니다. 보호된 것으로 간주하지 마세요. 실제 서비스의 요청 도메인 전체 목록은 검증 전입니다.
- `allow_hosts`는 TLS 복호화 범위 설정이며, CONNECT/상위 연결/HTTP 요청에서도 목적지를 별도로 검사합니다. 실제 mitmproxy 실행 환경에서 검증하기 전에는 이 정책이 우회 불가능하다고 판단하지 마세요.
- 보호 범위에서 HTTP/3, WebSocket, 업로드, 첨부 파일, 복합 메시지, 미확인 요청 형식 등은 지원하지 않습니다. 기존 ChatGPT 웹 UI에 필요한 여러 경로/필드 역시 보류될 수 있습니다. 실제 로그인이나 정상 대화가 막힐 수 있습니다. 가상 시험 데이터만 사용하세요.

## 2. WSL 준비

원래 Local Mode와 같은 Python 3.12, 별도 mitmproxy 환경 및 Ollama 모델이 필요합니다. 기본 경로는 ZIP의 루트에 있는 `.venv/bin/python`과 `.proxy-venv/bin/mitmdump`입니다. 기존 설치 환경을 재사용하려면 해당 경로로 심볼릭 링크를 만들거나 터미널 실행 시 `N2SF_BROWSER_PYTHON`, `N2SF_BROWSER_MITMDUMP`를 지정하세요. Windows Native Messaging은 해당 환경변수를 자동으로 상속하지 않으므로 기본 경로를 준비하는 것을 권장합니다. mitmdump와 같은 venv의 `python`도 필요합니다.

```bash
# 필요한 환경이 없는 경우에만 (원본 ZIP에 명시된 의존성)
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r stack/TEAM-REQUIREMENTS.txt
uv venv --python 3.12 .proxy-venv
uv pip install --python .proxy-venv/bin/python -r stack/proxy/requirements.txt

bash browser.sh status
```

원본에 고정된 의존성 버전의 설치 가능 여부는 이번 환경에서 검증하지 못했습니다. 기존 검증된 venv 사용을 우선 권장합니다.

`bash browser.sh prepare`는 공개 CA를 DER base64 JSON으로 출력합니다. Windows 설치 스크립트가 자동 실행하므로 수동 실행은 필요 없습니다. CA 개인키는 WSL의 `~/.local/state/n2sf-browser/<프로젝트 경로 해시>/ca/`에만 보관합니다. 기존 CA가 있으면 재사용합니다. 공개 인증서와 개인키 일치 및 인증서 만료 여부를 검사합니다. WSL Linux 파일 권한은 디렉터리 0700, 개인키 0600을 적용합니다. CA 개인키나 감사 DB를 공유하지 마세요.

## 3. Chrome 확장 설치 및 최초 CA 등록

1. 격리된 VM의 Chrome에서 `chrome://extensions`를 열고 개발자 모드를 활성화합니다.
2. `압축해제된 확장 프로그램을 로드합니다`를 선택하고 ZIP의 `browser-mode/extension` 폴더를 로드합니다. Windows에서 접근 가능한 위치에 해당 폴더를 복사해도 됩니다. 표시된 32자 확장 프로그램 ID를 복사합니다.
3. Windows Python 3.10+ 및 `py.exe`가 설치되어 있는지 확인합니다. Windows에서 PowerShell을 열고 (격리된 환경에서만) 아래를 실행합니다. PowerShell 파일의 경로는 실제 위치로 바꾸세요. `-Distro`는 `wsl -l -v`에 표시되는 이름, `-ProjectPath`는 WSL 내 ZIP 압축 해제 경로입니다.

```powershell
& '.\browser-mode\windows\install.ps1' `
  -Distro 'Ubuntu-24.04' `
  -ProjectPath '/home/USER/project/n2sf' `
  -ExtensionId '여기에실제32자확장ID' `
  -IsolatedDirectEnvironment
```

CA 설치와 Native Messaging 등록에 대한 사용자 확인이 나타납니다. 실행 정책이 차단되는 경우 조직의 정책을 임의로 우회하지 마세요. 설치 이후 확장 팝업에서 ON / OFF를 선택합니다. ON은 Windows CA 지문 및 기존 프록시 상태 확인 → WSL 서비스 시작 → 포트·엔진 상태 확인 → PAC 적용 순서입니다. OFF는 확장 프로그램이 적용한 PAC를 먼저 해제하고 서비스를 종료합니다. 보호 중 서버 장애가 발생해도 PAC를 자동 해제하지 않습니다. 다만 Chrome 실제 요청 경로 및 장애 동작은 실환경 테스트가 필요합니다.

## 4. 수동 실행 및 진단

```bash
bash browser.sh start
bash browser.sh status
bash browser.sh stop
```

- Proxy: `127.0.0.1:28881`
- Decision API: `127.0.0.1:28882` (런타임 토큰 필요)
- Dashboard: `http://127.0.0.1:28883` (격리된 로컬 환경, GET 전용)

기존 로컬 테스트 포트(28879 / 38004)와 분리했습니다. 포트 충돌 시 실행을 거부합니다. WSL과 Windows 사이에 localhost 연결이 되는 환경이 필요합니다. 이를 위해 Windows 전역 네트워크 설정을 자동 수정하지 않습니다.

## 5. 기존 보안 엔진 연동 및 현재 한계

`engine.py`가 원본 `scripts/serve_browser_decision.py`의 `create_app`을 사용합니다. 실제 Ollama 분석 및 기존 분류 정책을 사용하며 별도의 브라우저 감사 SQLite에 기록합니다. 프록시에서 사용하는 토큰은 WSL 내 파일로 관리하고 외부 LLM으로 전달하지 않습니다. 프록시 로그에는 프롬프트, 쿠키, 인증 헤더를 저장하지 않지만 원본 분석 엔진의 DB 및 대시보드에는 정책에 따라 프롬프트·분석 자료가 저장/표시될 수 있습니다. 민감정보나 실제 업무 데이터는 입력하지 마세요.

원본 브라우저 판정 API는 `N2SF_BROWSER_COMBINATION_PROVIDER=모듈:함수`로 신뢰 가능한 결합 근거 제공자를 설정해야 공개 전송을 승인할 수 있습니다. 이 ZIP에는 실제 브라우저용 제공자가 설정되어 있지 않으므로 원본의 보류 동작을 유지했습니다. 임의 ALLOW나 합성 로컬 정책을 실제 인터넷 전송에 연결하지 않았습니다. 현재 브라우저 판정 서버의 기본 분석 시간 제한은 20초이므로 CPU 추론 환경에서는 HOLD가 빈번할 수 있습니다. `start` 상태의 combination_configured 값은 제공자 설정 여부이지 안전성 검증 결과가 아닙니다.

프록시가 분석 요청 후 ALLOW이면 원본을, MASK이면 보안 엔진에서 반환한 수정 프롬프트를 전송하도록 구현했습니다. BLOCK/HOLD/오류 시 차단합니다. 미확인 JSON 필드, 파일, 복합 입력은 차단하고 제한된 읽기 요청만 허용합니다. SSE 응답은 스트리밍 전달만 하며 응답 본문의 DIFC 검사는 구현하지 않았습니다. 기존 대시보드에서 서버 판정 이력을 조회할 수 있도록 연결했으나 UI 검증은 미수행했습니다. 프록시의 `UPSTREAM_RESPONDED`는 HTTP 응답을 받았다는 의미이며 외부 수신 또는 정보 노출의 확정 증거가 아닙니다. 기존 브라우저 관측 영수증 연동/실제 전송 이력 결합은 추가 개발이 필요합니다.

## 6. 제거

Chrome에서 OFF를 누르고 확장 프로그램을 제거한 뒤 격리된 Windows VM에서 `browser-mode/windows/uninstall.ps1`을 실행합니다. 설치 시 기록한 지문과 네이티브 호스트만 제거합니다. WSL 개인키와 감사자료는 자동 삭제하지 않습니다. VM에 남은 인증서 신뢰 상태도 확인하세요.

## 7. 현재 검증 결과

```bash
python -m pytest -q -p no:cacheprovider browser-mode/tests
node browser-mode/tests/test_pac.cjs
sha256sum -c FILE-SHA256SUMS.txt
```

- Python 단위/모의 훅 테스트 46건 통과 (프롬프트 추출, 마스킹, 판정, 실패 시 차단, CONNECT/목적지 검증, 네이티브 메시지 프레이밍).
- Node PAC 분기/소유권 테스트 14건 및 설정 일치 검사 통과.
- 신규 Python, JavaScript, Bash 문법 검사 통과.
- 원본 파일 169개 SHA-256 일치. 원본 체크섬 목록 자체는 추가 파일을 반영하기 위해 갱신했습니다.
- 실제 Windows CA 등록, Chrome 확장, mitmproxy TLS, Ollama 및 외부 LLM 연동은 실행하지 못했습니다. Python 3.12 + mitmproxy 실행 환경과 격리된 Windows VM에서 검증해야 합니다.

### 실환경 인수 테스트(미수행)

- ON 전후 일반 웹, 타 브라우저, Git/WSL, 기타 앱의 네트워크 경로 및 시스템 설정 비교.
- 대상 CONNECT 및 TLS SNI/Host 일치 검증, 비대상 CONNECT와 강제 프록시 사용 차단 검증.
- 실제 ChatGPT 네트워크 스키마를 가상 데이터로 확인하고 미확인 경로와 도메인 분류. 지원 범위를 늘리기 전 누락/우회 가능성 검증.
- 엔진 장애, 프록시 장애, 서비스 재시작, OFF/제거 시 기존 설정 복원 검증.
- 실제 결합 근거 제공자, 마스킹 및 수신 관측 연동 후 종단 간 테스트.

## 참고 공식 문서

- https://docs.mitmproxy.org/stable/concepts/certificates/
- https://docs.mitmproxy.org/stable/concepts/options/
- https://docs.mitmproxy.org/stable/api/mitmproxy/certs.html
- https://developer.chrome.com/docs/extensions/reference/api/proxy
- https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging
