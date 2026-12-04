# 합성 HTTP PAC 검증 (Windows/WSL)

기존 운영용 Browser Mode는 chatgpt.com → 127.0.0.1:28881, HTTPS 전용 정책을 그대로 사용합니다. 합성 테스트는 별도 확장(N2SF HTTP Lab ONLY)과 원본(28991), 전달 프록시(28992)를 사용합니다. 운영용 확장과 동시에 활성화하지 마세요. 테스트에는 CA, Native Messaging, Ollama, 실제 LLM, 관리자 권한이 필요하지 않습니다. Windows 시스템 프록시/DNS/인증서는 수정하지 않습니다.

## 1. 기존 실험 종료

기존 실험용 브라우저 확장을 OFF하고 기존 HTTP 실험 서버를 종료합니다. 포트가 이미 사용 중이면 이 실험 서버는 시작하지 않습니다. Track B나 Local Mode는 중지할 필요가 없습니다.

## 2. WSL에서 테스트 확장 생성 및 서버 실행

수정 ZIP을 별도 디렉터리에 풀고 해당 디렉터리에서 실행합니다. Windows 사용자 프로필의 Downloads 하위에 합성 전용 확장 파일만 생성합니다.

```bash
WIN_HOME=$(wslpath "$(cmd.exe /c echo %USERPROFILE% 2>/dev/null | tr -d '\r')")
python3 browser-mode/http-lab/lab.py --build-extension "$WIN_HOME/Downloads/n2sf-http-lab-extension"
python3 browser-mode/http-lab/lab.py
```

Windows에서 WSL의 localhost 전달이 동작해야 합니다. `http://127.0.0.1:28991/`이 열리지 않으면 먼저 localhost 연결 상태를 확인하세요. 시스템 네트워크 설정을 바꾸는 방식으로 우회하지 마세요. 또는 Windows Python 3으로 같은 lab.py를 실행할 수 있는 경우 Windows에서 실행해도 됩니다.

## 3. Windows PowerShell에서 별도 Chrome 프로필 실행

```powershell
$chrome = "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"
& $chrome "--user-data-dir=$env:LOCALAPPDATA\N2SF-HTTP-Lab-Profile" '--host-resolver-rules=MAP n2sf-protected.test 127.0.0.1, MAP n2sf-general.test 127.0.0.1' 'http://127.0.0.1:28991/'
```

Chrome 실행 파일 위치가 다르면 실제 경로를 사용합니다. 해당 프로필의 기존 Chrome 프로세스가 없어야 플래그가 적용됩니다. `--no-proxy-server`, `--proxy-server`, `--proxy-pac-url` 등 PAC와 충돌 가능한 실행 옵션을 추가하지 마세요. 위 명령은 새 프로필과 두 합성 이름의 프로세스 단위 DNS 매핑만 지정합니다. Chrome 정책이 확장 로드를 차단하면 정책을 변경하지 말고 차단 결과를 기록합니다.

`chrome://extensions`에서 개발자 모드를 켜고 Windows Downloads의 `n2sf-http-lab-extension` 폴더를 압축 해제된 확장으로 로드합니다. 기존 운영용 N2SF Browser Mode가 이 프로필에 있다면 OFF 후 비활성화합니다.

## 4. 재현 및 판정

| 단계 | 확장 상태 | mode | 제어권 | PAC 일치 / mandatory |
|---|---|---|---|---|
| off-start | OFF | system 또는 direct | controllable_by_this_extension | false / false |
| on | ON | pac_script | controlled_by_this_extension | true / true |
| off-end | OFF | system 또는 direct | controllable_by_this_extension | false / false |

팝업에서 상태를 먼저 확인합니다. 각 단계의 보호/일반 링크를 한 번씩 열고 표를 새로고침합니다. 여섯 요청 모두 원본 1회, ON 보호 요청만 프록시 1회여야 통과입니다. `http://127.0.0.1:28991/results`에서 JSON 카운터를 얻을 수 있습니다. 재시도는 실험 서버 재시작으로 새 run ID를 생성한 후 진행합니다. 팝업이 ON이어도 요청 경로가 실패할 수 있으므로 설정 읽기와 카운터 둘 다 확인합니다.

오류가 있으면 팝업 상태/제어권, `chrome://version`의 실행 옵션, 카운터 JSON을 함께 기록하세요. 추가 진단이 필요한 경우 합성 프로필에서만 `chrome://net-export/`로 기본 캡처를 시작한 다음 해당 요청만 재현하고 즉시 중지합니다. 쿠키 및 원시 바이트를 포함하는 옵션은 사용하지 않습니다. 실제 서비스 로그인이나 다른 브라우징은 실험 중 하지 마세요.

종료할 때 합성 확장을 OFF한 후 실험 Chrome을 닫고 서버를 Ctrl+C로 종료합니다.

## 5. 자동 검증 및 범위

```bash
python3 browser-mode/http-lab/lab.py --self-test
node browser-mode/tests/test_pac.cjs
node browser-mode/tests/test_pac_settings.cjs
python3 -m pytest -q -p no:cacheprovider browser-mode/tests
```

자동 실험은 Node에서 PAC JS를 평가하고 Python HTTP 클라이언트가 그 결과에 따라 실제 루프백 HTTP 요청을 전송합니다. 브라우저 엔진이나 실제 Chrome proxy API 테스트가 아닙니다. 별도 Chrome 프로필에서 4절의 검증을 완료해야 합니다. 제공 환경의 Chromium은 관리 정책(확장 설치 및 URL 접근 차단) 때문에 실제 확장 테스트를 실행하지 못했습니다. 정책은 변경하지 않았습니다. `SELF-TEST.json`은 자동 실험의 출력입니다. 실제 운영용 Native Messaging/CA/WSL 전달/mitmproxy/TLS/LLM은 이 실험에서 검증하지 않습니다.
