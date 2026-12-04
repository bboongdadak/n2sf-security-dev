# N2SF — LLM Information Flow Control

Release: 0.4.2 (Browser extension 0.4.1 유지)

N2SF 연구용 MVP. 로컬 Qwen으로 입력의 C/S/O 등급과 정보 결합 위험을 검사하고, 정책에 따라 ALLOW / MASK / BLOCK / HOLD를 결정합니다. Browser Mode에서는 확장 프로그램과 HTTPS 프록시가 전송을 통제합니다. Local Mode는 외부 서버 없이 합성 수신기로 검증합니다.

## Requirements

- Ubuntu/WSL (Browser Mode: Windows 및 Chrome, WSL interop 필요)
- Python 3.12, `uv`, 로컬 Ollama (`127.0.0.1:11434`)
- Qwen `qwen3:4b-instruct-2507-q4_K_M`
- Node.js (JavaScript 회귀 시험에만 필요)

## Quick start

새 환경에서 최초 한 번만:

```bash
python3 n2sf.py setup
ollama pull qwen3:4b-instruct-2507-q4_K_M
python3 n2sf.py doctor
```

Ollama 서비스는 사전에 실행되어 있어야 합니다. `setup`은 Python 가상환경과 고정 의존성을 설치하는 명시적 명령입니다. 실행할 때 자동 설치하거나 인터넷에서 임의 코드를 내려받지 않습니다. 기존 환경이 있다면 `configure --python <path> --mitmdump <path>`로 등록합니다. 설정은 Git에서 제외되는 `.n2sf-runtime.json`에 저장됩니다.

### Browser Mode

```bash
python3 n2sf.py browser --demo
```

합성 외부 시험과 현재 Windows 사용자의 임시 Root CA 등록에 대한 안내를 읽고 `y`로 동의합니다. 실행 명령 하나가 판정 서버, 프록시, 기존 대시보드, Track B 판정 모드 및 별도 Chrome 세션을 준비합니다. Chrome이 열리면 출력된 `[ACTION]`의 `SessionExtension` 폴더를 `chrome://extensions`에서 로드합니다. 실제 Chrome 설치 정책에 따라 사용자가 직접 로드해야 하며 강제 설치하지 않습니다. OFF에서 정상 로그인한 뒤 새 채팅에서 ON을 선택합니다. Chrome 종료 또는 실행 터미널 `Ctrl+C`로 서비스와 소유한 임시 CA를 정리합니다. 강제 종료 시 `recover`가 필요할 수 있습니다.

### Local Mode

```bash
python3 n2sf.py local
```

한 터미널에서 `n2sf >` 뒤에 시험 문장을 입력합니다. `/exit` 또는 `Ctrl+C`로 종료합니다. 별도 전송 터미널이 필요하지 않습니다.

두 모드는 동일한 대시보드 주소 `http://127.0.0.1:28883/` 및 기존 React 관제 UI를 사용합니다. 동시 실행은 피합니다. Local Mode 데이터는 인증된 합성 수신 이력, Browser Mode 데이터는 실제 프록시 관측과 보수적인 잠재 노출로 구분합니다. 두 데이터베이스의 의미를 혼합하지 않습니다.

## CLI

| Command | Description |
|---|---|
| `python3 n2sf.py --help` | 명령 및 옵션 안내 |
| `python3 n2sf.py setup` | 최초 환경 설치 |
| `python3 n2sf.py doctor` | Python/프록시/Ollama 점검 |
| `python3 n2sf.py browser --demo` | 외부 합성 시험 시작 |
| `python3 n2sf.py browser --demo --hybrid` | 추가 의미 결합 추론 사용 |
| `python3 n2sf.py local` | 로컬 대화형 시험 시작 |
| `python3 n2sf.py status` | 프로젝트의 실행 상태 조회 |
| `python3 n2sf.py stop` | 프로젝트의 서비스 정상 종료 |
| `python3 n2sf.py recover` | 비정상 종료 후 소유 CA 복구 |
| `python3 n2sf.py verify` | 회귀 시험 |

비대화형 환경은 `browser --demo --accept-demo-risk`로 명시적 동의할 수 있습니다. 이 옵션은 실제 민감정보를 외부에 전송할 권한을 부여하지 않습니다.

## Architecture

```text
n2sf.py                    Public CLI / lifecycle
browser-mode/              Chrome, proxy, browser decision bridge
stack/security-engine/     Extraction, classification, aggregation, DIFC
stack/proxy/               Local receiver test proxy
dashboard/dist/            Existing compiled React dashboard
```

Browser Mode의 조회 어댑터는 기존 `/api/console/requests` 및 상세 API와 `/api/overview`를 사용합니다. 예전 `/integration` 화면은 `/`로 이동합니다. `/integration/api`는 기존 진단 명령과의 호환을 위해 JSON으로만 유지합니다. 승인된 합성 본문의 분석만 재검증 후 자세히 표시하며, 제한 원문은 저장하지 않습니다. 이전 버전에서 저장하지 않은 원문·개체 값·근거는 복원하지 않습니다.

## Scope and limitations

연구용 합성 데이터 시험입니다. 실제 기관의 공개 승인 정책이 아닙니다. 모델 오류 또는 공개 근거 미확인 시 제한적으로 BLOCK/HOLD 처리합니다. 브라우저의 불투명한 정상 세션 제어 데이터는 시험 동의 범위에서 통과될 수 있으며 DLP 검증이 입증되지 않았습니다. 실제 HTTP 응답은 인증된 수신 증명이 아닙니다. 사용자 승인 CA는 현재 Windows 사용자 전체에 영향을 주며, 종료 검증이 필요합니다. 파일 첨부·WebSocket·응답 본문 등 모든 정보 흐름을 완전하게 통제하지 않습니다.

제공된 대시보드는 기존 소스의 빌드 결과물만 포함합니다. 원본 React 프로젝트는 제공되지 않아 이번 수정은 작은 조회 어댑터 및 별도 `browser-audit.js` 모듈로 확장합니다. 공개 저장소로 배포하려면 원본 UI 소스, 사용권 및 의존성 라이선스를 함께 정리해야 합니다. 본 수정본은 이를 자동으로 부여하지 않습니다.

구체적인 실험 자료와 과거 실행 절차는 기존 문서에 남겨 두었습니다. 최신 실행 방식은 이 README를 사용합니다.

## MASK 보완 (0.4.2)

합성 외부 시험에서 IP 또는 예산이 포함된 독립된 제한 구절을 원문 규칙으로 찾아 전체 구절을 제거할 후보를 만듭니다. 원본의 분석 상태와 모델 분류 결과는 변경하지 않습니다. 대체 본문은 실제 Qwen을 사용해 독립적으로 분석하고 기존 공개 승인 정책, 과거 잠재 노출과의 결합 검사, DIFC 및 프록시 본문 검증을 통과해야 합니다. C 등급, 모델 처리 오류, 복합 조건·인용·불명확한 구절, 남아 있는 제한 근거, 대체 본문 승인 실패는 허용하지 않습니다. 지원하지 않는 형태는 기존 정책에 따라 처리합니다. 기존 정책 파일/이력 해시, CLI, 확장 프로그램 및 Local Mode는 유지합니다.

합성 테스트 예시: `대구대학교는 자료보관시스템을 운영한다. 솔바람장치의 IP 주소는 192.0.2.99이다.` / `대구대학교는 문서보관시스템을 운영한다. 푸른사업의 예산은 730만원이다.`. 앞 문장이 공개 승인과 결합 검사를 통과하는 경우에만 MASK가 기대됩니다. 실제 기관 정보가 아닙니다. 기존 대시보드 요청 상세에서 마스킹 후보 근거, 원본·대체 분석 상태, 세부 검증 오류 코드 및 모델 호출 수를 확인할 수 있습니다. 원문과 원시 모델 응답은 기록하지 않습니다. 검증 환경은 모델 응답 모의 시험이며 실제 모델의 성공률은 보장하지 않습니다.
