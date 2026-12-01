#!/usr/bin/env bash
set -euo pipefail

# WSL에서 실행. Windows 테스트 Chrome의 프록시 주소: 127.0.0.1:8080
# 관리 화면: http://127.0.0.1:8081
if ! command -v mitmweb >/dev/null 2>&1; then
  echo "mitmweb을 찾을 수 없습니다. 설치 및 PATH 설정을 확인하세요." >&2
  exit 1
fi

exec mitmweb \
  --listen-host 127.0.0.1 \
  --listen-port 8080 \
  --web-host 127.0.0.1 \
  --web-port 8081 \
  --set connection_strategy=lazy \
  -s proxy/src/intercept.py
