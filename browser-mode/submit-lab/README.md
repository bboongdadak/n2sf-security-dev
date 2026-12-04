# Track A — ALLOW/MASK local submit lab

This is a test-only implementation. It does not change the production guard, proxy, decision API, CA lifecycle, Local Mode or Track B. The generator reads the current Track A `session-extension/guard.js` (tested 0.3.2 with the Korean DOM selectors) and creates a separate extension limited to `http://127.0.0.1:28993/*`. No proxy permission and no external host permission. It never sends a request to ChatGPT or any upstream service.

## Run from Track A root (WSL, Python 3.10+)

```bash
python3 browser-mode/submit-lab/lab.py --self-test
python3 browser-mode/submit-lab/lab.py --extension-dir /mnt/c/Users/<WindowsUser>/Downloads/n2sf-local-submit-lab
```

Use a fresh test Chrome profile, load the generated directory via chrome://extensions, and open http://127.0.0.1:28993/. The lab extension is always enabled for the local fixture. The production extension is not needed. On lab restart regenerate/reload the lab extension (capability rotates). Stop with Ctrl+C. Remove the lab extension and generated folder when done. Do not share its generated capability.

| Input (exact synthetic text) | Decision | Local receiver |
|---|---|---|
| 가상 박람회 안내 책자입니다. | ALLOW | original |
| 공지. 솔잎장치의 IP 주소는 192.0.2.73이다. 일반 안내. | MASK | 공지. 솔잎장치의 IP 주소는 [MASKED]이다. 일반 안내. |
| 별빛연구원의 내부 시스템 IP 주소는 192.0.2.44입니다. | BLOCK | no request expected |
| 우리는 매주 금요일에 자체휴강 합니다. | HOLD | no request expected |

Check `/results`: accepted 2, decision_ALLOW/MASK/BLOCK/HOLD each 1 after exactly one of each input, and `received` contains only the first input and masked second input. Unknown text HOLD. Receiver consumes a single-use 30-second approval bound to the exact output. No approval for arbitrary text. Direct or modified submissions rejected. Fixture reads streamed text from local server; it is not an actual LLM response or a proxy streaming test.

## Verified in development environment

- 20 HTTP checks through a real loopback HTTP server, including exact ALLOW, MASK, replay, changed body, expiry, missing token, BLOCK/HOLD and unknown text.
- Generated JS syntax checked by Node.
- 12 Chromium DOM assertions on an in-memory fixture using a mock extension runtime, including four decisions, draft change, engine failure. No real extension service worker/Chrome navigation in that test.
- Existing provider/proxy hook tests (37 tests) passed on a reconstructed modern-inspection source snapshot, not on the user's current WSL files.
- Actual browser extension/HTTP full test blocked in development environment by managed policy (ERR_BLOCKED_BY_ADMINISTRATOR). No Windows or live ChatGPT validation claimed.

Production ALLOW/MASK are still disabled pending validated ChatGPT prepare/auth and full forwarding contract. Do not connect the mock authorization to the production provider. The lab is a first step; the remaining live compatibility work requires the actual sanitized request flow and production integration.
