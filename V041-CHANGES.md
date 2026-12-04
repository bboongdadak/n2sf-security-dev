# v0.4.1 update

- Existing React dashboard restored at `/`; same request list, overview, filters, detail panels and styling. Browser journal is projected through existing read APIs. Old `/integration` and `/legacy-dashboard` redirect to `/`. Diagnostic JSON compatibility retained.
- Old v0.4.0 decisions remain readable. Missing original evidence is not invented. Approved synthetic payloads are read only after policy and scope checks. Newly saved classifications retain rule IDs and source coordinates, not restricted raw values. Graph matches are displayed as potential exposure, not verified receipt. Browser UI withholding is not fabricated as a proxy event.
- `n2sf.py` is the single entry point. Browser mode owns one Windows session and activates Track B after readiness; Local Mode has its own input loop. Explicit CA and synthetic external policy consent remain mandatory; normal Chrome extension installation and login remain manual. Runtime configuration is local and excluded from Git.
- No classifier, inference-rule, masking-policy, or proxy enforcement policy was relaxed. Previous failed MASK examples remain valid BLOCK outcomes under fail-closed behavior.

## Validation in development container

- Python regression: 360 passed (353 original/integration plus 7 new cases covering CLI and old audit records). Python 3.13.5 in test environment; supported runtime remains Python 3.12.
- Node regression: 5 test suites passed. Local Chromium native mask fixture: 3 cases passed. Actual existing React UI rendered with captured ASGI fixtures: 2 cases passed (combination BLOCK and MASK); local URL navigation in container is restricted by administrator policy, so the browser UI fixture does not claim live HTTP rendering. Actual Uvicorn decision startup/health, dashboard root and read API separately returned HTTP 200.
- Actual Windows/WSL supervisor, CA registration/removal, real Ollama, full live Chrome integration and installation of dependencies were not tested in this environment. No production approval is claimed.
- Original React project source was not included in v0.4.0; this patch adds a small readable module to the existing compiled bundle rather than replacing it. Full public distribution requires original dashboard source and license review. Historical reports remain historical, not v0.4.1 live evaluation.
