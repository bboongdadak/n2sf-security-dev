"""Serve the audited DIFC decision API at the local proxy's /decisions endpoint."""

import argparse
import os
from pathlib import Path

import uvicorn
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from security_engine.api.difc_audit import create_audited_difc_app
from security_engine.api.difc_demo import analyze_demo_body, resolve_demo_context
from security_engine.storage.admin import AdminStore


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=18001)
    parser.add_argument("--demo", action="store_true", help="Enable the fixed local test cases.")
    parser.add_argument("--database", type=Path, help="SQLite file for the local demo.")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("port must be between 1024 and 65535")
    if args.database and not args.demo:
        parser.error("--database requires --demo")
    if args.demo:
        root = Path(__file__).resolve().parents[2]
        database = (args.database or root / ".runtime/admin-demo.sqlite3").resolve()
        database.parent.mkdir(parents=True, exist_ok=True)
        url = f"sqlite:///{database.as_posix()}"
    else:
        url = os.environ.get("N2SF_ADMIN_DATABASE_URL")
        if not url:
            parser.error("set N2SF_ADMIN_DATABASE_URL or supply --demo")
    store = AdminStore(url, create_schema=args.demo)
    try:
        app = create_audited_difc_app(
            store,
            resolve_context=resolve_demo_context if args.demo else None,
            analyze=analyze_demo_body if args.demo else None,
        )
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

        @app.middleware("http")
        async def require_local_client(request: Request, call_next):
            if "origin" in request.headers:
                return JSONResponse({"detail": "server_to_server_only"}, status_code=403)
            return await call_next(request)

        uvicorn.run(app, host="127.0.0.1", port=args.port, access_log=False)
    finally:
        store.close()


if __name__ == "__main__":
    main()
