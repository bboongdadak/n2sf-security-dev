"""Serve the verified synthetic readback with a physically read-only SQLite connection."""

import socket
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from secrets import token_hex
from types import SimpleNamespace

import uvicorn
from fastapi import Request
from fastapi.responses import JSONResponse
from security_engine.api.admin import create_app
from security_engine.core.models import ScopeKey
from security_engine.storage.admin import AdminStore
from security_engine.synthetic_delivery.config import ClosedPolicy
from security_engine.engines.classification import ClassificationPolicy
from security_engine.synthetic_delivery.ledger import DeliveryLedger
from security_engine.synthetic_delivery.team_review import render_team_demo

root = Path(__file__).resolve().parent
run = Path(sys.argv[1]).resolve(strict=True)
db = (run / "audit.sqlite3").resolve(strict=True)
if not db.is_relative_to(root / "runs"):
    raise ValueError("A database from the isolated synthetic run is required")

with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as connection:
    raw_scopes = connection.execute(
        "SELECT scope, policy, classification_policy FROM synthetic_delivery_scopes"
    ).fetchall()

if not raw_scopes:
    raise ValueError("No synthetic scope found")
policy = ClosedPolicy.model_validate_json(raw_scopes[0][1])
classification = ClassificationPolicy.model_validate_json(raw_scopes[0][2])
if not policy.binds(classification):
    raise ValueError("Stored policy does not match classification")
scopes = {}
for raw, raw_policy, raw_classification in raw_scopes:
    if (ClosedPolicy.model_validate_json(raw_policy) != policy
            or ClassificationPolicy.model_validate_json(raw_classification) != classification):
        raise ValueError("Inconsistent stored synthetic policies")
    scope = ScopeKey.model_validate_json(raw)
    registration = next(
        row for row in policy.registrations if row.principal_id == scope.principal_id
    )
    scopes[registration.name] = SimpleNamespace(scope=scope, registration=registration)

database = f"sqlite:///{db.as_uri()}?mode=ro&uri=true"
store = AdminStore(database, classification_policy=classification)
delivery = SimpleNamespace(
    scopes=scopes,
    ledger=DeliveryLedger(store, create_schema=False),
    classification=classification,
    policy=policy,
)
app = create_app(
    database,
    token_hex(32),
    dashboard_dir=root / "dashboard" / "dist",
    classification_policy=classification,
    render_detail=lambda detail: render_team_demo(detail, delivery),
)
host, port = "127.0.0.1", int(sys.argv[2])


@app.middleware("http")
async def boundary(request: Request, call_next):
    if (
        request.method != "GET"
        or request.client is None
        or request.client.host != host
        or request.headers.getlist("host") != [f"{host}:{port}"]
        or (
            request.url.path
            not in {"/", "/health", "/api/overview", "/api/console/requests"}
            and not request.url.path.startswith(("/assets/", "/api/console/requests/"))
        )
    ):
        return JSONResponse({"detail": "synthetic_admin_read_only"}, status_code=403)
    return await call_next(request)


config = uvicorn.Config(
    app, host=host, port=port, proxy_headers=False, access_log=False, log_level="error"
)
with socket.socket(fileno=int(sys.argv[3])) as listener:
    if listener.getsockname() != (host, port):
        raise ValueError("Unexpected local team dashboard socket")
    uvicorn.Server(config).run(sockets=[listener])
