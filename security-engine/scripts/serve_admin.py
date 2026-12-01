"""Run the local administration API and built dashboard on one loopback origin."""

import argparse
import os
import secrets
from pathlib import Path

import uvicorn
from seed_admin_demo import DEMO_POLICY_PATH, seed_demo

from security_engine.api.admin import create_app
from security_engine.api.admin_policy import load_classification_policy
from security_engine.storage.admin import AdminStore


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--demo", action="store_true", help="Seed synthetic data in a local database")
    mode.add_argument(
        "--local",
        action="store_true",
        help="Serve the local capture database without seeding example requests",
    )
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument(
        "--classification-policy",
        type=Path,
        default=os.environ.get("N2SF_ADMIN_CLASSIFICATION_POLICY"),
        help="Classify analyses on ingestion using this policy JSON.",
    )
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("port must be between 1024 and 65535")
    root = Path(__file__).resolve().parents[2]
    runtime = root / ".runtime"
    runtime.mkdir(exist_ok=True)
    database_url = os.environ.get("N2SF_ADMIN_DATABASE_URL")
    token = os.environ.get("N2SF_ADMIN_INGEST_TOKEN")
    policy_path = args.classification_policy or (DEMO_POLICY_PATH if args.demo else None)
    try:
        policy = load_classification_policy(policy_path) if policy_path else None
    except ValueError as exc:
        parser.error(str(exc))
    if args.demo or args.local:
        database_url = database_url or f"sqlite:///{(runtime / 'admin-demo.sqlite3').as_posix()}"
        token = token or secrets.token_urlsafe(32)
        store = AdminStore(database_url, classification_policy=policy)
        store.create_schema()
        if args.demo:
            seed_demo(store)
        store.close()
    elif not database_url or not token:
        parser.error("set N2SF_ADMIN_DATABASE_URL and N2SF_ADMIN_INGEST_TOKEN, or use --demo")
    dashboard = root / "dashboard" / "dist"
    if not (dashboard / "index.html").exists():
        parser.error("build the dashboard first: cd dashboard; pnpm install; pnpm build")
    app = create_app(
        database_url, token, demo=args.demo, dashboard_dir=dashboard, classification_policy=policy
    )
    print(f"N2SF Admin: http://127.0.0.1:{args.port}", flush=True)
    if args.demo:
        print(
            "Synthetic demonstration data only. Existing demo events are not duplicated.",
            flush=True,
        )
    uvicorn.run(app, host="127.0.0.1", port=args.port, access_log=False)


if __name__ == "__main__":
    main()
