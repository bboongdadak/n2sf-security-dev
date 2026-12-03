"""Run the local administration API and built dashboard on one loopback origin."""

import argparse
import os
from pathlib import Path

import uvicorn

from security_engine.api.admin import create_app
from security_engine.api.admin_policy import load_classification_policy


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--local", action="store_true", help="Enable local console options with the configured DB"
    )
    parser.add_argument(
        "--local-manager-login",
        action="store_true",
        help="Allow trusted loopback browser sessions for the configured institution",
    )
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument(
        "--classification-policy",
        type=Path,
        default=os.environ.get("N2SF_ADMIN_CLASSIFICATION_POLICY"),
        help="Classify analyses on ingestion using this policy JSON.",
    )
    args = parser.parse_args()
    if args.local_manager_login and not args.local:
        parser.error("--local-manager-login requires --local")
    if not 1024 <= args.port <= 65535:
        parser.error("port must be between 1024 and 65535")
    root = Path(__file__).resolve().parents[2]
    database_url = os.environ.get("N2SF_ADMIN_DATABASE_URL")
    token = os.environ.get("N2SF_ADMIN_INGEST_TOKEN")
    if not database_url or not token:
        parser.error("set N2SF_ADMIN_DATABASE_URL and N2SF_ADMIN_INGEST_TOKEN")
    policy_path = args.classification_policy
    try:
        policy = load_classification_policy(policy_path) if policy_path else None
    except ValueError as exc:
        parser.error(str(exc))
    dashboard = root / "dashboard" / "dist"
    if not (dashboard / "index.html").exists():
        parser.error("build the dashboard first: cd dashboard; pnpm install; pnpm build")
    app = create_app(
        database_url,
        token,
        dashboard_dir=dashboard,
        classification_policy=policy,
        local_manager_port=args.port if args.local_manager_login else None,
    )
    print(f"N2SF Admin: http://127.0.0.1:{args.port}", flush=True)
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=args.port,
        access_log=False,
        proxy_headers=not args.local_manager_login,
    )


if __name__ == "__main__":
    main()
