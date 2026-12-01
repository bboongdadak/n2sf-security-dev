"""Run the Chrome extension's isolated local policy demonstration."""

import argparse
from pathlib import Path

from security_engine.api.extension_demo import open_gateway
from security_engine.storage.admin import AdminStore


def main():
    root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--database",
        type=Path,
        default=root / ".runtime/admin-demo.sqlite3",
        help="SQLite demo audit database (default: the admin dashboard's demo database).",
    )
    args = parser.parse_args()
    database = args.database.resolve()
    database.parent.mkdir(parents=True, exist_ok=True)
    store = AdminStore(f"sqlite:///{database.as_posix()}", create_schema=True)
    try:
        with open_gateway(store, root / "extension/demo") as proxy:
            print(
                "N2SF extension demo: http://n2sf-demo.test:18000/ via 127.0.0.1:18080", flush=True
            )
            proxy.serve_forever()
    except OSError:
        parser.exit(1, "Cannot bind the local demo ports (18000 and 18080).\n")
    except KeyboardInterrupt:
        pass
    finally:
        store.close()


if __name__ == "__main__":
    main()
