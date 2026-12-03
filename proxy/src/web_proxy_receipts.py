"""Durably queue metadata-only proxy receipts while the local admin API is offline."""

import asyncio
import json
import logging
import os
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import httpx

logger = logging.getLogger(__name__)


class ProxyReceipts:
    def __init__(self, directory: Path, admin_port: int) -> None:
        self.directory = directory
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.endpoint = f"http://127.0.0.1:{admin_port}/internal/web-proxy-events"
        self.heartbeat_endpoint = f"http://127.0.0.1:{admin_port}/internal/proxy-heartbeat"
        self.changed = asyncio.Event()

    @staticmethod
    def _write(target: Path, record: Mapping) -> None:
        temporary = target.with_suffix(".tmp")
        with temporary.open("w", encoding="utf-8") as output:
            json.dump(record, output)
            output.flush()
            os.fsync(output.fileno())
        temporary.replace(target)

    def begin(self, event: dict) -> None:
        """Save an unresolved attempt before allowing any upstream request bytes."""
        request_id = str(UUID(event["request_id"]))
        self._write(
            self.directory / f"{request_id}.inflight",
            {
                "request_id": request_id,
                "provider": event["destination"].removeprefix("https://"),
                "outcome": "UPSTREAM_UNCONFIRMED",
                "observed_at": datetime.now(UTC).isoformat(),
            },
        )

    def recover(self) -> None:
        for attempt in self.directory.glob("*.inflight"):
            receipt = attempt.with_suffix(".json")
            if receipt.exists():
                attempt.unlink()
            else:
                attempt.replace(receipt)

    def enqueue(self, event: dict) -> None:
        request_id = str(UUID(event["request_id"]))
        record = {
            "request_id": request_id,
            "provider": event["destination"].removeprefix("https://"),
            "outcome": event["outcome"],
            "observed_at": datetime.now(UTC).isoformat(),
        }
        if "upstream_status" in event:
            record["upstream_status"] = event["upstream_status"]
        target = self.directory / f"{request_id}.json"
        self._write(target, record)
        target.with_suffix(".inflight").unlink(missing_ok=True)
        self.changed.set()

    async def report_heartbeat(self) -> None:
        token = os.environ.get("N2SF_ADMIN_INGEST_TOKEN")
        if not token:
            return
        async with httpx.AsyncClient(trust_env=False, timeout=3.0) as client:
            while True:
                try:
                    await client.post(
                        self.heartbeat_endpoint, json={}, headers={"X-Ingest-Token": token}
                    )
                except httpx.HTTPError:
                    pass  # A new heartbeat after recovery will report the current process.
                await asyncio.sleep(60)

    async def run(self) -> None:
        token = os.environ.get("N2SF_ADMIN_INGEST_TOKEN")
        if not token:
            logger.warning(
                "Admin ingest token unavailable; receipts remain queued locally."
            )
            return
        async with httpx.AsyncClient(trust_env=False, timeout=3.0) as client:
            while True:
                self.changed.clear()
                retry = False
                for path in self.directory.glob("*.json"):
                    try:
                        response = await client.post(
                            self.endpoint,
                            content=path.read_bytes(),
                            headers={
                                "Content-Type": "application/json",
                                "X-Ingest-Token": token,
                            },
                        )
                        if response.status_code in (200, 201):
                            path.unlink()
                        elif response.status_code in (409, 422):
                            path.rename(path.with_suffix(".rejected"))
                            logger.warning(
                                "Admin rejected receipt for request %s", path.stem
                            )
                        elif response.status_code == 404:
                            # This verdict may not yet have a corresponding audit row.
                            retry = True
                        else:
                            retry = True
                            break
                    except (httpx.HTTPError, OSError):
                        retry = True
                        break
                if retry:
                    await asyncio.sleep(5)
                else:
                    await self.changed.wait()
