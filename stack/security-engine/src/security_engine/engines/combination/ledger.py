"""Persistent per-user reservations. Cost units are integer microdollars."""

import json
import os
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from .codec import digest, loads

ROOT = Path.home() / ".local/state/n2sf-general-live"
MAX_CALLS = 300
MAX_USD = 10_000_000
# F54 ledger estimates in tenths of USD per million tokens. Keep previous
# models here for validation of old entries. The only live model is live.MODEL.
RATES = {
    "gpt-4.1-mini": (4, 16),
    "gpt-4.1": (20, 80),
    "gpt-5.4-mini": (7.5, 45),
    "gpt-6.3-astra": (80, 400),
    "gpt-6.2-sol": (20, 100),
}


class Blocked(ValueError):
    pass


def cost(model, inputs, outputs):
    if model not in RATES or any(type(x) is not int or x < 0 for x in (inputs, outputs)):
        raise Blocked("UNPRICED_USAGE")
    if model == "gpt-5.4-mini":
        # Standard $0.75 / $4.50 per million. Round up to whole microdollars.
        return (75 * inputs + 450 * outputs + 99) // 100
    a, b = RATES[model]
    return (a * inputs + b * outputs + 9) // 10


def _validate(data):
    if (
        not isinstance(data, dict)
        or set(data) != {"version", "entries", "checksum"}
        or type(data["version"]) is not int
        or data["version"] != 1
    ):
        raise Blocked("LEDGER_INVALID")
    entries = data["entries"]
    if (
        not isinstance(entries, list)
        or len(entries) > MAX_CALLS
        or digest(entries) != data["checksum"]
    ):
        raise Blocked("LEDGER_INVALID")
    for row in entries:
        if (
            not isinstance(row, dict)
            or row.get("status")
            not in {
                "pending",
                "overrun",
                "completed",
                "incomplete",
                "http_error",
                "error",
                "timeout",
                "refused",
                "malformed",
            }
            or type(row.get("size")) is not int
            or row["size"] < 0
            or not isinstance(row.get("request_hash"), str)
            or type(row.get("created_ns")) is not int
            or type(row.get("reserved")) is not int
            or row["reserved"] <= 0
            or type(row.get("actual", 0)) is not int
            or row.get("actual", 0) < 0
            or row.get("model") not in RATES
        ):
            raise Blocked("LEDGER_INVALID")
        if row["status"] == "overrun":
            actual = cost(row["model"], row.get("input_tokens"), row.get("output_tokens"))
            if actual <= row["reserved"] or actual != row.get("actual"):
                raise Blocked("LEDGER_INVALID")
    return entries


def _write(entries):
    data = dict(version=1, entries=entries, checksum=digest(entries))
    with tempfile.NamedTemporaryFile("w", dir=ROOT, delete=False, encoding="ascii") as tmp:
        json.dump(data, tmp, allow_nan=False)
        tmp.flush()
        os.fsync(tmp.fileno())
    os.replace(tmp.name, ROOT / "ledger.json")
    fd = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def _locked():
    import fcntl

    if not (ROOT / "ledger.json").is_file():
        raise Blocked("LEDGER_MISSING")
    if ROOT.is_symlink():
        raise Blocked("LEDGER_PATH")
    lock = os.open(ROOT / "ledger.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = ROOT / "ledger.json"
        if path.is_symlink():
            raise Blocked("LEDGER_PATH")
        if path.exists():
            try:
                entries = _validate(loads(path.read_text("utf8")))
            except Exception:
                raise Blocked("LEDGER_INVALID") from None
        else:
            raise Blocked("LEDGER_MISSING")
        yield entries
        _write(entries)
        if not os.fstat(lock).st_size:
            os.write(lock, b"initialized")
            os.fsync(lock)
    finally:
        os.close(lock)


def create_if_new():
    """Only the process that creates an entirely new directory may seed it."""
    if ROOT.is_symlink():
        raise Blocked("LEDGER_PATH")
    try:
        ROOT.mkdir(mode=0o700, parents=True, exist_ok=False)
    except FileExistsError:
        # Never repair or replace an existing user's file. reserve revalidates it.
        return
    path = ROOT / "ledger.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as out:
        json.dump(dict(version=1, entries=[], checksum=digest([])), out)
        out.flush()
        os.fsync(out.fileno())


def remaining():
    """Read-only preflight. An existing directory without a ledger is an error."""
    path = ROOT / "ledger.json"
    if path.is_symlink() or ROOT.is_symlink():
        raise Blocked("LEDGER_PATH")
    if not ROOT.exists():
        return MAX_CALLS, MAX_USD
    if not path.is_file():
        raise Blocked("LEDGER_MISSING")
    try:
        entries = _validate(loads(path.read_text("utf8")))
        used = sum(max(r["reserved"], r.get("actual", 0)) for r in entries)
    except Exception:
        raise Blocked("LEDGER_INVALID") from None
    return MAX_CALLS - len(entries), MAX_USD - used


def reserve(model, upper, request_hash, size, *, next_upper=0):
    if type(next_upper) is not int or next_upper < 0:
        raise Blocked("INVALID_CAP")
    if model not in RATES or type(upper) is not int or upper <= 0:
        raise Blocked("INVALID_CAP")
    with _locked() as entries:
        if not (ROOT / "ledger.json").is_file():
            raise Blocked("LEDGER_MISSING")
        if (
            len(entries) + int(next_upper > 0) >= MAX_CALLS
            or sum(max(r["reserved"], r.get("actual", 0)) for r in entries) + upper + next_upper
            > MAX_USD
        ):
            raise Blocked("BUDGET_EXCEEDED")
        ticket = len(entries)
        entries.append(
            dict(
                model=model,
                reserved=upper,
                request_hash=request_hash,
                size=size,
                status="pending",
                created_ns=time.time_ns(),
            )
        )
    return ticket


def settle(ticket, status, elapsed_ms, usage):
    with _locked() as entries:
        row = entries[ticket]
        if row["status"] != "pending":
            raise Blocked("DUPLICATE_SETTLEMENT")
        row.update(status=status, elapsed_ms=elapsed_ms)
        if usage:
            incoming, outgoing = usage
            actual = cost(row["model"], incoming, outgoing)
            row.update(
                actual=actual,
                input_tokens=incoming,
                output_tokens=outgoing,
                difference=row["reserved"] - actual,
            )
            if actual > row["reserved"]:
                row["status"] = "overrun"
    if row["status"] == "overrun":
        raise Blocked("RESERVATION_OVERRUN")
