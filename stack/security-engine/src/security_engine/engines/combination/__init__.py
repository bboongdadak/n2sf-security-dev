"""One Session per user, conversation and destination. No implicit network I/O.

    session = LiveSession()  # once per conversation, using the packaged team baseline
    result = session.review(text)  # may call the metered reviewer
    if result["action"] == "ALLOW":
        # After the transport reports success for this exact payload:
        session.confirm(result["ticket"], delivered=True, sent_text=result["payload"])

On failure use confirm(ticket, delivered=False). Never confirm BLOCK or HOLD.
Session() uses the same policy without a network adapter. LiveSession() uses
OPENAI_API_KEY when review is needed. The built-in approvals are synthetic.
Only pass release or authority to override the baseline with trusted host data.
For two independent evidence adapters use scholarship_session(...).review(text).
"""

from .engine import analyze as analyze_snapshot
from .engine import evaluate
from .policy import classify  # Legacy policy API for existing callers.


def classify_input(text, generate=None, *, release=None, semantic_public=False, scoped=True):
    """Assess each item using the team policy, optionally with one-input reviews."""
    from .flow import Session

    return Session(release=release, semantic_public=semantic_public, scoped=scoped).check(
        text, generate=generate
    )["individual"]


def analyze(text, *, session=None, generate=None, reviewer=None):
    """Check one current input. The host must confirm any allowed delivery."""
    if session is None and reviewer is not None and generate is None:
        return analyze_snapshot(text, reviewer=reviewer)
    if session is None or reviewer is not None:
        raise ValueError("SESSION_REQUIRED")
    return session.review(text) if generate is None else session.review(text, generate=generate)


def scholarship_session(
    release,
    *,
    authority,
    readers,
    comparisons,
    extractors,
    metric,
    attribution,
    hierarchy=None,
    appointments=(),
    accounts=None,
    account_pin=None,
    payment_readers=None,
):
    """Build a two-reader session from trusted host inputs.

    readers take a tuple of delivered lines plus the current input and return
    readings.Observation. comparisons take a single text and return a supported
    evidence object (records.EvidenceLink for a personal record).
    extractors provide predicate evidence. metric and attribution verify scope.
    Each payment reader returns (vote, ordered readings) for the same prefix.
    Amount readings are (kind, role, original amount quotes, complete text).
    """
    from .population import Hierarchy
    from .publication import distinct_channels
    from .scholarship import Archive
    from .settlement import SettlementSession

    def pair(callbacks):
        a, b = callbacks
        if not distinct_channels(a, b):
            raise ValueError("INDEPENDENT_READERS_REQUIRED")
        return a, b

    if hierarchy is None:
        hierarchy = Hierarchy(release, [], [])
    archive = Archive(release, authority)
    session = SettlementSession(
        archive.release,
        *pair(readers),
        archive=archive,
        authority=authority,
        hierarchy=hierarchy,
        appointments=appointments,
        metric=metric,
        attribution=attribution,
        comparisons=pair(comparisons),
        extractors=pair(extractors),
    )
    if any(v is not None for v in (accounts, account_pin, payment_readers)):
        if not accounts or not account_pin or payment_readers is None:
            raise ValueError("INCOMPLETE_ACCOUNT_CONFIG")
        session.set_accounts(accounts, account_pin, pair(payment_readers))
    return session


def __getattr__(name):
    if name == "LiveSession":
        from .live import LiveSession

        return LiveSession

    if name == "PolicyRelease":
        from .semantic import PolicyRelease

        return PolicyRelease
    if name in {"Session", "Authority", "Approval", "Designation"}:
        from . import flow

        return getattr(flow, name)
    raise AttributeError(name)


__all__ = [
    "analyze",
    "analyze_snapshot",
    "evaluate",
    "classify",
    "classify_input",
    "scholarship_session",
    "LiveSession",
]
