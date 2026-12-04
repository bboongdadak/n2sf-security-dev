"""Issue exact-occurrence Classification evidence for synthetic integration."""

from security_engine.core.models import PendingExposure
from security_engine.engines.aggregation.risk.ledger import (
    EvidenceVerificationError,
    ExtentAttestation,
    InMemorySyntheticLedger,
    IssuerCredential,
    LedgerRecord,
)
from security_engine.engines.aggregation.risk.models import ClassificationEvidence


class SyntheticClassificationIssuer:
    """Attach and publish synthetic decisions with separate ledger grants."""

    def __init__(
        self,
        ledger: InMemorySyntheticLedger,
        *,
        binding_credential: IssuerCredential,
        classification_credential: IssuerCredential,
    ) -> None:
        self._ledger = ledger
        self._binding_credential = binding_credential
        self._classification_credential = classification_credential

    def bind_extent(
        self, attestation: ExtentAttestation, *, pending: PendingExposure | None = None
    ) -> LedgerRecord:
        """Attest the exact extent against the staged candidate or confirmed history."""
        return self._ledger.bind_extent(self._binding_credential, attestation, pending=pending)

    def issue(self, evidence: ClassificationEvidence) -> LedgerRecord:
        """Use the existing ledger to authenticate and publish a classification."""
        if type(evidence) is not ClassificationEvidence:
            raise EvidenceVerificationError("synthetic issuer requires classification evidence")
        evidence = ClassificationEvidence.model_validate(evidence)
        if evidence.occurrence is None:
            raise EvidenceVerificationError("synthetic classification requires an exact occurrence")
        return self._ledger.issue(self._classification_credential, evidence)
