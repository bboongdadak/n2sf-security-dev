"""Read the classification policy selected by the administrator."""

from pathlib import Path

from pydantic import ValidationError

from security_engine.core.models import AnalysisStatus
from security_engine.engines.classification import (
    ClassificationPolicy,
    ClassificationReason,
    ClassificationResult,
)


def can_review_classification(classification: ClassificationResult) -> bool:
    """Only a complete public classification or a clean rule miss can proceed to review."""
    if classification.analysis_status != AnalysisStatus.SUCCESS:
        return False
    if classification.recommended_grade == "O":
        return not classification.review_required
    return (
        classification.recommended_grade is None
        and classification.review_required
        and classification.reason_codes == (ClassificationReason.NO_MATCH,)
        and not classification.evidence
    )


def load_classification_policy(path: str | Path) -> ClassificationPolicy:
    try:
        return ClassificationPolicy.model_validate_json(Path(path).read_bytes())
    except (OSError, ValidationError):
        raise ValueError(
            "cannot read a valid classification policy from the selected file"
        ) from None
