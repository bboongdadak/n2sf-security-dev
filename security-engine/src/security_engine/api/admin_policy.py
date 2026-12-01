"""Read the classification policy selected by the administrator."""

from pathlib import Path

from pydantic import ValidationError

from security_engine.engines.classification import ClassificationPolicy


def load_classification_policy(path: str | Path) -> ClassificationPolicy:
    try:
        return ClassificationPolicy.model_validate_json(Path(path).read_bytes())
    except (OSError, ValidationError):
        raise ValueError(
            "cannot read a valid classification policy from the selected file"
        ) from None
