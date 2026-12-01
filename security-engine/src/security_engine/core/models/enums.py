from enum import StrEnum


class InputDirection(StrEnum):
    INPUT = "input"
    OUTPUT = "output"


class StatementPolarity(StrEnum):
    POSITIVE = "positive"
    NEGATIVE = "negative"


class StatementCertainty(StrEnum):
    CERTAIN = "certain"
    UNCERTAIN = "uncertain"
    UNKNOWN = "unknown"


class StatementOrigin(StrEnum):
    EXTRACTED = "extracted"
    INFERRED = "inferred"


class LiteralDatatype(StrEnum):
    STRING = "string"
    INTEGER = "integer"
    FLOAT = "float"
    BOOLEAN = "boolean"


class AnalysisStatus(StrEnum):
    SUCCESS = "success"
    PARTIAL = "partial"
    FAILED = "failed"


class AnalysisIssueCode(StrEnum):
    INCOMPLETE = "incomplete"
    INVALID_DATA = "invalid_data"
    PROCESSING_ERROR = "processing_error"
