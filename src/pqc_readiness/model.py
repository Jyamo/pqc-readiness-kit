"""What a detector reports."""

from dataclasses import dataclass

SIGNATURE = "signature"
KEY_ESTABLISHMENT = "key-establishment"
ENCRYPTION = "encryption"
HASH = "hash"
UNKNOWN = "unknown"


@dataclass(frozen=True)
class Finding:
    """One algorithm at one place, or one place where the algorithm is not known."""

    file: str
    line: int | None
    kind: str
    algorithm: str | None  # None: something is here, but the scanner cannot say what
    use: str = UNKNOWN
    confidence: str = "high"
    detail: str = ""

    @property
    def status(self) -> str:
        return "found" if self.algorithm else "partial"
