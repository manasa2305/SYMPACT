from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class IntelResult:
    source: str
    confidence: float
    is_known_malicious: bool = False
    indicators: list[str] = field(default_factory=list)
    advisories: list[str] = field(default_factory=list)
    reputation_score: Optional[float] = None
    last_updated: Optional[str] = None
    raw_data: Optional[dict] = None


class IntelProvider(ABC):
    name: str = "base"

    @abstractmethod
    def lookup_device(self, vendor_id: str, product_id: str) -> Optional[IntelResult]:
        pass

    @abstractmethod
    def is_available(self) -> bool:
        pass
