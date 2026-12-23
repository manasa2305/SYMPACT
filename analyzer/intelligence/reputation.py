import logging
from datetime import datetime, timezone
from typing import Optional

from analyzer.intelligence.cache import IntelCache
from analyzer.intelligence.known_threats import KnownThreatProvider
from analyzer.intelligence.normalizer import normalize_results
from analyzer.intelligence.provider import IntelProvider, IntelResult

log = logging.getLogger(__name__)


class DeviceReputation:
    def __init__(
        self,
        providers: Optional[list[IntelProvider]] = None,
        cache: Optional[IntelCache] = None,
    ):
        self.providers = providers if providers is not None else [KnownThreatProvider()]
        self.cache = cache

    def _cache_key(self, vendor_id: str, product_id: str) -> str:
        return f"reputation:{vendor_id.lower()}:{product_id.lower()}"

    def lookup(self, vendor_id: str, product_id: str) -> dict:
        vid = vendor_id.lower().strip()
        pid = product_id.lower().strip()

        if self.cache:
            cached = self.cache.get(self._cache_key(vid, pid))
            if cached is not None:
                return cached

        results: list[IntelResult] = []
        for provider in self.providers:
            try:
                if not provider.is_available():
                    continue
                result = provider.lookup_device(vid, pid)
                if result is not None:
                    results.append(result)
            except Exception:
                log.debug("Provider %s failed for %s:%s",
                          provider.name, vid, pid, exc_info=True)

        if not results and not any(p.is_available() for p in self.providers):
            merged = normalize_results([])
            merged["indicators"] = ["No intelligence sources available"]
        else:
            merged = normalize_results(results)

        lookup_result = {
            "vendor_id": vid,
            "product_id": pid,
            "is_flagged": merged["is_flagged"],
            "max_confidence": merged["max_confidence"],
            "sources": results,
            "summary_indicators": merged["indicators"],
            "summary_advisories": merged["advisories"],
            "lookup_time": datetime.now(timezone.utc).isoformat(),
        }

        if self.cache:
            serializable = dict(lookup_result)
            serializable["sources"] = [
                {
                    "source": r.source,
                    "confidence": r.confidence,
                    "is_known_malicious": r.is_known_malicious,
                    "indicators": r.indicators,
                    "advisories": r.advisories,
                    "reputation_score": r.reputation_score,
                    "last_updated": r.last_updated,
                }
                for r in results
            ]
            self.cache.set(self._cache_key(vid, pid), serializable)

        return lookup_result
