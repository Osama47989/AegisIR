from aegisir.intelligence.offline import OfflineIntelligence
from aegisir.intelligence.cache import IntelligenceCache
from aegisir.intelligence.virustotal import VirusTotalClient


class IntelligenceEngine:

    def __init__(self, online_enabled=False):

        self.offline = OfflineIntelligence()
        self.cache = IntelligenceCache()
        self.virustotal = VirusTotalClient()
        self.online_enabled = online_enabled

    def enrich_indicator(
        self,
        indicator,
        indicator_type
    ):

        key = (indicator_type, indicator)

        cached = self.cache.get(key)

        if cached is not None:
            return cached

        result = self.offline.lookup(indicator)

        if (
            result["reputation"] == "UNKNOWN"
            and self.online_enabled
        ):

            online_result = self.virustotal.lookup(
                indicator,
                indicator_type
            )

            if online_result is not None:
                result = online_result

        self.cache.set(key, result)

        return result

    def enrich_indicators(self, indicators):

        results = []

        categories = {
            "ip_addresses": "ip",
            "domains": "domain",
            "file_hashes": "hash"
        }

        for category, indicator_type in categories.items():

            for indicator in indicators.get(category, []):

                results.append(
                    self.enrich_indicator(
                        indicator,
                        indicator_type
                    )
                )

        return results