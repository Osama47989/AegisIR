import json

from pathlib import Path


class OfflineIntelligence:

    def __init__(
        self,
        feed_path="samples/threat_intelligence.json"
    ):

        self.feed = json.loads(
            Path(feed_path).read_text(
                encoding="utf-8"
            )
        )

    def lookup(self, indicator):

        result = self.feed.get(
            indicator.lower()
        )

        if result:

            return {
                "indicator": indicator,
                **result
            }

        return {
            "indicator": indicator,
            "reputation": "UNKNOWN",
            "risk_score": None,
            "tags": [],
            "source": "Offline Intelligence"
        }