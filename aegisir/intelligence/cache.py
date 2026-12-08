import time


class IntelligenceCache:

    def __init__(self, ttl_seconds=3600):

        self.ttl_seconds = ttl_seconds
        self.cache = {}

    def get(self, key):

        entry = self.cache.get(key)

        if entry is None:
            return None

        if time.monotonic() >= entry["expires"]:

            del self.cache[key]
            return None

        return entry["value"]

    def set(self, key, value):

        self.cache[key] = {
            "value": value,
            "expires": (
                time.monotonic()
                + self.ttl_seconds
            )
        }