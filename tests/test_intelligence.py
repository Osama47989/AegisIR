from aegisir.intelligence.cache import IntelligenceCache
from aegisir.intelligence.enrichment import IntelligenceEngine
from aegisir.intelligence.offline import OfflineIntelligence
from aegisir.intelligence.virustotal import VirusTotalClient


def test_known_malicious_indicator():

    engine = OfflineIntelligence()
    result = engine.lookup("192.0.2.105")

    assert result["reputation"] == "MALICIOUS"
    assert result["risk_score"] == 90


def test_suspicious_indicator():

    engine = OfflineIntelligence()
    result = engine.lookup("198.51.100.20")

    assert result["reputation"] == "SUSPICIOUS"


def test_unknown_indicator():

    engine = OfflineIntelligence()
    result = engine.lookup("203.0.113.99")

    assert result["reputation"] == "UNKNOWN"
    assert result["risk_score"] is None


def test_domain_lookup():

    engine = OfflineIntelligence()
    result = engine.lookup("malicious.example")

    assert result["reputation"] == "MALICIOUS"


def test_cache_storage():

    cache = IntelligenceCache()
    cache.set("test", {"risk": 90})

    assert cache.get("test") == {"risk": 90}


def test_cache_missing():

    cache = IntelligenceCache()

    assert cache.get("missing") is None


def test_cache_expiration():

    cache = IntelligenceCache(ttl_seconds=0)
    cache.set("test", {"risk": 90})

    assert cache.get("test") is None


def test_intelligence_enrichment():

    engine = IntelligenceEngine()

    results = engine.enrich_indicators({
        "ip_addresses": ["192.0.2.105"],
        "domains": [],
        "file_hashes": []
    })

    assert len(results) == 1
    assert results[0]["risk_score"] == 90


def test_empty_indicators():

    engine = IntelligenceEngine()

    assert engine.enrich_indicators({}) == []


def test_private_ip_not_submitted():

    client = VirusTotalClient()
    client.api_key = "test-key"

    assert client.lookup("192.168.1.10", "ip") is None


def test_online_disabled(monkeypatch):

    engine = IntelligenceEngine(
        online_enabled=False
    )

    def blocked_lookup(*args):
        raise AssertionError("Unexpected API request")

    monkeypatch.setattr(
        engine.virustotal,
        "lookup",
        blocked_lookup
    )

    result = engine.enrich_indicator(
        "203.0.113.99",
        "ip"
    )

    assert result["reputation"] == "UNKNOWN"