import os
import requests

from dotenv import load_dotenv
from urllib.parse import quote
from ipaddress import ip_address


load_dotenv()


class VirusTotalClient:

    BASE_URL = "https://www.virustotal.com/api/v3"

    def __init__(self):

        self.api_key = os.getenv(
            "VIRUSTOTAL_API_KEY"
        )

    def lookup(self, indicator, indicator_type):

        if not self.api_key:
            return None

        if indicator_type == "ip":

            try:
                if not ip_address(indicator).is_global:
                    return None
            except ValueError:
                return None

        endpoints = {
            "ip": "ip_addresses",
            "domain": "domains",
            "hash": "files"
        }

        endpoint = endpoints.get(indicator_type)

        if not endpoint:
            return None

        encoded = quote(indicator, safe="")

        url = (
            f"{self.BASE_URL}/"
            f"{endpoint}/{encoded}"
        )

        try:

            response = requests.get(
                url,
                headers={
                    "x-apikey": self.api_key
                },
                timeout=15,
                allow_redirects=False
            )

            if response.status_code != 200:
                return None

            attributes = response.json()[
                "data"
            ]["attributes"]

            stats = attributes.get(
                "last_analysis_stats", {}
            )

            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            harmless = stats.get("harmless", 0)

            if malicious > 0:
                reputation = "MALICIOUS"

            elif suspicious > 0:
                reputation = "SUSPICIOUS"

            elif harmless > 0:
                reputation = "NO_THREAT_REPORTED"

            else:
                reputation = "UNKNOWN"

            total = malicious + suspicious + harmless

            risk_score = (
                round(
                    100 * (
                        malicious + 0.5 * suspicious
                    ) / total
                )
                if total else None
            )

            return {
                "indicator": indicator,
                "type": indicator_type,
                "reputation": reputation,
                "risk_score": risk_score,
                "malicious_detections": malicious,
                "suspicious_detections": suspicious,
                "source": "VirusTotal"
            }

        except (
            requests.RequestException,
            ValueError,
            KeyError,
            TypeError
        ):

            return None