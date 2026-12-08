import re


HASH_PATTERN = re.compile(
    r"\b(?:[a-fA-F0-9]{64}|"
    r"[a-fA-F0-9]{40}|"
    r"[a-fA-F0-9]{32})\b"
)

DOMAIN_PATTERN = re.compile(
    r"^(?:[a-zA-Z0-9-]+\.)+"
    r"[a-zA-Z]{2,63}$"
)


def extract_iocs(events):

    ips = set()
    hashes = set()
    domains = set()
    users = set()
    processes = set()

    for event in events:

        if event.source_ip:
            ips.add(event.source_ip)

        if event.username:
            users.add(event.username)

        if event.process_name:
            processes.add(event.process_name)

        hashes.update(
            value.lower()
            for value in HASH_PATTERN.findall(
                event.raw_message
            )
        )

        for key in ("domain", "hostname"):

            value = event.attributes.get(key)

            if value and DOMAIN_PATTERN.fullmatch(value):
                domains.add(value.lower())

    return {
        "ip_addresses": sorted(ips),
        "file_hashes": sorted(hashes),
        "domains": sorted(domains),
        "user_accounts": sorted(users),
        "processes": sorted(processes)
    }