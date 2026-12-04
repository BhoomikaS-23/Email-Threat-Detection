import os
import socket
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lookup_cache
from schemas import ParsedEmail, EngineResult

DNSBLS = ["zen.spamhaus.org", "bl.spamcop.net"]


def reverse_ip(ip):
    return ".".join(reversed(ip.split(".")))


def _query(ip, zone):
    """Raw lookup. True = listed, False = not listed, None = refused."""
    query = f"{reverse_ip(ip)}.{zone}"

    try:
        answer = socket.gethostbyname(query)
    except socket.gaierror:
        return False

    # Spamhaus answers 127.255.255.x when it refuses the query
    if answer.startswith("127.255.255."):
        return None

    return True


_zone_ok = {}


def zone_working(zone):
    """A blocklist is usable only if its test address 127.0.0.2 comes back listed."""
    if zone not in _zone_ok:
        _zone_ok[zone] = _query("127.0.0.2", zone) is True
    return _zone_ok[zone]


def check_dnsbl(ip, zone):
    key = f"dnsbl:{zone}:{ip}"
    cached = lookup_cache.get(key)
    if cached is not None:
        return cached

    if not zone_working(zone):
        return None  # a "not listed" answer can't be trusted

    result = _query(ip, zone)
    if result is not None:
        lookup_cache.put(key, result)
    return result


def check_reputation(parsed_email: ParsedEmail) -> EngineResult:
    ip = parsed_email.origin_ip

    if not ip or ":" in ip:
        return EngineResult(
            engine_name="reputation_engine",
            score=0.0,
            verdict="unknown",
            evidence=["No IPv4 origin IP available for reputation check"],
        )

    score = 0.0
    evidence = []
    answered = 0

    for zone in DNSBLS:
        listed = check_dnsbl(ip, zone)

        if listed is None:
            evidence.append(f"{zone}: no usable answer (blocked, refused or offline)")
            continue

        answered += 1
        if listed:
            score += 0.5
            evidence.append(f"{ip} is listed on {zone}")

    if answered == 0:
        return EngineResult(
            engine_name="reputation_engine",
            score=0.0,
            verdict="unknown",
            evidence=evidence,
        )

    score = min(score, 1.0)

    if score >= 0.5:
        verdict = "fail"
    else:
        verdict = "pass"
        evidence.append(f"{ip} not found on {answered} checked blocklist(s)")

    return EngineResult(
        engine_name="reputation_engine",
        score=score,
        verdict=verdict,
        evidence=evidence,
    )


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")

    from parser.parser import parse_email_file

    email = parse_email_file("data/raw/real.eml")
    result = check_reputation(email)

    print(result.engine_name, result.score, result.verdict)
    for e in result.evidence:
        print(" -", e)