import ipaddress
import os
import re
import sys
from urllib.parse import urlparse

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from schemas import ParsedEmail, EngineResult
from header_engine.header_engine import organisation_domain

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
}

# link text that itself looks like a web address, e.g. "www.paypal.com"
SHOWN_URL = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/\s]|$)", re.IGNORECASE)


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def check_link(link):
    """Return a list of (points, reason) problems for one link."""
    href = link["href"]
    text = link.get("text", "")
    parsed = urlparse(href)
    host = (parsed.hostname or "").lower()
    problems = []

    if not host:
        return problems

    if is_ip(host):
        problems.append((0.6, f"link points to a raw IP address: {href[:80]}"))

    if host in SHORTENERS:
        problems.append((0.2, f"link uses a URL shortener ({host})"))

    if "xn--" in host:
        problems.append((0.5, f"link domain uses punycode, which can imitate other characters ({host})"))

    if "@" in parsed.netloc:
        problems.append((0.6, f"link has '@' before the host, hiding the real destination: {href[:80]}"))

    shown = SHOWN_URL.match(text.strip())
    if shown and organisation_domain(shown.group(1).lower()) != organisation_domain(host):
        problems.append((0.5, f"link text shows {shown.group(1).lower()} but goes to {host}"))

    return problems


def analyze_links(parsed_email: ParsedEmail) -> EngineResult:
    links = parsed_email.links

    if not links:
        return EngineResult(
            engine_name="url_engine",
            score=0.0,
            verdict="unknown",
            evidence=["No links found in the email"],
        )

    worst = 0.0
    flagged = 0
    reasons = []

    for link in links:
        try:
            problems = check_link(link)
        except ValueError:
            continue

        if problems:
            flagged += 1
            worst = max(worst, min(sum(p for p, _ in problems), 1.0))
            for _, reason in problems:
                if reason not in reasons:
                    reasons.append(reason)

    if flagged:
        evidence = [f"{flagged} of {len(links)} links look suspicious"] + reasons[:4]
    else:
        evidence = [f"Checked {len(links)} links: none look suspicious"]

    if worst >= 0.6:
        verdict = "fail"
    elif worst > 0:
        verdict = "suspicious"
    else:
        verdict = "pass"

    return EngineResult(
        engine_name="url_engine",
        score=round(worst, 2),
        verdict=verdict,
        evidence=evidence,
    )


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")

    from parser.parser import parse_email_file

    for path in ["data/raw/real.eml", "data/raw/holdout/phishing/sample-777.eml"]:
        email = parse_email_file(path)
        result = analyze_links(email)
        print(path, "->", result.verdict, result.score, f"({len(email.links)} links)")
        for e in result.evidence:
            print("  -", e)