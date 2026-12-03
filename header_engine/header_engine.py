import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import re
from schemas import ParsedEmail, EngineResult


def check_spf(auth_results_header):
    if not auth_results_header:
        return "absent"
    match = re.search(r"spf=(\w+)", auth_results_header, re.IGNORECASE)
    return match.group(1).lower() if match else "absent"


def check_dkim(auth_results_header):
    if not auth_results_header:
        return "absent"
    match = re.search(r"dkim=(\w+)", auth_results_header, re.IGNORECASE)
    return match.group(1).lower() if match else "absent"


def check_dmarc(auth_results_header):
    if not auth_results_header:
        return "absent"
    match = re.search(r"dmarc=(\w+)", auth_results_header, re.IGNORECASE)
    return match.group(1).lower() if match else "absent"


# Two-label public suffixes: when a domain ends with one of these, the
# "organisation domain" needs THREE labels instead of two, otherwise
# "foo.co.uk" and "bar.co.uk" would wrongly be treated as the same org.
# (Small, hand-maintained list for this project; not a full public-suffix
# list. See evaluation results / header_engine tests.)
TWO_LABEL_PUBLIC_SUFFIXES = (
    "co.in", "ac.in", "org.in", "gov.in", "net.in",
    "co.uk", "org.uk", "ac.uk",
    "com.au", "co.nz",
)


def organisation_domain(domain):
    """Return the 'organisation' part of a domain.

    For an ordinary domain this is the last two labels (example.com).
    For a domain ending in a known two-label public suffix, three labels
    are used (example.co.uk). Subdomains of the same organisation
    (bounce.example.com vs example.com) therefore collapse to the same
    value, so legitimate bounce subdomains are not flagged.
    """
    domain = (domain or "").lower().strip().strip(".")
    if not domain:
        return ""
    labels = domain.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LABEL_PUBLIC_SUFFIXES:
        return ".".join(labels[-3:])
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return domain


def extract_domain(email_addr):
    if not email_addr or "@" not in email_addr:
        return ""
    return email_addr.rsplit("@", 1)[-1].strip().lower()

def extract_email_address(header_value):
    if not header_value:
        return ""
    match = re.search(r"[\w\.\-]+@[\w\.\-]+", header_value)
    return match.group(0).lower() if match else ""



def analyze_headers(parsed_email: ParsedEmail) -> EngineResult:
    evidence = []
    score = 0.0

    auth_results = parsed_email.headers.get("Authentication-Results", "")

    spf = check_spf(auth_results)
    dkim = check_dkim(auth_results)
    dmarc = check_dmarc(auth_results)

    if spf not in ("pass",):
        score += 0.3
        evidence.append(f"SPF check: {spf}")

    if dkim not in ("pass",):
        score += 0.3
        evidence.append(f"DKIM check: {dkim}")

    if dmarc not in ("pass",):
        score += 0.2
        evidence.append(f"DMARC check: {dmarc}")

    from_addr = extract_email_address(parsed_email.sender)
    reply_to = extract_email_address(parsed_email.headers.get("Reply-To", ""))

    if reply_to and reply_to != from_addr:
        score += 0.2
        evidence.append(f"Reply-To ({reply_to}) differs from From ({from_addr})")

    return_path = extract_email_address(parsed_email.headers.get("Return-Path", ""))
    from_domain = extract_domain(from_addr)
    return_path_domain = extract_domain(return_path)

    # NOTE: this only collapses subdomains of the same parent domain. It does
    # NOT whitelist legitimate third-party senders (e.g. amazonses.com vs
    # example.com) -- those are still flagged. That is a documented
    # limitation of this simple rule.
    if (return_path and from_addr and return_path_domain and from_domain
            and organisation_domain(return_path_domain) != organisation_domain(from_domain)):
        score += 0.2
        evidence.append(
            f"Return-Path domain ({return_path_domain}) differs from From domain ({from_domain})"
        )

    score = min(score, 1.0)

    if score >= 0.6:
        verdict = "fail"
    elif score > 0:
        verdict = "suspicious"
    else:
        verdict = "pass"

    return EngineResult(
        engine_name="header_engine",
        score=score,
        verdict=verdict,
        evidence=evidence if evidence else ["All header checks passed"],
    )
if __name__ == "__main__":
    import sys, os
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from parser.parser import parse_email_file

    email = parse_email_file("parser/demo.eml")
    result = analyze_headers(email)

    print(result.engine_name, result.score, result.verdict)
    for e in result.evidence:
        print(" -", e)