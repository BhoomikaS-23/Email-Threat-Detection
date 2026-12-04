import hashlib
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from header_engine.header_engine import check_spf, check_dkim, check_dmarc

_FROM = re.compile(r"\bfrom\s+(\S+)", re.IGNORECASE)
_BY = re.compile(r"\bby\s+(\S+)", re.IGNORECASE)
_IP = re.compile(r"\[(?:IPv6:)?((?=[0-9A-Fa-f:.]*[.:])[0-9A-Fa-f:.]+)\]")


def file_sha256(raw_bytes):
    return hashlib.sha256(raw_bytes).hexdigest()


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def auth_summary(headers):
    auth = headers.get("Authentication-Results", "")
    return {
        "SPF": check_spf(auth),
        "DKIM": check_dkim(auth),
        "DMARC": check_dmarc(auth),
    }


def received_hops(received_lines, origin_ip=None):
    """Oldest hop first, so hop 1 is the one closest to the sender."""
    hops = []

    for number, line in enumerate(reversed(received_lines), start=1):
        text = " ".join(str(line).split())

        from_match = _FROM.search(text)
        by_match = _BY.search(text)
        ip_match = _IP.search(text)

        when = text.rsplit(";", 1)[-1].strip() if ";" in text else ""
        try:
            when = parsedate_to_datetime(when).strftime("%Y-%m-%d %H:%M:%S %z")
        except (TypeError, ValueError):
            pass

        ip = ip_match.group(1) if ip_match else ""
        hops.append({
            "Hop": number,
            "From": from_match.group(1) if from_match else "-",
            "By": by_match.group(1) if by_match else "-",
            "IP": ip,
            "Time": when,
            "Origin": "<- estimated origin" if ip and ip == origin_ip else "",
        })

    return hops