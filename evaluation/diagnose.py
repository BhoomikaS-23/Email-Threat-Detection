import os
import sys
from pathlib import Path

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(encoding="utf-8")

from parser.parser import parse_email_file
from nlp_engine.nlp_engine import classify_email
from header_engine.header_engine import analyze_headers
from reputation_engine.reputation_engine import check_reputation

print(f"{'file':8} {'body':>6} {'nlp':>5} {'hdr':>5} {'ip':16} reputation")

for folder in ["data/raw/test/legit", "data/raw/test/phishing"]:
    for path in sorted(Path(folder).glob("*.eml")):
        e = parse_email_file(str(path))
        nlp = classify_email(e)
        hdr = analyze_headers(e)
        rep = check_reputation(e)
        note = "refused" if any("refused" in x for x in rep.evidence) else rep.verdict
        print(f"{path.name:8} {len(e.body):6} {nlp.score:5.2f} {hdr.score:5.2f} {str(e.origin_ip):16} {note}")