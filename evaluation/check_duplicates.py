import os
import sys
from pathlib import Path

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from parser.parser import parse_email_file


def key(path):
    e = parse_email_file(str(path))
    return (e.headers.get("Message-ID") or e.subject).strip()


seen = {}
for folder in ["data/raw/test/legit", "data/raw/test/phishing", "data/raw/test/promo_spam"]:
    for p in Path(folder).glob("*.eml"):
        seen[key(p)] = f"{folder}/{p.name}"

for p in Path("data/raw/holdout").rglob("*.eml"):
    k = key(p)
    if k in seen:
        print("DUPLICATE:", p.name, "==", seen[k])

print("check finished")