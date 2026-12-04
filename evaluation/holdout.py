import os
import sys
import time
from pathlib import Path

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(encoding="utf-8")

from parser.parser import parse_email_file
from fusion.fusion import analyze_email

FOLDERS = {"data/raw/holdout/legit": 0, "data/raw/holdout/phishing": 1}
LEVELS = ["LOW", "SUSPICIOUS", "HIGH"]

counts = {0: dict.fromkeys(LEVELS, 0), 1: dict.fromkeys(LEVELS, 0)}

for folder, label in FOLDERS.items():
    for path in sorted(Path(folder).glob("*.eml")):
        try:
            report = analyze_email(parse_email_file(str(path)))
        except Exception as e:
            print("Skipped", path.name, "-", e)
            continue
        counts[label][report["risk_level"]] += 1
        print(f"{path.name[:40]:40} label={label} {report['risk_level']} {report['risk_score']}")
        time.sleep(1.5)  # stay under the geolocation API rate limit

n_legit = sum(counts[0].values())
n_phish = sum(counts[1].values())
if not (n_legit and n_phish):
    sys.exit("Need emails in both holdout folders.")

print("\nLevel        legit  phishing")
for lv in LEVELS:
    print(f"{lv:12} {counts[0][lv]:5} {counts[1][lv]:9}")

for name, flagged in [
    ("Review queue (SUSPICIOUS + HIGH)", ["SUSPICIOUS", "HIGH"]),
    ("Likely phishing (HIGH only)", ["HIGH"]),
]:
    tp = sum(counts[1][lv] for lv in flagged)
    fp = sum(counts[0][lv] for lv in flagged)
    precision = tp / (tp + fp) if (tp + fp) else 0
    print(f"\n{name}")
    print(f"  recall {tp / n_phish:.2f}  precision {precision:.2f}  legit flagged {fp}/{n_legit}")