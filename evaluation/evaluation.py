import csv
import os
import sys
import time
from pathlib import Path

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(encoding="utf-8")

from parser.parser import parse_email_file
from fusion.fusion import analyze_email

FOLDERS = {
    "data/raw/test/legit": 0,
    "data/raw/test/phishing": 1,
}
for folder in FOLDERS:
    p = Path(folder)
    print(folder, "| exists:", p.exists(), "| .eml files:", len(list(p.glob("*.eml"))))
THRESHOLD = 0.3  # risk score at or above this counts as flagged (MEDIUM or HIGH)

rows = []

for folder, label in FOLDERS.items():
    for path in sorted(Path(folder).glob("*.eml")):
        try:
            report = analyze_email(parse_email_file(str(path)))
        except Exception as e:
            print("Skipped", path.name, "-", e)
            continue

        row = {
            "file": path.name,
            "label": label,
            "risk_score": report["risk_score"],
            "risk_level": report["risk_level"],
        }
        for r in report["engine_results"]:
            row[r.engine_name] = r.verdict
        rows.append(row)

        print(f"{path.name[:40]:40} label={label} -> {report['risk_level']} {report['risk_score']}")
        time.sleep(1.5)  # stay under the free geolocation API rate limit
if not rows:
    sys.exit("No emails were processed. Check the folder paths above.")

tp = sum(1 for r in rows if r["label"] == 1 and r["risk_score"] >= THRESHOLD)
fn = sum(1 for r in rows if r["label"] == 1 and r["risk_score"] < THRESHOLD)
fp = sum(1 for r in rows if r["label"] == 0 and r["risk_score"] >= THRESHOLD)
tn = sum(1 for r in rows if r["label"] == 0 and r["risk_score"] < THRESHOLD)

total = tp + fn + fp + tn
precision = tp / (tp + fp) if (tp + fp) else 0
recall = tp / (tp + fn) if (tp + fn) else 0
f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0

print(f"\nEmails tested: {total}   (threshold {THRESHOLD})")
print(f"Accuracy : {(tp + tn) / total:.3f}")
print(f"Precision: {precision:.3f}")
print(f"Recall   : {recall:.3f}")
print(f"F1-score : {f1:.3f}")
print(f"Confusion [[TN, FP], [FN, TP]]: [[{tn}, {fp}], [{fn}, {tp}]]")

print("\nPer-engine: emails flagged (suspicious or fail)")
engines = ["nlp_engine", "header_engine", "geo_engine", "reputation_engine"]
n_spam = sum(1 for r in rows if r["label"] == 1)
n_legit = sum(1 for r in rows if r["label"] == 0)
for eng in engines:
    flagged = ("suspicious", "fail")
    s = sum(1 for r in rows if r["label"] == 1 and r.get(eng) in flagged)
    l = sum(1 for r in rows if r["label"] == 0 and r.get(eng) in flagged)
    print(f"{eng:18} spam {s}/{n_spam}   legit {l}/{n_legit}")

os.makedirs("evaluation", exist_ok=True)
with open("evaluation/results.csv", "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=rows[0].keys())
    writer.writeheader()
    writer.writerows(rows)
print("\nSaved evaluation/results.csv")