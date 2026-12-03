# tests/evaluate.py
"""
Evaluation harness for the Email Threat Detection pipeline.

Runs the FULL pipeline (parser -> 4 engines -> fusion) on every .eml file
found in subfolders of a data directory. Subfolder names decide the ground
truth: folders named legit/legitimate/ham/benign/safe are treated as
legitimate (label 0); every other folder is treated as malicious (label 1),
so phishing/ and promo_spam/ are both counted as the positive class.

Privacy: this script never sends email bodies or attachments anywhere. The
pipeline itself only ever sends the origin IP / sender domain to the
geolocation and DNSBL lookups, exactly like the dashboard.

Usage (from repo root):
    python tests/evaluate.py
    python tests/evaluate.py --data data/raw/test --threshold 0.3
    python tests/evaluate.py --limit 5          # quick smoke run
"""
import argparse
import csv
import os
import sys
import time
from pathlib import Path

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(encoding="utf-8")

from parser.parser import parse_email_file
from fusion.fusion import analyze_email

# Folder names that count as the negative (legitimate) class.
LEGIT_NAMES = {"legit", "legitimate", "ham", "benign", "safe"}


def label_for_folder(name):
    """Map a subfolder name to a ground-truth label (0 legit, 1 malicious)."""
    return 0 if name.lower() in LEGIT_NAMES else 1


def discover_folders(data_dir):
    """Return a list of (Path, label) pairs, one per subfolder."""
    root = Path(data_dir)
    if not root.is_dir():
        return []
    subdirs = sorted(p for p in root.iterdir() if p.is_dir())
    return [(d, label_for_folder(d.name)) for d in subdirs]


def compute_metrics(rows, threshold):
    flagged = lambda r: r["risk_level"] in ("MEDIUM", "HIGH")

    tp = sum(1 for r in rows if r["label"] == 1 and flagged(r))
    fn = sum(1 for r in rows if r["label"] == 1 and not flagged(r))
    fp = sum(1 for r in rows if r["label"] == 0 and flagged(r))
    tn = sum(1 for r in rows if r["label"] == 0 and not flagged(r))
    total = tp + tn + fp + fn
    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    return {
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "total": total, "accuracy": accuracy, "precision": precision,
        "recall": recall, "f1": f1,
    }



def threshold_sweep(rows, thresholds=None):
    """Compute metrics for a range of thresholds without re-running engines."""
    if thresholds is None:
        thresholds = [i / 100 for i in range(10, 61, 5)]

    results = []
    for t in thresholds:
        m = compute_metrics(rows, t)
        m = dict(m)
        m["threshold"] = round(t, 2)
        results.append(m)
    return results

def run_evaluation(data_dir, threshold, out_path, sleep_seconds, limit):
    folders = discover_folders(data_dir)

    if not folders:
        raise SystemExit(f"No subfolders found under {data_dir}")

    print("Folders:")
    for folder, label in folders:
        n = len(list(folder.glob("*.eml")))
        print(f"  {folder}  label={label}  ({n} .eml files)")

    rows = []
    skipped = []

    for folder, label in folders:
        files = sorted(folder.glob("*.eml"))
        if limit and limit > 0:
            files = files[:limit]

        for path in files:
            try:
                report = analyze_email(parse_email_file(str(path)))
            except Exception as exc:  # keep going on a single bad email
                skipped.append((path, str(exc)))
                print(f"Skipped {path.name} - {exc}")
                continue

            # Flatten engine evidence into one traceable string per email.
            evidence_chunks = []
            for r in report["engine_results"]:
                evidence_chunks.append(
                    f"[{r.engine_name}] " + " | ".join(r.evidence)
                )
            evidence = " ; ".join(evidence_chunks)

            row = {
                "file": path.name,
                "folder": folder.name,
                "true_label": label,
                "risk_score": report["risk_score"],
                "risk_level": report["risk_level"],
                "predicted": 1 if report["risk_score"] >= threshold else 0,
                "evidence": evidence,
            }
            for r in report["engine_results"]:
                row[r.engine_name] = r.verdict
            rows.append(row)

            print(f"{path.name[:40]:40} true={label} -> {report['risk_level']} {report['risk_score']}")

            if sleep_seconds and sleep_seconds > 0:
                time.sleep(sleep_seconds)

    if not rows:
        raise SystemExit("No emails were processed. Check the folder paths above.")

    metrics = compute_metrics(rows, threshold)
    misclassified = [r for r in rows if r["true_label"] != r["predicted"]]

    # ---- Print summary -----------------------------------------------------
    print(f"\nEmails tested: {metrics['total']}   (threshold {threshold})")
    print(f"TP={metrics['tp']}  TN={metrics['tn']}  FP={metrics['fp']}  FN={metrics['fn']}")
    print(f"Accuracy : {metrics['accuracy']:.3f}")
    print(f"Precision: {metrics['precision']:.3f}")
    print(f"Recall   : {metrics['recall']:.3f}")
    print(f"F1-score : {metrics['f1']:.3f}")
    print(f"Confusion matrix [[TN, FP], [FN, TP]]: [[{metrics['tn']}, {metrics['fp']}], [{metrics['fn']}, {metrics['tp']}]]")

    print("\nPer-engine: emails flagged (suspicious or fail)")
    engines = ["nlp_engine", "header_engine", "geo_engine", "reputation_engine"]
    n_spam = sum(1 for r in rows if r["true_label"] == 1)
    n_legit = sum(1 for r in rows if r["true_label"] == 0)
    for eng in engines:
        flagged = ("suspicious", "fail")
        s = sum(1 for r in rows if r["true_label"] == 1 and r.get(eng) in flagged)
        l = sum(1 for r in rows if r["true_label"] == 0 and r.get(eng) in flagged)
        print(f"{eng:18} spam {s}/{n_spam}   legit {l}/{n_legit}")

    print("\nPer-level breakdown (by folder):")
    levels = ["LOW", "SUSPICIOUS", "HIGH"]
    folders = ["legit", "phishing", "promo_spam"]
    n_legit_total = sum(1 for r in rows if r["folder"] == "legit")
    print(f"{'level':>12} {'legit':>7} {'phishing':>10} {'promo_spam':>12} {'%legit':>8}")
    for lvl in levels:
        counts = {f: sum(1 for r in rows if r["risk_level"] == lvl and r["folder"] == f) for f in folders}
        pct = (counts["legit"] / n_legit_total * 100) if n_legit_total else 0.0
        print(f"{lvl:>12} {counts['legit']:>7} {counts['phishing']:>10} {counts['promo_spam']:>12} {pct:>7.1f}%")


    print(f"\nMisclassified: {len(misclassified)}")
    for r in misclassified:
        print(f"- {r['file']} (folder {r['folder']}): true={r['true_label']} "
              f"predicted={r['predicted']} score={r['risk_score']} level={r['risk_level']}")
        for chunk in r["evidence"].split(" ; "):
            print(f"    {chunk}")

    # ---- Threshold sweep (reuses cached scores; no new network calls) -------
    sweep = threshold_sweep(rows)
    print("\nThreshold sweep (scores already computed; no new network calls):")
    print(f"{'threshold':>10} {'accuracy':>9} {'precision':>10} {'recall':>8} {'f1':>8}")
    for m in sweep:
        print(f"{m['threshold']:>10.2f} {m['accuracy']:>9.3f} {m['precision']:>10.3f} {m['recall']:>8.3f} {m['f1']:>8.3f}")

    best_f1 = max(sweep, key=lambda m: (m["f1"], m["recall"]))
    candidates = [m for m in sweep if m["precision"] >= 0.75]
    best_recall_prec = max(candidates, key=lambda m: (m["recall"], m["precision"])) if candidates else None

    print(f"\nBest F1: threshold {best_f1['threshold']:.2f} "
          f"(F1={best_f1['f1']:.3f}, P={best_f1['precision']:.3f}, R={best_f1['recall']:.3f})")
    if best_recall_prec:
        print(f"Best recall with precision>=0.75: threshold {best_recall_prec['threshold']:.2f} "
              f"(R={best_recall_prec['recall']:.3f}, P={best_recall_prec['precision']:.3f}, "
              f"F1={best_recall_prec['f1']:.3f})")
    else:
        print("No threshold in sweep reached precision >= 0.75.")


    if skipped:
        print(f"\nSkipped {len(skipped)} file(s) due to errors.")

    # ---- Save CSV ---------------------------------------------------------
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ["file", "folder", "true_label", "risk_score", "risk_level",
                  "predicted"] + engines + ["evidence"]
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    print(f"\nSaved {len(rows)} rows to {out_path}")


def main():
    ap = argparse.ArgumentParser(description="Evaluate the email threat pipeline.")
    ap.add_argument("--data", default="data/raw/test", help="root folder with subfolders")
    ap.add_argument("--threshold", type=float, default=0.3,
                    help="risk score at/above which an email is flagged")
    ap.add_argument("--out", default="evaluation/results.csv", help="output CSV path")
    ap.add_argument("--sleep", type=float, default=1.4,
                    help="seconds to sleep between emails (rate-limit safety)")
    ap.add_argument("--limit", type=int, default=0,
                    help="process only first N emails per folder (0 = all)")
    args = ap.parse_args()

    run_evaluation(args.data, args.threshold, args.out, args.sleep, args.limit)


if __name__ == "__main__":
    main()

