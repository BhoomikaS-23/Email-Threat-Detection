import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.evaluate import (
    compute_metrics,
    label_for_folder,
    discover_folders,
    threshold_sweep,
)


class TestEvaluateHelpers(unittest.TestCase):
    def test_label_for_folder(self):
        self.assertEqual(label_for_folder("legit"), 0)
        self.assertEqual(label_for_folder("Legitimate"), 0)
        self.assertEqual(label_for_folder("phishing"), 1)
        self.assertEqual(label_for_folder("promo_spam"), 1)

    def test_compute_metrics_perfect(self):
        rows = [
            {"true_label": 0, "risk_score": 0.1},
            {"true_label": 1, "risk_score": 0.9},
        ]
        m = compute_metrics(rows, 0.3)
        self.assertEqual(m["tp"], 1)
        self.assertEqual(m["tn"], 1)
        self.assertEqual(m["fp"], 0)
        self.assertEqual(m["fn"], 0)
        self.assertEqual(m["accuracy"], 1.0)
        self.assertEqual(m["precision"], 1.0)
        self.assertEqual(m["recall"], 1.0)

    def test_compute_metrics_mixed(self):
        rows = [
            {"true_label": 0, "risk_score": 0.5},
            {"true_label": 1, "risk_score": 0.1},
            {"true_label": 0, "risk_score": 0.1},
            {"true_label": 1, "risk_score": 0.9},
        ]
        m = compute_metrics(rows, 0.3)
        self.assertEqual((m["tp"], m["tn"], m["fp"], m["fn"]), (1, 1, 1, 1))
        self.assertAlmostEqual(m["accuracy"], 0.5)
        self.assertAlmostEqual(m["precision"], 0.5)
        self.assertAlmostEqual(m["recall"], 0.5)

    def test_compute_metrics_empty(self):
        m = compute_metrics([], 0.3)
        self.assertEqual(m["total"], 0)
        self.assertEqual(m["accuracy"], 0.0)

    def test_discover_folders(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "legit").mkdir()
            (root / "phishing").mkdir()
            folders = discover_folders(str(root))
            names = [f[0].name for f in folders]
            self.assertEqual(names, ["legit", "phishing"])
            labels = [f[1] for f in folders]
            self.assertEqual(labels, [0, 1])

    def test_discover_missing(self):
        self.assertEqual(discover_folders("/no/such/path"), [])

    def test_threshold_sweep(self):
        rows = [
            {"true_label": 0, "risk_score": 0.1},
            {"true_label": 0, "risk_score": 0.4},
            {"true_label": 1, "risk_score": 0.2},
            {"true_label": 1, "risk_score": 0.8},
        ]
        sweep = threshold_sweep(rows)
        self.assertEqual(len(sweep), 11)
        self.assertEqual(sweep[0]["threshold"], 0.1)
        self.assertEqual(sweep[-1]["threshold"], 0.6)
        ts = [m["threshold"] for m in sweep]
        self.assertEqual(ts, sorted(ts))
        for m in sweep:
            for k in ("accuracy", "precision", "recall", "f1", "tp", "tn", "fp", "fn"):
                self.assertIn(k, m)


if __name__ == "__main__":
    unittest.main()
