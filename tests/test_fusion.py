import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fusion.fusion import risk_level


class TestRiskLevel(unittest.TestCase):
    def test_boundaries(self):
        self.assertEqual(risk_level(0.1999), "LOW")
        self.assertEqual(risk_level(0.20), "SUSPICIOUS")
        self.assertEqual(risk_level(0.4499), "SUSPICIOUS")
        self.assertEqual(risk_level(0.45), "HIGH")

    def test_low_range(self):
        self.assertEqual(risk_level(0.0), "LOW")
        self.assertEqual(risk_level(0.19), "LOW")

    def test_suspicious_range(self):
        self.assertEqual(risk_level(0.30), "SUSPICIOUS")
        self.assertEqual(risk_level(0.44), "SUSPICIOUS")

    def test_high_range(self):
        self.assertEqual(risk_level(0.50), "HIGH")
        self.assertEqual(risk_level(1.0), "HIGH")


if __name__ == "__main__":
    unittest.main()

