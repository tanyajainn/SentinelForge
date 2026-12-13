import unittest
from evaluation.benchmark import evaluate

class BenchmarkTests(unittest.TestCase):
    def test_sample_accounting(self):
        result = evaluate()
        total = sum(result[k] for k in (
            "true_positives", "false_positives",
            "true_negatives", "false_negatives"
        ))
        self.assertEqual(total, result["samples"])

    def test_metric_bounds(self):
        result = evaluate()
        for key in ("accuracy", "precision", "recall", "f1",
                    "false_positive_rate"):
            self.assertGreaterEqual(result[key], 0)
            self.assertLessEqual(result[key], 1)

    def test_known_limitations_reported(self):
        result = evaluate()
        self.assertGreaterEqual(result["false_negatives"], 0)
        self.assertGreater(result["false_positives"], 0)
