"""Offline, deterministic reproduction of the README's 300-event synthetic corpus.

All events are synthetic strings; nothing is executed, read or sent anywhere.
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from security.sigma_engine import SigmaEngine, evaluate_corpus, load_sigma_rules_from_dir  # noqa: E402

SIGMA_DIR = os.path.join(ROOT, "rules", "sigma")


def build_corpus():
    corpus = []
    for i in range(50):  # positives: untrusted /tmp binaries
        corpus.append(({"type": "telemetry", "action": "process_exec", "phase": "pre",
                        "details": {"binary_path": f"/tmp/dropper_{i}"}}, True))
    for i in range(50):  # labeled positive, but no rule covers it today (known gap)
        corpus.append(({"type": "telemetry", "action": "file_read", "phase": "pre",
                        "details": {"path": f"/etc/shadow_{i}"}}, True))
    for i in range(200):  # negatives: benign tools
        corpus.append(({"type": "telemetry", "action": "process_exec", "phase": "pre",
                        "details": {"binary_path": f"/usr/bin/tool_{i}"}}, False))
    return corpus


class TestCorpusRepro(unittest.TestCase):
    def setUp(self):
        rules, errors = load_sigma_rules_from_dir(SIGMA_DIR)
        self.assertEqual(len(rules), 12)
        self.assertFalse(errors)
        self.engine = SigmaEngine(rules)

    def test_readme_corpus_counts_reproduce(self):
        m = evaluate_corpus(self.engine, build_corpus())
        self.assertEqual((m["total_events"], m["tp"], m["fp"], m["fn"], m["tn"]), (300, 50, 0, 50, 200))
        self.assertEqual(m["precision"], 1.0)
        self.assertEqual(m["recall"], 0.5)

    def test_negative_benign_exec_never_fires(self):
        for ev, _ in build_corpus()[100:]:
            self.assertEqual(self.engine.evaluate_event(ev), [])

    def test_positive_dropper_fires(self):
        ev = build_corpus()[0][0]
        self.assertTrue(self.engine.evaluate_event(ev))

    def test_known_gap_shadow_read_not_detected(self):
        # Pins documented FN=50 so closing the gap is a deliberate, visible change.
        ev = build_corpus()[50][0]
        self.assertEqual(self.engine.evaluate_event(ev), [])


if __name__ == "__main__":
    unittest.main()
