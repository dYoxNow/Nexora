"""Audit the published P62 evidence without access to operator projects or captures."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import unittest

from benchmarks import tables
from release import TESTS, event, read, summarize, verify_actions

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "validation" / "results"


class PublicResults(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gui = read(RESULTS / "receipts.json")
        cls.data = read(RESULTS / "validation.json")
        cls.series = read(RESULTS / "performance.json")
        cls.binary = cls.gui["binary_sha256"]

    def test_build(self):
        self.assertRegex(self.binary, r"^[0-9a-f]{64}$")
        self.assertEqual(self.data["binary_sha256"], self.binary)
        self.assertEqual(read(RESULTS / "sdk.json")["exe"].lower(), self.binary)
        for key in ("dx12", "igpu"):
            info = self.series["config"]["binaries"][key]
            self.assertEqual(info, {"sha256": self.binary, "bytes": self.data["image"]["bytes"]})
        self.assertEqual(self.data["image"]["renderer"], "dx12")

    def test_scenario_sources(self):
        seen = set()
        all_runs = []
        for name, suite in self.gui["suites"].items():
            self.assertEqual(suite["totals"], summarize(suite["runs"]), name)
            for run in suite["runs"]:
                slug = run["scenario"]
                with self.subTest(suite=name, scenario=slug):
                    self.assertRegex(slug, r"^[a-z0-9_]+$")
                    data = (TESTS / (slug + ".json")).read_bytes().replace(b"\r\n", b"\n")
                    self.assertEqual(hashlib.sha256(data).hexdigest(), run["script_lf_sha256"])
                    spec = json.loads(data)
                    self.assertFalse(spec.get("passive"))
                    self.assertEqual(spec.get("lang", "pl"), run["language"])
                    self.assertEqual(bool(spec.get("restart")), run["restart"])
                    counts = Counter(event(step).split("/", 1)[0] for step in spec["steps"])
                    self.assertEqual(run["events"], counts)
                    self.assertEqual(run["actions"], sum(counts.values()))
                    self.assertEqual(run["screens"], counts["shot"])
                    self.assertGreater(run["elapsed_ms"], 0)
                    self.assertNotIn(run["log_sha256"], seen)
                    seen.add(run["log_sha256"])
                    all_runs.append(run)
        totals = summarize(all_runs)
        self.assertEqual(self.gui["totals"], totals)
        for field in ("runs", "screens"):
            self.assertEqual(totals[field], self.data["visual"][field])
        self.assertEqual(totals["screens"], sum(self.data["visual"]["dimensions"].values()))

    def test_action_rejection(self):
        steps = [{"click": "Example"}, {"text": "synthetic input"}]
        log = [{"n": 0, "frame": 1, "elapsed_ms": 5, "action": "click/Example"},
               {"n": 1, "frame": 4, "elapsed_ms": 30, "action": "type"}]
        verify_actions(log, steps, 40, 4)
        for mutation in ({"action": "click/Unknown"}, {"elapsed_ms": 4}, {"elapsed_ms": 41},
                         {"n": 0}, {"frame": 0}, {"frame": 5}):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                verify_actions([log[0], log[1] | mutation], steps, 40, 4)

    def test_benchmark_output(self):
        doc = (ROOT / "BENCHMARKS.md").read_text(encoding="utf-8")
        self.assertIn(self.binary, doc)
        self.assertIn(tables(self.series), doc)
        config = self.series["config"]
        samples = set()
        for row in self.series["raw"]:
            run = row["run"]
            key = (run["renderer"], run["size"], run["trial"])
            self.assertIn(key[0], config["order"])
            self.assertIn(key[1], config["counts"])
            self.assertIn(key[2], range(1, config["trials"] + 1))
            self.assertNotIn(key, samples)
            samples.add(key)
            self.assertEqual(run["sha256"], config["binaries"][key[0]]["sha256"])
            for part in ("batch", "fresh", "warm"):
                self.assertEqual(run[part]["Exit"], 0)
            for part in ("fresh", "warm"):
                self.assertEqual(row["gui"][part]["metrics"]["home_assets"], key[1])

    def test_report_coverage(self):
        reports = self.data["reports"]
        templates = reports["templates"]
        self.assertEqual(set(templates), set(reports["checked"]))
        self.assertEqual(len(templates), reports["reports"])
        for field in ("pages", "values"):
            self.assertEqual(reports[field], sum(t[field] for t in templates.values()))
        self.assertTrue(all(t["max_mae"] < 5 for t in templates.values()))
        self.assertEqual({s["assets"] for s in self.data["scale"]}, {0, 1, 10000})
        for row in self.data["scale"]:
            self.assertEqual(row["templates"], len(templates))
            self.assertLess(row["max_mae"], 5)


if __name__ == "__main__":
    unittest.main()
