from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from retake import review

ROOT = Path(__file__).parent
EXAMPLE = ROOT / "examples"


def fixture(name):
    return json.loads((EXAMPLE / f"{name}.json").read_text(encoding="utf-8"))


class EvidenceTest(unittest.TestCase):
    def test_regression_blocks_and_unscoped_asset_is_excluded(self):
        report = review(fixture("scope"),fixture("before"),fixture("after"))
        self.assertEqual(report["decision"],"BLOCK")
        self.assertEqual(report["excluded_assets"],["DEMO-OUTSIDE"])
        self.assertEqual(report["summary"],{"fixed":1,"regression":1,"stable":1})
        self.assertEqual({row["asset"] for row in report["findings"]},{"DEMO-WEB"})

    def test_window_and_missing_evidence_fail_closed(self):
        after = fixture("after")
        after["captured_at"] = fixture("scope")["valid_until"]
        self.assertEqual(review(fixture("scope"),fixture("before"),after)["summary"],{"outside_window":1})
        after = fixture("accepted")
        after["assets"] = []
        report = review(fixture("scope"),fixture("before"),after)
        self.assertEqual(report["summary"],{"missing_evidence":1})
        self.assertEqual(report["decision"],"BLOCK")

    def test_repaired_config_passes_and_hsts_needs_https(self):
        after = fixture("accepted")
        self.assertEqual(review(fixture("scope"),fixture("before"),after)["decision"],"PASS")
        after = deepcopy(after)
        after["assets"][0]["scheme"] = "http"
        result = review(fixture("scope"),fixture("before"),after)
        self.assertEqual(result["decision"],"BLOCK")
        self.assertEqual(next(row for row in result["findings"] if row["control"]=="hsts")["status"],"unresolved")

    def test_command_distinguishes_gate_failure_and_tampering(self):
        with TemporaryDirectory() as temp:
            path = Path(temp)
            copy = path/"after.json"
            copy.write_bytes((EXAMPLE/"after.json").read_bytes())
            command = [sys.executable,str(ROOT/"retake.py")]
            inputs = ["--scope",str(EXAMPLE/"scope.json"),"--before",str(EXAMPLE/"before.json"),"--after",str(copy)]
            result = subprocess.run([*command,"assess",*inputs,"--out",str(path),"--enforce"],capture_output=True)
            self.assertEqual(result.returncode,2,result.stderr)
            verify = [*command,"verify",*inputs,"--report",str(path/"report.json")]
            self.assertEqual(subprocess.run(verify,capture_output=True).returncode,0)
            self.assertIn("DEMO-WEB",(path/"report.md").read_text(encoding="utf-8"))
            copy.write_bytes(copy.read_bytes()+b"\n")
            self.assertEqual(subprocess.run(verify,capture_output=True).returncode,1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
