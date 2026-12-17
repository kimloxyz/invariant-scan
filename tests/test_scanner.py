import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from invariant_scan import Scanner, main, scan_paths  # noqa: E402


def rules_for(name):
    p = ROOT / "examples" / name
    return Scanner(p, p.read_text()).scan()


class TestExamples(unittest.TestCase):
    def test_vulnerable_hits_every_rule(self):
        found = {f.rule for f in rules_for("Vulnerable.sol")}
        self.assertEqual(found, {f"IS{i:03d}" for i in range(1, 12)})

    def test_safe_is_quiet(self):
        self.assertEqual(rules_for("Safe.sol"), [])

    def test_findings_have_locations_and_tests(self):
        for f in rules_for("Vulnerable.sol"):
            self.assertGreater(f.line, 0)
            self.assertTrue(f.snippet)
            self.assertIn("function ", f.foundry_test)


class TestParsing(unittest.TestCase):
    def scan(self, src):
        return Scanner(Path("T.sol"), src).scan()

    def test_comments_and_strings_ignored(self):
        src = 'contract T { // tx.origin\n string s = "tx.origin"; }'
        self.assertEqual(self.scan(src), [])

    def test_checked_call_not_flagged(self):
        src = """contract T { function f() external {
            (bool ok, ) = msg.sender.call{value: 1}("");
            require(ok); } }"""
        self.assertNotIn("IS001", {f.rule for f in self.scan(src)})

    def test_interface_declarations_skipped(self):
        src = "interface I { function mint(address a, uint256 x) external; }"
        self.assertEqual(self.scan(src), [])

    def test_immutable_delegatecall_ok(self):
        src = """contract T { address public immutable logic;
            function f(bytes calldata d) external { logic.delegatecall(d); } }"""
        self.assertNotIn("IS004", {f.rule for f in self.scan(src)})


class TestCli(unittest.TestCase):
    def test_exit_code_high(self):
        self.assertEqual(main([str(ROOT / "examples/Vulnerable.sol")]), 1)
        self.assertEqual(main([str(ROOT / "examples/Safe.sol")]), 0)

    def test_missing_path(self):
        self.assertEqual(main([str(ROOT / "nope.sol")]), 2)

    def test_json_output(self):
        r = subprocess.run([sys.executable, str(ROOT / "invariant_scan.py"),
                            "--json", str(ROOT / "examples")],
                           capture_output=True, text=True)
        data = json.loads(r.stdout)
        self.assertEqual(data["files"], 2)
        self.assertTrue(data["findings"])

    def test_scan_dir_counts(self):
        findings, nfiles, loc = scan_paths([ROOT / "examples"])
        self.assertEqual(nfiles, 2)
        self.assertGreater(loc, 100)


if __name__ == "__main__":
    unittest.main()
