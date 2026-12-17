import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from invariant_scan import (ScanConfig, Scanner, load_config, main,  # noqa: E402
                            scan_paths)

VULN = ROOT / "examples/Vulnerable.sol"
SAFE = ROOT / "examples/Safe.sol"


class TestDefaults(unittest.TestCase):
    def test_unconfigured_is_unchanged(self):
        # Browser parity depends on this: no config, no inline comments,
        # exactly the v0.1.0 numbers.
        self.assertEqual(len(Scanner(VULN, VULN.read_text()).scan()), 13)
        self.assertEqual(len(Scanner(SAFE, SAFE.read_text()).scan()), 0)
        findings, nfiles, _ = scan_paths([ROOT / "examples"], ScanConfig())
        self.assertEqual((len(findings), nfiles), (13, 2))


class TestInlineIgnores(unittest.TestCase):
    def scan(self, src):
        return {f.rule for f in Scanner(Path("T.sol"), src).scan()}

    def test_same_line(self):
        src = ('contract T { function f() external { require(tx.origin == msg.sender);'
               ' } }')
        self.assertIn("IS003", self.scan(src))
        self.assertNotIn("IS003", self.scan(
            src.replace("} }", "} // invariant-scan: ignore IS003\n}")))

    def test_next_line_and_rule_scope(self):
        src = """contract T {
            function f() external {
                // invariant-scan: ignore-next-line IS003
                require(tx.origin == msg.sender);
                unchecked { }
            } }"""
        rules = self.scan(src)
        self.assertNotIn("IS003", rules)
        self.assertIn("IS005", rules)       # only the named rule is dropped

    def test_ignore_file_and_all_rules(self):
        body = "contract T { function f() external { require(tx.origin == msg.sender); } }"
        self.assertEqual(self.scan("// invariant-scan: ignore-file\n" + body), set())
        self.assertEqual(self.scan("// invariant-scan: ignore-file IS003\n" + body), set())


class TestConfigFile(unittest.TestCase):
    def write(self, tmp, text):
        p = Path(tmp) / "invariant-scan.toml"; p.write_text(text); return p

    def test_rules_paths_severity(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(self.write(tmp, """
                [scan]
                ignore_rules = ["IS001", "IS005"]
                min_severity = "high"
                """))
            findings, _, _ = scan_paths([VULN], cfg)
            rules = {f.rule for f in findings}
            self.assertNotIn("IS001", rules)
            self.assertNotIn("IS007", rules)    # medium, below the floor
            self.assertIn("IS002", rules)

            cfg = load_config(self.write(tmp, '[scan]\nignore_paths = ["*/Safe.sol"]\n'))
            _, nfiles, _ = scan_paths([ROOT / "examples"], cfg)
            self.assertEqual(nfiles, 1)

    def test_bad_config_is_a_clear_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            for text, needle in [
                    ('[scan]\nignore_rules = ["IS999"]\n', "unknown rule"),
                    ('[scan]\nnonsense = 1\n', "unknown [scan] key"),
                    ('[scan]\nmin_severity = "spicy"\n', "min_severity"),
                    ("not = [toml\n", "cannot read config")]:
                with self.assertRaisesRegex(ValueError, needle.replace("[", r"\[")):
                    load_config(self.write(tmp, text))
            bad = self.write(tmp, '[scan]\nignore_rules = ["IS999"]\n')
            self.assertEqual(main([str(VULN), "--config", str(bad)]), 2)

    def test_fail_on_from_config_cli_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self.write(tmp, '[scan]\nfail_on = "critical"\n'
                                  'ignore_rules = ["IS002", "IS004", "IS011"]\n')
            # Criticals ignored, threshold critical: clean exit.
            self.assertEqual(main([str(VULN), "--config", str(cfg)]), 0)
            # CLI overrides the config threshold.
            self.assertEqual(main([str(VULN), "--config", str(cfg),
                                   "--fail-on", "high"]), 1)

    def test_auto_discovery_and_no_config(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            self.write(tmp, '[scan]\nignore_rules = ["IS001","IS002","IS003",'
                            '"IS004","IS005","IS006","IS007","IS008","IS009",'
                            '"IS010","IS011"]\n')
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                self.assertEqual(main([str(VULN)]), 0)            # discovered
                self.assertEqual(main([str(VULN), "--no-config"]), 1)
            finally:
                os.chdir(cwd)


if __name__ == "__main__":
    unittest.main()
