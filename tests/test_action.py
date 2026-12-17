"""The GitHub Action runner and pre-commit hook, exercised locally.

CI cannot be the first place these run: exit codes, SARIF shape,
annotations, and $GITHUB_OUTPUT are all checked here with the real
scanner on the real examples.
"""
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_action(*args, env_extra=None):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("INVARIANT_SCAN_", "GITHUB_"))}
    env.update(env_extra or {})
    return subprocess.run([sys.executable, str(ROOT / "scripts/run_action.py"),
                           *args], capture_output=True, text=True,
                          cwd=ROOT, env=env)


class TestActionRunner(unittest.TestCase):
    def test_safe_passes_vulnerable_fails_bad_path_is_2(self):
        self.assertEqual(run_action("--paths", "examples/Safe.sol").returncode, 0)
        self.assertEqual(run_action("--paths", "examples/Vulnerable.sol").returncode, 1)
        self.assertEqual(run_action("--paths", "examples/nope.sol").returncode, 2)

    def test_fail_on_threshold(self):
        # Vulnerable.sol has criticals, so even the loosest real gate fails;
        # Safe.sol passes the strictest one.
        self.assertEqual(run_action("--paths", "examples/Vulnerable.sol",
                                    "--fail-on", "critical").returncode, 1)
        self.assertEqual(run_action("--paths", "examples/Safe.sol",
                                    "--fail-on", "info").returncode, 0)

    def test_sarif_json_annotations_and_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            proc = run_action(
                "--paths", "examples/Vulnerable.sol",
                "--json-file", str(tmp / "r.json"),
                "--sarif-file", str(tmp / "r.sarif"),
                env_extra={"GITHUB_OUTPUT": str(tmp / "out"),
                           "GITHUB_STEP_SUMMARY": str(tmp / "summary.md")})
            self.assertEqual(proc.returncode, 1)  # reports written anyway
            self.assertEqual(len(json.loads((tmp / "r.json").read_text())
                                 ["findings"]), 13)

            sarif = json.loads((tmp / "r.sarif").read_text())
            self.assertEqual(sarif["version"], "2.1.0")
            run = sarif["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "invariant-scan")
            self.assertEqual(len(run["tool"]["driver"]["rules"]), 11)
            self.assertEqual(len(run["results"]), 13)
            known = {r["id"] for r in run["tool"]["driver"]["rules"]}
            for result in run["results"]:
                self.assertIn(result["ruleId"], known)
                self.assertIn(result["level"], ("error", "warning", "note"))
                loc = result["locations"][0]["physicalLocation"]
                self.assertEqual(loc["artifactLocation"]["uri"],
                                 "examples/Vulnerable.sol")
                self.assertGreater(loc["region"]["startLine"], 0)

            outputs = (tmp / "out").read_text()
            self.assertIn("findings-count=13", outputs)
            self.assertIn("files-scanned=1", outputs)
            self.assertIn("not an audit", (tmp / "summary.md").read_text())

            annotations = [l for l in proc.stdout.splitlines()
                           if l.startswith(("::error ", "::warning "))]
            self.assertEqual(len(annotations), 13)
            self.assertTrue(any("IS002" in a for a in annotations))

    def test_annotations_off_and_env_inputs(self):
        proc = run_action(env_extra={
            "INVARIANT_SCAN_PATHS": "examples/Vulnerable.sol",
            "INVARIANT_SCAN_FAIL_ON": "high",
            "INVARIANT_SCAN_ANNOTATIONS": "false"})
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn("::error", proc.stdout)

    def test_paths_with_newlines_and_quotes(self):
        proc = run_action("--paths", "examples/Safe.sol\n'examples/Safe.sol'",
                          "--annotations", "false")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("0 findings in 2 files", proc.stdout)


class TestPreCommitHook(unittest.TestCase):
    def hook(self, *args, cwd=ROOT):
        # What the installed `invariant-scan` console script runs:
        # invariant_scan:main, with the package importable and the
        # working directory somewhere else entirely. PYTHONPATH stands
        # in for the install; no executable bit is involved anywhere.
        env = dict(os.environ, PYTHONPATH=str(ROOT))
        return subprocess.run([sys.executable, "-m", "invariant_scan", *args],
                              capture_output=True, text=True, cwd=cwd, env=env)

    def test_hook_needs_no_executable_bit(self):
        # CI run #1: the hook was language: script, the text-snapshot
        # sync dropped every file mode, and three tests died with
        # PermissionError on a runner that had done nothing wrong.
        # The hook is a console script now; pin that down.
        manifest = (ROOT / ".pre-commit-hooks.yaml").read_text()
        self.assertIn("language: python", manifest)
        self.assertIn("entry: invariant-scan", manifest)
        project = tomllib.loads((ROOT / "pyproject.toml").read_text())
        self.assertEqual(project["project"]["scripts"]["invariant-scan"],
                         "invariant_scan:main")
        self.assertEqual(project["project"]["dependencies"], [])
        # tomllib (config parsing) is 3.11+; claiming 3.10 in CI was
        # the other half of run #1.
        self.assertEqual(project["project"]["requires-python"], ">=3.11")
        # The old shell wrapper still works when called through sh,
        # for anyone wiring it up by hand -- mode or no mode.
        proc = subprocess.run(
            ["sh", str(ROOT / "scripts/pre-commit-invariant-scan"),
             "examples/Safe.sol"], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0)

    def test_hook_works_from_another_repo(self):
        """pre-commit runs the installed script, cwd = user's repo."""
        with tempfile.TemporaryDirectory() as tmp:
            contract = Path(tmp) / "Vault.sol"
            contract.write_text(
                "contract V { function f() external { "
                "require(tx.origin == msg.sender); } }\n")
            proc = self.hook("Vault.sol", cwd=tmp)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("IS003", proc.stdout)
            contract.write_text("contract V {}\n")
            self.assertEqual(self.hook("Vault.sol", cwd=tmp).returncode, 0)

    def test_hook_args_pass_through(self):
        proc = self.hook("--fail-on", "critical", "examples/Safe.sol")
        self.assertEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
