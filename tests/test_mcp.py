"""Real JSON-RPC handshake tests: spawn the server, talk MCP over stdio.

No mocks. The scan assertions are the same ground truth as the CLI:
examples/Vulnerable.sol -> 13 findings, examples/Safe.sol -> 0.
"""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class McpClient:
    def __init__(self):
        self.proc = subprocess.Popen(
            [sys.executable, str(ROOT / "invariant_scan_mcp.py")],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)
        self._id = 0

    def send(self, method, params=None, notify=False):
        msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if not notify:
            self._id += 1
            msg["id"] = self._id
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        if notify:
            return None
        line = self.proc.stdout.readline()
        if not line:
            raise AssertionError(
                f"server closed stdout; stderr: {self.proc.stderr.read()}")
        return json.loads(line)

    def call_tool(self, name, arguments=None):
        return self.send("tools/call",
                         {"name": name, "arguments": arguments or {}})

    def close(self):
        self.proc.stdin.close()
        self.proc.wait(timeout=10)
        self.proc.stdout.close()
        self.proc.stderr.close()


def payload(response):
    """structuredContent, cross-checked against the text content block."""
    result = response["result"]
    assert not result.get("isError"), result
    text = json.loads(result["content"][0]["text"])
    assert text == result["structuredContent"]
    return text


class TestMcpServer(unittest.TestCase):
    def setUp(self):
        self.c = McpClient()
        self.init = self.c.send("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test_mcp", "version": "1"}})
        self.c.send("notifications/initialized", notify=True)

    def tearDown(self):
        self.c.close()

    def test_initialize_negotiates_and_declares_tools_only(self):
        r = self.init["result"]
        self.assertEqual(r["protocolVersion"], "2024-11-05")
        self.assertEqual(r["serverInfo"]["name"], "invariant-scan")
        self.assertIn("tools", r["capabilities"])
        self.assertNotIn("resources", r["capabilities"])

    def test_ping(self):
        self.assertEqual(self.c.send("ping")["result"], {})

    def test_tools_list_is_read_only_with_strict_schemas(self):
        tools = self.c.send("tools/list")["result"]["tools"]
        self.assertEqual([t["name"] for t in tools],
                         ["scan_contract", "list_rules",
                          "explain_finding", "generate_tests"])
        for t in tools:
            self.assertTrue(t["annotations"]["readOnlyHint"], t["name"])
            self.assertFalse(t["annotations"]["destructiveHint"], t["name"])
            self.assertFalse(t["inputSchema"]["additionalProperties"], t["name"])
        # no path-shaped input anywhere: source text is the only way in
        props = {p for t in tools for p in t["inputSchema"]["properties"]}
        self.assertEqual(props & {"path", "file_path", "directory", "url"}, set())

    def test_scan_vulnerable_is_13_safe_is_0(self):
        for name, expected in (("Vulnerable.sol", 13), ("Safe.sol", 0)):
            src = (ROOT / "examples" / name).read_text()
            out = payload(self.c.call_tool(
                "scan_contract", {"source": src, "filename": name}))
            self.assertEqual(out["finding_count"], expected, name)
            self.assertEqual(len(out["findings"]), expected, name)
            self.assertIn("not an audit", out["limits"])
        out = payload(self.c.call_tool("scan_contract", {
            "source": (ROOT / "examples/Vulnerable.sol").read_text()}))
        self.assertEqual(out["counts_by_severity"],
                         {"medium": 3, "high": 6, "critical": 4})
        self.assertEqual({f["rule"] for f in out["findings"]},
                         {f"IS{i:03d}" for i in range(1, 12)})

    def test_scan_min_severity_and_label_sanitising(self):
        src = (ROOT / "examples/Vulnerable.sol").read_text()
        out = payload(self.c.call_tool("scan_contract", {
            "source": src, "filename": "../../etc/passwd.sol",
            "min_severity": "critical"}))
        self.assertEqual(out["filename"], "passwd.sol")  # label only
        self.assertEqual(out["finding_count"], 4)
        self.assertTrue(all(f["severity"] == "critical" for f in out["findings"]))

    def test_list_rules_and_explain(self):
        out = payload(self.c.call_tool("list_rules"))
        self.assertEqual(out["rule_count"], 11)
        self.assertTrue(all(r["invariant"] and r["foundry_test"]
                            for r in out["rules"]))
        crit = payload(self.c.call_tool("list_rules", {"severity": "critical"}))
        self.assertEqual({r["rule"] for r in crit["rules"]},
                         {"IS002", "IS004", "IS011"})
        one = payload(self.c.call_tool("explain_finding", {"rule": "is002"}))
        self.assertEqual(one["rule"], "IS002")
        self.assertIn("solvency", one["foundry_test"])

    def test_generate_tests_returns_real_suite_text(self):
        """The generator has landed: assert the actual suite, not a stub.

        Same ground truth as proof/generator-proof.txt: Vulnerable
        13 findings -> 12 wired tests + 2 invariant campaigns; Safe
        0 findings -> still 8 wired + 2, because generation is
        surface-driven. The IS010 test in Safe skips at forge runtime
        (digest scheme), which the file itself must say.
        """
        cases = (("Vulnerable.sol", "VulnerableVault", 13, 12),
                 ("Safe.sol", "SafeVault", 0, 8))
        for name, contract, findings, wired in cases:
            src = (ROOT / "examples" / name).read_text()
            out = payload(self.c.call_tool(
                "generate_tests", {"source": src, "filename": name}))
            self.assertEqual(out["finding_count"], findings, name)
            self.assertEqual(out["suites"], [{
                "contract": contract,
                "filename": f"{contract}.invariant.t.sol",
                "finding_count": findings, "wired_tests": wired,
                "invariant_campaigns": 2, "skipped_todos": 0}], name)
            text = out["files"][f"{contract}.invariant.t.sol"]
            self.assertIn(f'import {{{contract}}} from "../src/{name}";', text)
            self.assertIn(f"contract {contract}InvariantTest", text)
            self.assertIn("function invariant_", text)
            self.assertIn("function test_IS011_strangerCannot_mint", text)
            self.assertIn("not an audit", text)
        self.assertIn("digest scheme is not the raw hash", text)  # Safe IS010
        # no deployable contract: clear error, never an invented file
        result = self.c.call_tool("generate_tests", {
            "source": "interface I { function f() external; }",
            "filename": "I.sol"})["result"]
        self.assertTrue(result.get("isError"))
        self.assertIn("no deployable contract",
                      result["content"][0]["text"])

    def test_bad_input_is_rejected_not_coerced(self):
        cases = [
            ("scan_contract", {}),                                   # missing
            ("scan_contract", {"source": 42}),                       # type
            ("scan_contract", {"source": "contract T {}", "path": "/etc/passwd"}),
            ("scan_contract", {"source": "  "}),                     # empty
            ("scan_contract", {"source": "x" * (256 * 1024 + 1)}),  # oversized
            ("scan_contract", {"source": "contract T {}",
                               "min_severity": "spicy"}),
            ("explain_finding", {"rule": "IS999"}),
            ("list_rules", {"severity": "spicy"}),
        ]
        for name, args in cases:
            result = self.c.call_tool(name, args)["result"]
            self.assertTrue(result.get("isError"), (name, list(args)))
        # server still alive and in sync after all of that
        self.assertEqual(self.c.send("ping")["result"], {})

    def test_protocol_errors(self):
        self.assertEqual(self.c.send("nope/nope")["error"]["code"], -32601)
        unknown = self.c.call_tool("delete_everything")
        self.assertEqual(unknown["error"]["code"], -32602)
        self.c.proc.stdin.write("this is not json\n")
        self.c.proc.stdin.flush()
        self.assertEqual(
            json.loads(self.c.proc.stdout.readline())["error"]["code"], -32700)
        self.assertEqual(self.c.send("ping")["result"], {})

    def test_oversized_message_does_not_desync(self):
        self.c.proc.stdin.write('{"jsonrpc":"2.0","id":99,"method":"ping",'
                                '"params":{"pad":"' + "x" * (1 << 20) + '"}}\n')
        self.c.proc.stdin.flush()
        self.assertEqual(
            json.loads(self.c.proc.stdout.readline())["error"]["code"], -32600)
        self.assertEqual(self.c.send("ping")["result"], {})


if __name__ == "__main__":
    unittest.main()
