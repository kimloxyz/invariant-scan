#!/usr/bin/env python3
"""Talk to invariant_scan_mcp.py for real and print what came back.

Spawns the server, does the MCP handshake over stdio, scans both
examples, and calls generate_tests. Every number and line printed is
read out of an actual JSON-RPC response -- rerun it after a change and
the output changes with the server. Used for the terminal screenshot,
and as a 10-second smoke test for humans.

    python3 scripts/mcp_demo.py
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "invariant_scan_mcp.py")],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    counter = iter(range(1, 100))

    def send(method, params=None, notify=False):
        msg = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        if not notify:
            msg["id"] = next(counter)
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()
        return None if notify else json.loads(proc.stdout.readline())

    def call(name, arguments=None):
        return send("tools/call",
                    {"name": name, "arguments": arguments or {}})["result"]

    init = send("initialize", {
        "protocolVersion": "2025-03-26", "capabilities": {},
        "clientInfo": {"name": "mcp_demo", "version": "1"}})["result"]
    send("notifications/initialized", notify=True)
    print("-> initialize  (protocolVersion 2025-03-26)")
    print(f"<- {init['serverInfo']['name']} {init['serverInfo']['version']}"
          f"  protocol {init['protocolVersion']}"
          f"  capabilities {list(init['capabilities'])}")

    tools = send("tools/list")["result"]["tools"]
    print("-> tools/list")
    print(f"<- {len(tools)} read-only tools: "
          + ", ".join(t["name"] for t in tools))

    for name in ("Vulnerable.sol", "Safe.sol"):
        src = (ROOT / "examples" / name).read_text()
        out = call("scan_contract",
                   {"source": src, "filename": name})["structuredContent"]
        counts = ", ".join(f"{n} {s}" for s, n in
                           reversed(out["counts_by_severity"].items()))
        print(f"-> tools/call scan_contract  examples/{name} "
              f"({out['lines']} lines, sent as text)")
        print(f"<- {out['finding_count']} findings"
              + (f": {counts}" if counts else ""))
        for f in out["findings"]:
            print(f"   {f['rule']} [{f['severity'].upper()}] "
                  f"line {f['line']:<3} {f['title']}")

    src = (ROOT / "examples/Vulnerable.sol").read_text()
    result = call("generate_tests", {"source": src, "filename": "Vulnerable.sol"})
    print("-> tools/call generate_tests  examples/Vulnerable.sol")
    if result.get("isError"):
        print("<- isError: " + result["content"][0]["text"].split(". ")[0] + ".")
    else:
        out = result["structuredContent"]
        for fname, text in out["files"].items():
            print(f"<- {fname}: {len(text.splitlines())} lines of Foundry "
                  f"tests, returned as text (nothing written)")

    print(f"-> ping\n<- {send('ping')['result']}")
    proc.stdin.close()
    return proc.wait(timeout=10)


if __name__ == "__main__":
    raise SystemExit(main())
