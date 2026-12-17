#!/usr/bin/env python3
"""Read-only MCP server for invariant-scan, over stdio. Stdlib only.

Lets a coding agent check Solidity it just wrote, before a human reviews
it: scan source text for the 11 risk shapes, list the invariants behind
the rules, explain a rule, and get generated Foundry invariant tests
back as text (invariant_generator.generate_suites, in memory).

Protocol: Model Context Protocol over stdio -- newline-delimited
JSON-RPC 2.0 on stdin/stdout, nothing else on stdout. Implements
``initialize``, ``ping``, ``tools/list``, ``tools/call`` (plus empty
``resources/list`` / ``prompts/list`` so strict clients do not choke).
Negotiates protocol 2024-11-05 / 2025-03-26 / 2025-06-18.

Security posture, deliberately boring:

- Source arrives as text in the tool call. There is no "read this path"
  tool, no path allowlist to get wrong, and no shell anywhere.
- ``filename`` is a display label only; directory components are
  stripped and it is never opened.
- Hard caps: 1 MiB per JSON-RPC message, 256 KiB of Solidity per call.
- Nothing is written anywhere. Generated tests are built in memory and
  returned as text; the caller decides whether to save them. No
  subprocess is spawned for any tool.
- Unknown tools, unknown arguments, and wrong types are rejected, not
  coerced.

Honest limits: the detector is a pattern scanner, not an audit and not
a Slither/Aderyn replacement. 0 findings means "none of these 11
shapes", nothing more. Every scan result says so.

Run (your MCP client spawns this; it is not interactive):

    python3 invariant_scan_mcp.py
"""
from __future__ import annotations

import json
import re
import sys
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import invariant_scan as scanner  # noqa: E402

SERVER_NAME = "invariant-scan"
SERVER_VERSION = "0.2.0"
SUPPORTED_PROTOCOLS = ("2024-11-05", "2025-03-26", "2025-06-18")
DEFAULT_PROTOCOL = "2025-03-26"

MAX_MESSAGE_BYTES = 1 << 20          # 1 MiB per JSON-RPC line
MAX_SOURCE_CHARS = 256 * 1024        # 256 KiB of Solidity per call
MAX_GENERATED_CHARS = 512 * 1024     # cap on generated text returned

LIMITS_NOTE = ("pattern scanner, not an audit: 0 findings means none of "
               "these 11 code shapes were present, not that the contract "
               "is safe. Use Slither/Aderyn for detection depth.")

_READ_ONLY = {"readOnlyHint": True, "destructiveHint": False,
              "idempotentHint": True, "openWorldHint": False}

_SOURCE = {"type": "string",
           "description": "Full Solidity source text to check. Text only; "
                          "this server never reads files by path.",
           "maxLength": MAX_SOURCE_CHARS}
_FILENAME = {"type": "string",
             "description": "Optional display label, e.g. Vault.sol. "
                            "Directory parts are stripped; never opened.",
             "maxLength": 128}

TOOLS = [
    {
        "name": "scan_contract",
        "description": ("Scan Solidity source text for 11 risk shapes "
                        "(reentrancy, unchecked calls, spot-price oracles, "
                        "ERC-4626 share math, missing access control, ...). "
                        "Each finding names the invariant that should hold "
                        "and a Foundry test sketch. Read-only."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "source": _SOURCE,
                "filename": _FILENAME,
                "min_severity": {"type": "string",
                                 "enum": list(scanner.SEVERITIES),
                                 "description": "Drop findings below this severity."},
            },
            "required": ["source"],
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY,
    },
    {
        "name": "list_rules",
        "description": ("List every rule with its severity, why the shape "
                        "breaks, the invariant it threatens, and the Foundry "
                        "test sketch. Optionally filter by severity."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "severity": {"type": "string", "enum": list(scanner.SEVERITIES)},
            },
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY,
    },
    {
        "name": "explain_finding",
        "description": "Explain one rule by id (IS001..IS011): shape, why it "
                       "breaks, invariant, Foundry test sketch.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rule": {"type": "string", "pattern": "^[Ii][Ss][0-9]{3}$",
                         "description": "Rule id, e.g. IS002."},
            },
            "required": ["rule"],
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY,
    },
    {
        "name": "generate_tests",
        "description": ("Generate a runnable Foundry invariant test suite "
                        "from the contract's surface and findings, returned "
                        "as text (nothing is written to disk). Surface-"
                        "driven: a clean scan still gets tests. The import "
                        "assumes test/ + src/<filename>; skipped tests are "
                        "unwired invariants, not passes."),
        "inputSchema": {
            "type": "object",
            "properties": {"source": _SOURCE, "filename": _FILENAME},
            "required": ["source"],
            "additionalProperties": False,
        },
        "annotations": _READ_ONLY,
    },
]


class ToolError(Exception):
    """A tool-level failure: reported as isError content, not a crash."""


# --- input validation -------------------------------------------------------

def _check_args(tool: str, args, allowed: set, required: set) -> dict:
    if args is None:
        args = {}
    if not isinstance(args, dict):
        raise ToolError(f"{tool}: arguments must be an object")
    unknown = set(args) - allowed
    if unknown:
        raise ToolError(f"{tool}: unknown argument(s): {', '.join(sorted(unknown))}")
    missing = required - set(args)
    if missing:
        raise ToolError(f"{tool}: missing required argument(s): {', '.join(sorted(missing))}")
    return args


def _source(args: dict) -> str:
    src = args["source"]
    if not isinstance(src, str):
        raise ToolError("source must be a string")
    if len(src) > MAX_SOURCE_CHARS:
        raise ToolError(f"source is {len(src)} chars; limit is {MAX_SOURCE_CHARS}. "
                        "Scan one contract file at a time.")
    if not src.strip():
        raise ToolError("source is empty")
    return src


def _label(args: dict) -> str:
    """Filename as a label only: basename, safe characters, never opened."""
    name = args.get("filename", "Contract.sol")
    if not isinstance(name, str) or len(name) > 128:
        raise ToolError("filename must be a string of at most 128 chars")
    name = name.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).lstrip(".")
    return name or "Contract.sol"


def _rule_record(rule: str) -> dict:
    sev, title, why, invariant, test = scanner.RULES[rule]
    return {"rule": rule, "severity": sev, "title": title, "why": why,
            "invariant": invariant, "foundry_test": test}


# --- tools ------------------------------------------------------------------

def tool_scan_contract(args) -> dict:
    args = _check_args("scan_contract", args,
                       {"source", "filename", "min_severity"}, {"source"})
    src, label = _source(args), _label(args)
    floor = args.get("min_severity")
    if floor is not None and floor not in scanner.SEVERITIES:
        raise ToolError(f"min_severity must be one of {', '.join(scanner.SEVERITIES)}")
    findings = scanner.Scanner(Path(label), src).scan()
    if floor:
        cut = scanner.SEVERITIES.index(floor)
        findings = [f for f in findings
                    if scanner.SEVERITIES.index(f.severity) >= cut]
    return {
        "filename": label,
        "lines": len(src.splitlines()),
        "finding_count": len(findings),
        "counts_by_severity": {s: sum(f.severity == s for f in findings)
                               for s in scanner.SEVERITIES
                               if any(f.severity == s for f in findings)},
        "findings": [asdict(f) for f in findings],
        "limits": LIMITS_NOTE,
    }


def tool_list_rules(args) -> dict:
    args = _check_args("list_rules", args, {"severity"}, set())
    sev = args.get("severity")
    if sev is not None and sev not in scanner.SEVERITIES:
        raise ToolError(f"severity must be one of {', '.join(scanner.SEVERITIES)}")
    rules = [_rule_record(r) for r in sorted(scanner.RULES)
             if sev is None or scanner.RULES[r][0] == sev]
    return {"rule_count": len(rules), "rules": rules, "limits": LIMITS_NOTE}


def tool_explain_finding(args) -> dict:
    args = _check_args("explain_finding", args, {"rule"}, {"rule"})
    rule = args["rule"]
    if not isinstance(rule, str) or rule.upper() not in scanner.RULES:
        raise ToolError(f"unknown rule {rule!r}; known rules: "
                        f"{', '.join(sorted(scanner.RULES))}")
    return {**_rule_record(rule.upper()), "limits": LIMITS_NOTE}


# --- generator integration --------------------------------------------------
# Direct, in-memory: invariant_generator.generate_suites() is the same
# parse/build/render path as the CLI's --emit-tests, minus the disk.
# (An earlier draft discovered the generator at call time and fell back
# to running the CLI in a temp dir, because the generator had not landed
# yet. It has, so that machinery is gone: no subprocess, no temp files,
# and the import path in the returned suite is a stated assumption
# instead of a temp-directory artefact.)

def tool_generate_tests(args) -> dict:
    args = _check_args("generate_tests", args, {"source", "filename"}, {"source"})
    src, label = _source(args), _label(args)
    findings = scanner.Scanner(Path(label), src).scan()
    import invariant_generator  # sibling module; sys.path set at top
    try:
        suites = invariant_generator.generate_suites(src, label)
    except Exception as exc:  # generator bug != server crash
        raise ToolError(f"generator failed: {type(exc).__name__}: {exc}") from exc
    if not suites:
        raise ToolError(
            f"no deployable contract in {label} (interfaces and abstract "
            f"contracts get no suite). The scan found {len(findings)} "
            "finding(s); scan_contract has the invariant per finding.")
    total = sum(len(x["text"]) for x in suites)
    if total > MAX_GENERATED_CHARS:
        raise ToolError(f"generator produced {total} chars; limit is "
                        f"{MAX_GENERATED_CHARS}")
    return {"filename": label,
            "finding_count": len(findings),
            "rules_covered": sorted({f.rule for f in findings}),
            "suites": [{k: v for k, v in x.items() if k != "text"}
                       for x in suites],
            "files": {x["filename"]: x["text"] for x in suites},
            "note": "returned as text only; nothing was written to your "
                    "workspace. The import assumes the suite goes in "
                    f"test/ and the contract is at src/{label} -- fix that "
                    "one line if your layout differs. Tests are "
                    "surface-driven, so a clean scan still gets a suite; "
                    "skipped tests are unwired invariants, not passes. "
                    "Review before saving.",
            "limits": LIMITS_NOTE}


TOOL_FUNCS = {"scan_contract": tool_scan_contract,
              "list_rules": tool_list_rules,
              "explain_finding": tool_explain_finding,
              "generate_tests": tool_generate_tests}


# --- JSON-RPC / MCP plumbing ------------------------------------------------

def _result(msg_id, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _error(msg_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id,
            "error": {"code": code, "message": message}}


def handle(msg) -> dict | None:
    """One decoded JSON-RPC message in, one response (or None) out."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" \
            or not isinstance(msg.get("method"), str):
        return _error(msg.get("id") if isinstance(msg, dict) else None,
                      -32600, "invalid request")
    method, msg_id = msg["method"], msg.get("id")
    params = msg.get("params") or {}
    if not isinstance(params, dict):
        return _error(msg_id, -32602, "params must be an object")
    if msg_id is None:  # notification: initialized, cancelled, ...
        return None

    if method == "initialize":
        wanted = params.get("protocolVersion")
        version = wanted if wanted in SUPPORTED_PROTOCOLS else DEFAULT_PROTOCOL
        return _result(msg_id, {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "instructions": ("Read-only. Send Solidity as text to "
                             "scan_contract; there is no file access. "
                             + LIMITS_NOTE),
        })
    if method == "ping":
        return _result(msg_id, {})
    if method == "tools/list":
        return _result(msg_id, {"tools": TOOLS})
    if method == "resources/list":
        return _result(msg_id, {"resources": []})
    if method == "prompts/list":
        return _result(msg_id, {"prompts": []})
    if method == "tools/call":
        name = params.get("name")
        fn = TOOL_FUNCS.get(name) if isinstance(name, str) else None
        if fn is None:
            return _error(msg_id, -32602,
                          f"unknown tool {name!r}; tools: "
                          f"{', '.join(sorted(TOOL_FUNCS))}")
        try:
            payload = fn(params.get("arguments"))
        except ToolError as exc:
            return _result(msg_id, {
                "content": [{"type": "text", "text": str(exc)}],
                "isError": True})
        except Exception as exc:  # keep the server alive, say what happened
            return _result(msg_id, {
                "content": [{"type": "text",
                             "text": f"{name} failed: {type(exc).__name__}: {exc}"}],
                "isError": True})
        return _result(msg_id, {
            "content": [{"type": "text",
                         "text": json.dumps(payload, indent=2)}],
            "structuredContent": payload,
            "isError": False})
    return _error(msg_id, -32601, f"method not found: {method}")


def serve(stdin=None, stdout=None) -> int:
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout
    while True:
        line = stdin.readline(MAX_MESSAGE_BYTES + 1)
        if not line:
            return 0
        if len(line) > MAX_MESSAGE_BYTES and not line.endswith(b"\n"):
            while True:  # drain the oversized message, stay in sync
                chunk = stdin.readline(MAX_MESSAGE_BYTES + 1)
                if not chunk or chunk.endswith(b"\n"):
                    break
            response = _error(None, -32600,
                              f"message over {MAX_MESSAGE_BYTES} bytes")
        elif not line.strip():
            continue
        else:
            try:
                msg = json.loads(line.decode("utf-8"))
            except (ValueError, UnicodeDecodeError) as exc:
                response = _error(None, -32700, f"parse error: {exc}")
            else:
                response = handle(msg)
        if response is not None:
            stdout.write(json.dumps(response) + "\n")
            stdout.flush()


if __name__ == "__main__":
    try:
        raise SystemExit(serve())
    except BrokenPipeError:
        raise SystemExit(0)
