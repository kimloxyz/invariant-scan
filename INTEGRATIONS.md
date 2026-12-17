# Integrations: MCP server, GitHub Action, pre-commit

Three ways to run the same 11 rules without a human remembering to.
All of it is Python standard library only; nothing installs anything.

Honest limits first, because they apply to every integration below:
the detector is a pattern scanner, not an audit and not a Slither or
Aderyn replacement. A green CI job, a passing hook, or 0 findings over
MCP means "none of these 11 code shapes", nothing more. Use Slither or
Aderyn for detection depth; use this for the invariant each shape
threatens and the test that should exist.

## MCP server (for coding agents)

`invariant_scan_mcp.py` — read-only, stdio, newline-delimited JSON-RPC
2.0. Negotiates MCP protocol `2024-11-05`, `2025-03-26`, or
`2025-06-18`; implements `initialize`, `ping`, `tools/list`,
`tools/call` (and empty `resources/list` / `prompts/list`). No
resources, no prompts, no sampling, no file access.

Tools:

| tool | in | out |
|---|---|---|
| `scan_contract` | `source` (text), optional `filename` label, optional `min_severity` | findings with line, snippet, why, invariant, Foundry test sketch |
| `list_rules` | optional `severity` | all 11 rules with their invariants |
| `explain_finding` | `rule` (`IS001`..`IS011`) | one rule in full |
| `generate_tests` | `source`, optional `filename` | generated Foundry invariant suite as text, plus wired/invariant/TODO counts per contract; clear error if there is no deployable contract |

Security posture: source arrives as text, so there is no path
allowlist to get wrong and no shell anywhere. `filename` is a display
label with directory parts stripped; it is never opened. Caps are
1 MiB per JSON-RPC message and 256 KiB of Solidity per call. Unknown
tools, unknown arguments, and wrong types are rejected. Nothing is
written to your workspace — generated tests come back as text and the
caller decides whether to save them. No subprocess is spawned for
any tool.

`generate_tests` calls `invariant_generator.generate_suites()` in
memory — the same parse/build/render path as the CLI's `--emit-tests`,
minus the disk. Generation is surface-driven, so a clean scan still
returns a suite (Safe.sol: 0 findings, 8 wired tests + 2 invariant
campaigns, one of which skips at forge runtime because the IS010
digest scheme is not inferred). The returned import assumes the suite
goes in `test/` and the contract is at `src/<filename>`; the response
says so, and that one line is yours to fix. Interfaces and abstract
contracts get a clear error, never an invented file.

Client config (any MCP client that takes `mcpServers`; adjust the path):

```json
{
  "mcpServers": {
    "invariant-scan": {
      "command": "python3",
      "args": ["/absolute/path/to/invariant-scan/invariant_scan_mcp.py"]
    }
  }
}
```

See it work without a client:

```bash
python3 scripts/mcp_demo.py       # real handshake, scans both examples
python3 -m unittest tests.test_mcp -v
```

## GitHub Action

**Not yet verified on a real GitHub runner.** The runner script, SARIF
conversion and exit codes are unit-tested locally; the workflow YAML
has never been executed by GitHub. First real run gets reported in
JOURNEY.md, green or red.

```yaml
- uses: actions/checkout@v4
- uses: kimloxyz/invariant-scan@<full-sha>  # pin a SHA you reviewed
  with:
    paths: src/
    fail-on: high          # info | low | medium | high | critical
    sarif-file: invariant-scan.sarif
```

Inputs: `paths` (space- or newline-separated, quote paths with
spaces), `fail-on`, `json-file`, `sarif-file`, `annotations`,
`python-version`. Outputs: `findings-count`, `files-scanned`.

The scanner itself speaks JSON; SARIF 2.1.0 is converted in
`scripts/run_action.py`, not claimed as native. Reports and outputs
are written before the failing exit, so this works:

```yaml
permissions:
  contents: read
  security-events: write   # only for the SARIF upload
steps:
  - uses: actions/checkout@v4
  - uses: kimloxyz/invariant-scan@<full-sha>
    with:
      paths: src/
      sarif-file: invariant-scan.sarif
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with:
      sarif_file: invariant-scan.sarif
```

Inputs reach the runner through the environment, never interpolated
into a shell string, so a path cannot become a command. Exit codes are
the scanner's: `0` clean at the threshold, `1` findings, `2` bad path.
Annotations (`::error` / `::warning`) and a job-summary report come
free; turn annotations off with `annotations: "false"`.

Note: SARIF upload to code scanning needs GitHub Advanced Security on
private repos. On public repos it is free.

## pre-commit

Copy `.pre-commit-config.example.yaml` into your repo as
`.pre-commit-config.yaml`, pin `rev` to a tag or full SHA you have
looked at, and run `pre-commit install`. The hook is
`language: python`: pre-commit installs the package from
`pyproject.toml` (standard library only, no dependencies, Python
>= 3.11) and runs the `invariant-scan` console script. It was
`language: script` until CI run #1, when a text-snapshot sync turned
out to have dropped the script's executable bit; a console script
has no mode to lose. It runs on staged `.sol` files,
fails on high or worse by default, and takes
`args: [--fail-on, medium]` to tighten that.

This repo does not run its own hook: `examples/Vulnerable.sol` exists
on purpose and would fail every commit.

## This repo's CI

`.github/workflows/ci.yml`: unit tests on Python 3.11 / 3.12 / 3.13 (3.11 is the floor:
config parsing uses `tomllib`)
(including the MCP handshake and action runner tests), the example
expectations in `scripts/check_examples.py` (Vulnerable 13 findings —
4 critical, 6 high, 3 medium — Safe 0, exit codes 1 / 0 / 2), browser
scanner parity under Node, and a smoke job that runs the action itself
on both examples and checks the SARIF it produced.

What CI cannot prove: that the rules catch real-world bugs, or that a
clean contract is safe. It proves the tool still does what it claims
on the examples it claims it on.
