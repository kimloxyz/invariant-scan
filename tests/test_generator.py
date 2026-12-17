import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from invariant_generator import (Builder, Param, emit_tests,  # noqa: E402
                                 parse_contracts, synth)
from invariant_scan import ScanConfig, Scanner, main  # noqa: E402


def emit(name, tmp):
    emit_tests([ROOT / "examples" / name], Path(tmp))
    return next(Path(tmp).glob("*.invariant.t.sol")).read_text()


class TestParsing(unittest.TestCase):
    def test_slots_and_packing(self):
        c = parse_contracts("""
            contract T {
                mapping(address => uint256) public balances;
                address public owner;
                bool public paused;
                uint256 public constant CAP = 1;
                uint256 public total;
                function f() external {}
            }""")[0]
        slots = {v.name: (v.slot, v.offset) for v in c.vars}
        self.assertEqual(slots["balances"], (0, 0))
        self.assertEqual(slots["owner"], (1, 0))
        self.assertEqual(slots["paused"], (1, 20))   # packed after address
        self.assertEqual(slots["CAP"], (None, 0))    # constant: no slot
        self.assertEqual(slots["total"], (2, 0))
        self.assertFalse(c.var("paused").seedable)   # whole-slot store unsafe

    def test_interfaces_and_abstract_skipped(self):
        src = ("interface I { function mint(address a, uint256 x) external; }"
               "abstract contract A { uint256 public x; }"
               "contract B { uint256 public y; }")
        self.assertEqual([c.name for c in parse_contracts(src)], ["B"])

    def test_signatures_and_synth(self):
        c = parse_contracts("""
            contract T {
                function f(address payable to, uint x, bytes calldata d) external {}
                function g(Thing t) external {}
            }""")[0]
        self.assertEqual(c.fn("f").signature, "f(address,uint256,bytes)")
        self.assertIsNone(synth(Param("Thing")))     # custom type: no guess
        self.assertEqual(synth(Param("bytes4")), "bytes4(uint32(1))")


class TestExamples(unittest.TestCase):
    def test_vulnerable_wires_every_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = emit("Vulnerable.sol", tmp)
        for i in range(1, 12):
            self.assertIn(f"test_IS{i:03d}_", text)
        self.assertIn("function invariant_supplyMatchesOwnerMints", text)
        self.assertIn("function invariant_treasuryNeverZero", text)
        self.assertIn("contract VulnerableVaultHandler", text)
        self.assertIn("ghostMinted", text)
        self.assertNotIn("forge-std/", text)   # no lib/ install step
        self.assertIn("detector findings: 13", text)

    def test_safe_gets_the_same_core_suite(self):
        # The point of surface-driven generation: the fixed contract is not
        # handed an empty file to "pass".
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            vuln, safe = emit("Vulnerable.sol", a), emit("Safe.sol", b)
        core = ["test_IS001_failedPayoutMustNotDebit",
                "test_IS002_balanceDebitedBeforePayout",
                "test_IS007_zeroAddressReverts_setTreasury",
                "test_IS008_loopGasBounded_distribute",
                "test_IS009_firstDepositorCannotRoundVictimToZero",
                "test_IS010_signatureReplayReverts_claim",
                "test_IS011_strangerCannot_mint",
                "invariant_supplyMatchesOwnerMints",
                "invariant_treasuryNeverZero"]
        for name in core:
            self.assertIn(name, vuln)
            self.assertIn(name, safe)
        self.assertIn("detector findings: 0", safe)

    def test_seeds_are_verified_by_readback(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = emit("Safe.sol", tmp)
        self.assertIn("ownerSeeded = target.owner() == owner;", text)
        self.assertIn("if (target.balances(address(receiver)) != 2 ether) "
                      "vm.skip(true);", text)

    def test_import_path_is_relative_to_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"; src.mkdir()
            (src / "T.sol").write_text(
                "contract T { address public owner;"
                " function mint(address a, uint256 x) external {} }")
            emit_tests([src / "T.sol"], Path(tmp) / "test")
            text = (Path(tmp) / "test" / "T.invariant.t.sol").read_text()
        self.assertIn('from "../src/T.sol"', text)


class TestHonestTodos(unittest.TestCase):
    SRC = """
        // SPDX-License-Identifier: MIT
        pragma solidity ^0.8.24;
        interface P { function slot0() external view returns (uint160, int24); }
        contract Odd {
            P public pool;
            function price() external view returns (uint256) {
                (uint160 x, ) = pool.slot0();
                return x;
            }
            function convertToShares(uint256 a) public view returns (uint256) {
                return a;
            }
        }"""

    def test_unwireable_shapes_skip_with_a_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "Odd.sol"; f.write_text(self.SRC)
            reports = emit_tests([f], Path(tmp) / "out")
            text = (Path(tmp) / "out" / "Odd.invariant.t.sol").read_text()
        self.assertIn("function test_TODO_IS006", text)
        self.assertIn("function test_TODO_IS009", text)
        self.assertIn("NOT WIRED, deliberately skipped", text)
        self.assertIn("2 skipped TODOs", reports[0])

    def test_custom_constructor_types_are_a_loud_todo(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "T.sol"
            f.write_text("contract T { constructor(Thing t) {} "
                         "function mint(address a, uint256 x) external {} }")
            emit_tests([f], Path(tmp) / "out")
            text = (Path(tmp) / "out" / "T.invariant.t.sol").read_text()
        self.assertIn("TODO: constructor takes types we cannot synthesise", text)


class TestCli(unittest.TestCase):
    def test_emit_tests_exits_zero_and_refuses_foreign_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            args = [str(ROOT / "examples/Vulnerable.sol"),
                    "--emit-tests", str(out), "--no-config"]
            self.assertEqual(main(args), 0)          # findings are the input
            self.assertEqual(main(args), 0)          # own file: regenerate
            target = out / "VulnerableVault.invariant.t.sol"
            target.write_text("// hand written\n")
            self.assertEqual(main(args), 2)          # not ours any more
            self.assertEqual(main(args + ["--force"]), 0)

    def test_config_ignores_reach_the_generator(self):
        p = ROOT / "examples/Vulnerable.sol"
        findings = Scanner(p, p.read_text()).scan()
        b = Builder(parse_contracts(p.read_text())[0], findings,
                    ScanConfig(ignore_rules=frozenset({"IS005"})).ignore_rules)
        b.build()
        self.assertNotIn("IS005", {x.rule for x in b.probes})


FORGE = shutil.which("forge") or str(Path.home() / ".foundry/bin/forge")


@unittest.skipUnless(Path(FORGE).exists(), "forge not installed")
class TestForgeProof(unittest.TestCase):
    """The bar: fails on the vulnerable example, passes on the fix."""

    def test_proof_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "proof.txt"
            r = subprocess.run(
                ["bash", str(ROOT / "proof/run_proof.sh")],
                capture_output=True, text=True,
                env={**os.environ, "PROOF_OUT": str(out), "FORGE": FORGE})
            text = out.read_text()
        self.assertEqual(r.returncode, 0, r.stdout[-3000:] + r.stderr)
        self.assertIn("PROOF OK", text)
        self.assertIn("0 passed; 13 failed; 0 skipped", text)   # vulnerable
        self.assertIn("8 passed; 0 failed; 1 skipped", text)    # safe + IS010
        self.assertIn("invariants broken", text)

    def test_generated_code_compiles_beyond_the_examples(self):
        # Constructor arguments, balanceOf instead of balances, an
        # unguarded pause, and a contract with almost no surface.
        staking = """
            // SPDX-License-Identifier: MIT
            pragma solidity ^0.8.24;
            contract Staking {
                address public owner;
                address public treasury;
                uint256 public totalSupply;
                uint256 public totalAssets;
                mapping(address => uint256) public balanceOf;
                address[] public stakers;
                constructor(address treasury_) {
                    owner = msg.sender; treasury = treasury_;
                }
                function withdraw(uint256 a) external {
                    require(balanceOf[msg.sender] >= a);
                    balanceOf[msg.sender] -= a;
                    (bool ok, ) = msg.sender.call{value: a}("");
                    require(ok);
                }
                function mint(address to, uint256 x) external {
                    require(msg.sender == owner); totalSupply += x;
                    balanceOf[to] += x;
                }
                function setTreasury(address n) external {
                    require(msg.sender == owner);
                    require(n != address(0)); treasury = n;
                }
                function pause() external {}
                function convertToShares(uint256 a) public view returns (uint256) {
                    return a * (totalSupply + 1) / (totalAssets + 1);
                }
                function distribute(uint256 start) external {
                    for (uint256 i = start; i < stakers.length; i++) {
                        balanceOf[stakers[i]] += 1;
                    }
                }
            }
            contract Plain {
                uint256 public x;
                function bump(uint256 v) external { x += v; }
            }"""
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            (proj / "src").mkdir()
            (proj / "src/Staking.sol").write_text(staking)
            emit_tests([proj / "src/Staking.sol"], proj / "test")
            self.assertEqual(len(list((proj / "test").glob("*.sol"))), 2)
            (proj / "foundry.toml").write_text(
                '[profile.default]\nsrc="src"\ntest="test"\nout="out"\n'
                'solc="0.8.24"\n')
            r = subprocess.run([FORGE, "build"], cwd=proj,
                               capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
