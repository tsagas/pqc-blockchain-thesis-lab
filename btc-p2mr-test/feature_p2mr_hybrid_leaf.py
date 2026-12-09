#!/usr/bin/env python3
# Thesis lab test. Written against btq-core v0.5.0-testnet (commit 14752190a).
# Modelled on test/functional/feature_p2mr_dilithium_multisig.py.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Hybrid (Schnorr AND Dilithium) leaves inside BIP360 P2MR: spend test.

Purpose (thesis verification items V-5 and Experiment 3):

  1. Does a P2MR tapscript leaf that requires BOTH a BIP340 Schnorr signature
     and a Dilithium2 signature work end to end on regtest?

         <dilithium_pubkey> OP_CHECKSIGDILITHIUMVERIFY <xonly_pubkey> OP_CHECKSIG

     (the same script BTQ draft PR #249 uses for its opt-in hybrid leaf; this
     test needs no wallet support, it builds the output and the spend by hand)

  2. Is the AND enforced? Dropping, corrupting, swapping or replaying either
     signature must be rejected, and the correct spend must still succeed on
     the SAME output afterwards (so rejections are about signatures, not fees
     or a broken harness).

  3. Does a depth-zero (single-leaf) tree behave as a normal script-enforced
     output (BTQ) or as anyone-can-spend (BIP-360 v0.12.0)?

  4. What do the spends cost? Size, weight and witness composition are logged
     and written to a JSON file for Chapter 7.

Every spend is built with a depth-one tree (hybrid leaf plus a pure-Dilithium
recovery leaf), the shape BIP-360 v0.12.x requires for a non-trivial output,
except the explicit depth-zero probe in step 3.

Controls come first: a pure Schnorr leaf and a pure Dilithium leaf must spend.
If a control fails, the harness is wrong or the node lacks that feature;
that is not a hybrid result.

Run (after building btq-core at the pinned tag; needs a C compiler because the
Dilithium helper compiles BTQ's own reference sources):

    test/functional/feature_p2mr_hybrid_leaf.py

Optional: BTQ_HYBRID_METRICS_OUT=/path/metrics.json to choose where the JSON goes.
"""

import json
import os

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.dilithium import DilithiumKey, dilithium_available
from test_framework.key import compute_xonly_pubkey, sign_schnorr
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    SEQUENCE_FINAL,
)
from test_framework.script import (
    CScript,
    OP_CHECKSIG,
    OP_CHECKSIGDILITHIUM,
    OP_CHECKSIGDILITHIUMVERIFY,
    SIGHASH_ALL,
    TaprootSignatureHash,
    p2mr_construct,
)
from test_framework.test_framework import BTQTestFramework, SkipTest
from test_framework.wallet import MiniWallet

FUND_SATS = 200_000
SPEND_SATS = 180_000


# --------------------------------------------------------------------------
# Pure helpers (no node needed, so they can be checked offline)
# --------------------------------------------------------------------------
def schnorr_keypair(tag):
    """Deterministic BIP340 key: (32-byte secret, 32-byte x-only pubkey)."""
    secret = bytes([tag]) * 32
    xonly, _negated = compute_xonly_pubkey(secret)
    return secret, xonly


def hybrid_leaf(dilithium_pub, xonly):
    return CScript([dilithium_pub, OP_CHECKSIGDILITHIUMVERIFY, xonly, OP_CHECKSIG])


def schnorr_leaf(xonly):
    return CScript([xonly, OP_CHECKSIG])


def dilithium_leaf(dilithium_pub):
    return CScript([dilithium_pub, OP_CHECKSIGDILITHIUM])


def build_spend_tx(fund, spk):
    tx = CTransaction()
    tx.nVersion = 2
    tx.vin = [CTxIn(COutPoint(int(fund['txid'], 16), fund['sent_vout']), b'', SEQUENCE_FINAL)]
    tx.vout = [CTxOut(SPEND_SATS, spk)]
    return tx


def leaf_sighash(tx, leaf, fund_spk):
    """BIP341 tapscript sighash (SIGHASH_ALL) of `tx` for the given P2MR leaf."""
    spent = [CTxOut(FUND_SATS, fund_spk)]
    return TaprootSignatureHash(
        tx, spent, SIGHASH_ALL,
        input_index=0,
        scriptpath=True,
        script=bytes(leaf.script),
        leaf_ver=leaf.version,
    )


def schnorr_sig(secret, sighash):
    return sign_schnorr(secret, sighash) + bytes([SIGHASH_ALL])      # 65 bytes


def dilithium_sig(key, sighash):
    return key.sign(sighash) + bytes([SIGHASH_ALL])                  # 2,421 bytes


def attach_witness(tx, leaf, exec_items):
    """Witness = exec items (bottom to top), leaf script, control block."""
    control_block = bytes([leaf.version | 1]) + leaf.merklebranch
    wit = CTxInWitness()
    wit.scriptWitness.stack = list(exec_items) + [bytes(leaf.script), control_block]
    tx.wit.vtxinwit = [wit]
    tx.rehash()
    return tx


# --------------------------------------------------------------------------
class P2MRHybridLeafTest(BTQTestFramework):

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # Same flag BTQ's own P2MR spend tests use. A final informational probe
        # restarts the node with default relay policy.
        self.extra_args = [['-acceptnonstdtxn=1']]

    def skip_test_if_missing_module(self):
        if not dilithium_available():
            raise SkipTest("could not build the Dilithium reference library (needs a C compiler)")

    # ------------------------------------------------------------ plumbing
    def run_test(self):
        self.node = self.nodes[0]
        self.wallet = MiniWallet(self.node)
        self.generate(self.wallet, COINBASE_MATURITY + 30)
        self.metrics = []
        self.findings = {}

        # Deterministic keys.
        self.dil_main = DilithiumKey(seed=bytes([0x11]) * 32)
        self.dil_recovery = DilithiumKey(seed=bytes([0x12]) * 32)
        self.dil_wrong = DilithiumKey(seed=bytes([0x13]) * 32)
        self.sch_main_sec, self.sch_main_pub = schnorr_keypair(0x21)
        self.sch_wrong_sec, _ = schnorr_keypair(0x22)

        self.test_controls()
        self.test_hybrid()
        self.test_depth_zero()       # last: reports, then asserts the expected BTQ behaviour
        self.write_metrics()
        self.probe_default_policy()  # informational only, never fails the test
        self.log.info("Hybrid-leaf lab test finished.")

    def fund(self, spk):
        f = self.wallet.send_to(from_node=self.node, scriptPubKey=spk, amount=FUND_SATS)
        self.generate(self.node, 1)
        return f

    def send(self, tx):
        try:
            txid = self.node.sendrawtransaction(hexstring=tx.serialize().hex(), maxfeerate=0)
            return {'accepted': True, 'txid': txid, 'error': ''}
        except Exception as e:  # noqa: BLE001
            return {'accepted': False, 'txid': '', 'error': str(e)}

    def spend(self, fund, p2mr, leaf_name, make_items, sighash_leaf_name=None):
        """Build, sign (via make_items) and submit one spend of `leaf_name`.

        make_items(sighash) -> exec items. The sighash is computed for
        `sighash_leaf_name` (default: the leaf being spent), which lets a test
        sign for a different leaf than the one it spends (replay test).
        """
        leaf = p2mr.leaves[leaf_name]
        sh_leaf = p2mr.leaves[sighash_leaf_name or leaf_name]
        tx = build_spend_tx(fund, p2mr.scriptPubKey)
        sighash = leaf_sighash(tx, sh_leaf, p2mr.scriptPubKey)
        attach_witness(tx, leaf, make_items(sighash))
        res = self.send(tx)
        res['tx'] = tx
        return res

    def mine_and_verify(self, txid):
        block_hash = self.generate(self.node, 1)[0]
        assert txid in self.node.getblock(block_hash)['tx'], "spend not mined"

    def record(self, label, depth, res):
        tx = res['tx']
        with_w = len(tx.serialize())
        without_w = len(tx.serialize_without_witness())
        m = {
            'label': label,
            'tree_depth': depth,
            'txid': res['txid'],
            'total_bytes': with_w,
            'witness_bytes': with_w - without_w - 2,   # minus segwit marker and flag
            'witness_items_bytes': [len(x) for x in tx.wit.vtxinwit[0].scriptWitness.stack],
        }
        try:
            dec = self.node.decoderawtransaction(tx.serialize().hex())
            m.update({'node_size': dec.get('size'), 'node_vsize': dec.get('vsize'),
                      'node_weight': dec.get('weight')})
        except Exception as e:  # noqa: BLE001
            m['decode_error'] = str(e)
        self.metrics.append(m)
        self.log.info("  METRIC " + json.dumps(m))

    def expect_reject(self, label, res):
        assert not res['accepted'], f"MUST BE REJECTED but was accepted: {label}"
        self.log.info(f"  rejected ({label}): {res['error'][:110]}")

    # ---------------------------------------------------------------- tests
    def test_controls(self):
        self.log.info("CONTROLS: pure Schnorr leaf and pure Dilithium leaf in a depth-one P2MR tree")
        p2mr = p2mr_construct([
            ("schnorr", schnorr_leaf(self.sch_main_pub)),
            ("dil", dilithium_leaf(self.dil_main.pubkey)),
        ])
        fund = self.fund(p2mr.scriptPubKey)
        r = self.spend(fund, p2mr, "schnorr",
                       lambda sh: [schnorr_sig(self.sch_main_sec, sh)])
        assert r['accepted'], f"CONTROL FAILED (pure Schnorr leaf): {r['error']}"
        self.mine_and_verify(r['txid'])
        self.record("control_schnorr_leaf", 1, r)

        fund = self.fund(p2mr.scriptPubKey)
        r = self.spend(fund, p2mr, "dil",
                       lambda sh: [dilithium_sig(self.dil_main, sh)])
        assert r['accepted'], f"CONTROL FAILED (pure Dilithium leaf): {r['error']}"
        self.mine_and_verify(r['txid'])
        self.record("control_dilithium_leaf", 1, r)

    def test_hybrid(self):
        self.log.info("HYBRID: <dil_pk> CHECKSIGDILITHIUMVERIFY <xonly> CHECKSIG, plus a Dilithium recovery leaf")
        hybrid = hybrid_leaf(self.dil_main.pubkey, self.sch_main_pub)
        recovery = dilithium_leaf(self.dil_recovery.pubkey)
        p2mr = p2mr_construct([("hybrid", hybrid), ("recovery", recovery)])
        fund = self.fund(p2mr.scriptPubKey)

        def good(sh):
            # Witness order, bottom to top: Schnorr signature, then Dilithium
            # signature. The script pushes the Dilithium pubkey and checks that
            # pair first, which leaves the Schnorr signature for OP_CHECKSIG.
            return [schnorr_sig(self.sch_main_sec, sh), dilithium_sig(self.dil_main, sh)]

        self.log.info("  negative cases, all against the SAME funded output")
        self.expect_reject("Dilithium signature missing",
                           self.spend(fund, p2mr, "hybrid",
                                      lambda sh: [schnorr_sig(self.sch_main_sec, sh), b'']))
        self.expect_reject("Schnorr signature missing",
                           self.spend(fund, p2mr, "hybrid",
                                      lambda sh: [b'', dilithium_sig(self.dil_main, sh)]))
        self.expect_reject("both signatures missing",
                           self.spend(fund, p2mr, "hybrid", lambda sh: [b'', b'']))
        self.expect_reject("Dilithium signature from the wrong key",
                           self.spend(fund, p2mr, "hybrid",
                                      lambda sh: [schnorr_sig(self.sch_main_sec, sh),
                                                  dilithium_sig(self.dil_wrong, sh)]))
        self.expect_reject("Schnorr signature from the wrong key",
                           self.spend(fund, p2mr, "hybrid",
                                      lambda sh: [schnorr_sig(self.sch_wrong_sec, sh),
                                                  dilithium_sig(self.dil_main, sh)]))
        self.expect_reject("signatures in the wrong order",
                           self.spend(fund, p2mr, "hybrid",
                                      lambda sh: [dilithium_sig(self.dil_main, sh),
                                                  schnorr_sig(self.sch_main_sec, sh)]))
        # Replay: both signatures are valid, but over the sighash of the
        # SIBLING leaf. The tapleaf hash is inside the sighash, so this must fail.
        # This is the evidence for the thesis claim that leaf binding gives the
        # two components implicit cross-binding (Section 5.1).
        self.expect_reject("valid signatures over the sibling leaf's sighash (replay)",
                           self.spend(fund, p2mr, "hybrid", good, sighash_leaf_name="recovery"))

        self.log.info("  the correct spend must still work on the same output")
        r = self.spend(fund, p2mr, "hybrid", good)
        assert r['accepted'], f"HYBRID SPEND REJECTED: {r['error']}"
        self.mine_and_verify(r['txid'])
        self.record("hybrid_leaf_schnorr_and_dilithium", 1, r)
        self.findings['hybrid_leaf_spend_works'] = True
        self.findings['hybrid_and_enforced'] = True   # all seven negatives were rejected above

        self.log.info("  recovery (pure Dilithium) leaf of the same tree still spends")
        fund2 = self.fund(p2mr.scriptPubKey)
        r2 = self.spend(fund2, p2mr, "recovery",
                        lambda sh: [dilithium_sig(self.dil_recovery, sh)])
        assert r2['accepted'], f"RECOVERY LEAF SPEND REJECTED: {r2['error']}"
        self.mine_and_verify(r2['txid'])
        self.record("recovery_dilithium_leaf_in_hybrid_tree", 1, r2)

    def test_depth_zero(self):
        self.log.info("DEPTH ZERO (V-5): single-leaf tree, spend WITHOUT any signature")
        leaf_script = dilithium_leaf(self.dil_main.pubkey)
        p2mr = p2mr_construct([("only", leaf_script)])
        fund = self.fund(p2mr.scriptPubKey)
        r = self.spend(fund, p2mr, "only", lambda sh: [])
        anyone_can_spend = r['accepted']
        self.findings['depth_zero_anyone_can_spend'] = anyone_can_spend
        self.log.info(f"  RESULT depth-zero_anyone_can_spend={anyone_can_spend}"
                      f" ({'BIP-360 v0.12.0 behaviour' if anyone_can_spend else 'script-enforced, NOT the v0.12.0 rule'})")
        if anyone_can_spend:
            self.mine_and_verify(r['txid'])
        else:
            self.log.info(f"  rejected: {r['error'][:110]}")
            self.log.info("  the same output must spend with a valid Dilithium signature")
            r2 = self.spend(fund, p2mr, "only", lambda sh: [dilithium_sig(self.dil_main, sh)])
            assert r2['accepted'], f"depth-zero spend with valid signature rejected: {r2['error']}"
            self.mine_and_verify(r2['txid'])
            self.record("depth_zero_dilithium_leaf", 0, r2)
        # Source review (13-15 Oct 2026) predicts script enforcement: btq-core has no
        # "m == 0, succeed immediately" step. If this fires, the node DOES implement
        # the BIP-360 v0.12.0 rule and the thesis text (Sections 3.2, 5.2, V-5) changes.
        assert not anyone_can_spend, \
            "UNEXPECTED: depth-zero tree spent with no signature (node implements BIP-360 v0.12.0 rule)"

    # -------------------------------------------------------------- outputs
    def write_metrics(self):
        out = os.environ.get("BTQ_HYBRID_METRICS_OUT", "hybrid_leaf_metrics.json")
        try:
            with open(out, "w", encoding="utf-8") as f:
                json.dump({'node_version_note': 'btq-core v0.5.0-testnet (verify with btqd --version)',
                           'findings': self.findings, 'metrics': self.metrics}, f, indent=2)
            self.log.info(f"Metrics written to {os.path.abspath(out)}")
        except Exception as e:  # noqa: BLE001
            self.log.warning(f"Could not write metrics file: {e}")
        self.log.info("SUMMARY " + json.dumps(self.findings))

    def probe_default_policy(self):
        """Informational: is a hybrid-leaf spend relayable under DEFAULT policy?"""
        self.log.info("POLICY PROBE (informational): hybrid spend under default relay policy")
        try:
            self.restart_node(0, extra_args=[])
            self.node = self.nodes[0]
            p2mr = p2mr_construct([
                ("hybrid", hybrid_leaf(self.dil_main.pubkey, self.sch_main_pub)),
                ("recovery", dilithium_leaf(self.dil_recovery.pubkey)),
            ])
            fund = self.fund(p2mr.scriptPubKey)
            leaf = p2mr.leaves["hybrid"]
            tx = build_spend_tx(fund, p2mr.scriptPubKey)
            sh = leaf_sighash(tx, leaf, p2mr.scriptPubKey)
            attach_witness(tx, leaf, [schnorr_sig(self.sch_main_sec, sh), dilithium_sig(self.dil_main, sh)])
            res = self.node.testmempoolaccept(rawtxs=[tx.serialize().hex()], maxfeerate=0)
            self.log.info("  POLICY_RESULT " + json.dumps(res))
        except Exception as e:  # noqa: BLE001
            self.log.warning(f"  policy probe inconclusive: {e}")


if __name__ == '__main__':
    P2MRHybridLeafTest().main()
