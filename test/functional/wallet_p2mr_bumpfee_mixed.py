#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Verify bumpfee and psbtbumpfee keep SLH-DSA inputs on mixed ML-DSA + SLH-DSA txs."""
from decimal import Decimal

from test_framework.script import OP_CHECKSIG_SLHDSA
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than


def vin_for(dec, utxo):
    return next(v for v in dec["vin"] if v["txid"] == utxo["txid"] and v["vout"] == utxo["vout"])


class WalletP2MRBumpfeeMixedTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.wallet_names = []
        self.extra_args = [[
            "-autoshieldcoinbase=0", "-modelnet=0", "-modelbind=off", "-txindex=1",
            "-regtestmatmulbindingheight=2147483647",
            "-regtestmatmulproductdigestheight=2147483647",
            "-regtestmatmulv4height=2147483647",
            "-regtestmatmulrequireproductpayload=0",
            "-fallbackfee=0.0001",
        ]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def make_mixed_tx(self, node, w, miner, miner_addr, u_ml, u_dual):
        psbt = w.walletcreatefundedpsbt(
            inputs=[
                {"txid": u_ml["txid"], "vout": u_ml["vout"]},
                {"txid": u_dual["txid"], "vout": u_dual["vout"]},
            ],
            outputs=[{miner_addr: Decimal("1.0")}],
            options={"preferred_pq_algo": "slh_dsa_128s", "replaceable": True},
        )["psbt"]
        proc = w.walletprocesspsbt(psbt, {"preferred_pq_algo": "slh_dsa_128s"})
        assert_equal(proc["complete"], True)
        txid = node.sendrawtransaction(proc["hex"])
        dec = node.getrawtransaction(txid, True)
        assert_equal(len(dec["vin"]), 2)
        assert len(bytes.fromhex(vin_for(dec, u_ml)["txinwitness"][0])) in (2420, 2421)
        assert len(bytes.fromhex(vin_for(dec, u_dual)["txinwitness"][0])) in (7856, 7857)
        return txid

    def run_test(self):
        node = self.nodes[0]
        node.createwallet("miner")
        miner = node.get_wallet_rpc("miner")
        miner_addr = miner.getnewaddress("", "p2mr")
        self.generatetoaddress(node, 110, miner_addr)

        node.createwallet("mix")
        w = node.get_wallet_rpc("mix")

        def fund_pair():
            dual_a = w.getnewaddress("", "p2mr")
            pk_ml = w.exportpqkey(dual_a)["pubkey"]
            ml_desc = node.getdescriptorinfo(f"mr({pk_ml})")["descriptor"]
            ml_a = node.deriveaddresses(ml_desc)[0]
            assert_equal(w.importdescriptors([{"desc": ml_desc, "timestamp": 0}])[0]["success"], True)
            miner.sendtoaddress(ml_a, Decimal("2.0"))
            miner.sendtoaddress(dual_a, Decimal("2.0"))
            self.generatetoaddress(node, 1, miner_addr)
            utxos = w.listunspent()
            u_ml = next(u for u in utxos if u["address"] == ml_a)
            u_dual = next(u for u in utxos if u["address"] == dual_a)
            return u_ml, u_dual

        # 1. Default bumpfee on mixed ML-DSA + SLH-DSA tx must succeed and keep SLH-DSA on u_dual.
        u_ml, u_dual = fund_pair()
        txid1 = self.make_mixed_tx(node, w, miner, miner_addr, u_ml, u_dual)
        bump1 = w.bumpfee(txid1)
        assert_greater_than(Decimal(str(bump1["fee"])), Decimal(str(bump1["origfee"])))
        dec1 = node.getrawtransaction(bump1["txid"], True)
        assert len(bytes.fromhex(vin_for(dec1, u_ml)["txinwitness"][0])) in (2420, 2421)
        assert len(bytes.fromhex(vin_for(dec1, u_dual)["txinwitness"][0])) in (7856, 7857)
        self.generatetoaddress(node, 1, miner_addr)

        # 2. psbtbumpfee with omitted fee_rate on mixed tx must preserve SLH-DSA leaf and pass mempool accept.
        u_ml2, u_dual2 = fund_pair()
        txid2 = self.make_mixed_tx(node, w, miner, miner_addr, u_ml2, u_dual2)
        pb2 = w.psbtbumpfee(txid2)
        assert_equal(pb2.get("errors", []), [])
        assert_greater_than(Decimal(str(pb2["fee"])), Decimal(str(pb2["origfee"])))
        proc2 = w.walletprocesspsbt(pb2["psbt"])
        assert_equal(proc2["complete"], True)
        tma2 = node.testmempoolaccept([proc2["hex"]])
        assert_equal(tma2[0]["allowed"], True)
        dec2 = node.decoderawtransaction(proc2["hex"])
        v_dual2 = vin_for(dec2, u_dual2)
        assert len(bytes.fromhex(v_dual2["txinwitness"][0])) in (7856, 7857)
        assert_equal(bytes.fromhex(v_dual2["txinwitness"][1])[-1], int(OP_CHECKSIG_SLHDSA))

        # 3. bumpfee with explicit fee_rate must NOT downgrade SLH-DSA input to ML-DSA.
        bump3 = w.bumpfee(txid2, {"fee_rate": 25})
        dec3 = node.getrawtransaction(bump3["txid"], True)
        assert len(bytes.fromhex(vin_for(dec3, u_ml2)["txinwitness"][0])) in (2420, 2421)
        assert len(bytes.fromhex(vin_for(dec3, u_dual2)["txinwitness"][0])) in (7856, 7857)
        assert_equal(bytes.fromhex(vin_for(dec3, u_dual2)["txinwitness"][1])[-1], int(OP_CHECKSIG_SLHDSA))


if __name__ == "__main__":
    WalletP2MRBumpfeeMixedTest(__file__).main()
