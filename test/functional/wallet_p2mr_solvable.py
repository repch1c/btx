#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/license/mit/.
"""Verify watch-only P2MR solvability and pre-selected cosigner P2MR inputs."""
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    find_vout_for_address,
)


class WalletP2MRSolvableTest(BitcoinTestFramework):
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

    def run_test(self):
        node = self.nodes[0]
        node.createwallet("miner")
        miner = node.get_wallet_rpc("miner")
        miner_addr = miner.getnewaddress("", "p2mr")
        self.generatetoaddress(node, 105, miner_addr)

        # Create 3 independent cosigner wallets and export one ML-DSA pubkey each.
        wallets = []
        pubkeys = []
        for idx in range(3):
            name = f"cosigner_{idx}"
            node.createwallet(name)
            w = node.get_wallet_rpc(name)
            addr = w.getnewaddress("", "p2mr")
            pk = w.getaddressinfo(addr)["pubkey"]
            wallets.append(w)
            pubkeys.append(pk)

        created_ms = node.createmultisig(2, pubkeys, {"address_type": "p2mr", "sort": True})
        ms_addr = created_ms["address"]
        ms_desc = created_ms["descriptor"]
        single_desc = node.getdescriptorinfo(f"mr({pubkeys[0]})")["descriptor"]
        single_addr = node.deriveaddresses(single_desc)[0]

        # Watch-only wallet importing both single-key mr(pk) and 2-of-3 mr(sortedmulti_pq(...)).
        node.createwallet(wallet_name="watchonly", disable_private_keys=True)
        wo = node.get_wallet_rpc("watchonly")
        res_wo = wo.importdescriptors([
            {"desc": single_desc, "timestamp": "now", "label": "wo_single"},
            {"desc": ms_desc, "timestamp": "now", "label": "wo_ms"},
        ])
        assert_equal([r["success"] for r in res_wo], [True, True])

        # Cosigner wallets 0 and 1 import the shared 2-of-3 multisig descriptor.
        for w in wallets[:2]:
            res = w.importdescriptors([{"desc": ms_desc, "timestamp": "now", "label": "shared_ms"}])
            assert_equal(res[0]["success"], True)

        # Locked cosigner wallet to verify Unlock needed error is preserved on pre-selected inputs.
        node.createwallet(wallet_name="locked_cosigner", passphrase="secret")
        locked = node.get_wallet_rpc("locked_cosigner")
        locked.walletpassphrase("secret", 60)
        res_locked = locked.importdescriptors([{"desc": ms_desc, "timestamp": "now", "label": "locked_ms"}])
        assert_equal(res_locked[0]["success"], True)
        locked.walletlock()

        # Fund single-key watch-only and 2-of-3 multisig addresses.
        tx_single = miner.sendtoaddress(single_addr, Decimal("1.0"))
        tx_ms = miner.sendtoaddress(ms_addr, Decimal("2.0"))
        self.generatetoaddress(node, 1, miner_addr)

        # 1. Watch-only wallet must report P2MR UTXOs as solvable=True, spendable=False, with desc.
        wo_unspent = wo.listunspent(1, 999999, [], True)
        assert_equal(len(wo_unspent), 2)
        for u in wo_unspent:
            assert_equal(u["solvable"], True)
            assert_equal(u["spendable"], False)
            assert "desc" in u and u["desc"].startswith("mr("), u

        # 2. Non-watch-only cosigner wallet must still report shared 2-of-3 multisig as (solvable=False, spendable=False)
        # in listunspent so automatic coin selection does not treat it as spendable.
        c0_unspent = wallets[0].listunspent(1, 999999, [ms_addr], True)
        assert_equal(len(c0_unspent), 1)
        assert_equal(c0_unspent[0]["solvable"], False)
        assert_equal(c0_unspent[0]["spendable"], False)

        # 3. Pre-selecting the known 2-of-3 multisig input in fundrawtransaction and walletcreatefundedpsbt
        # on unlocked cosigner_0 must work without requiring includeWatching=True.
        ms_vout = find_vout_for_address(node, tx_ms, ms_addr)
        dest = miner.getnewaddress("", "p2mr")
        raw = node.createrawtransaction(
            [{"txid": tx_ms, "vout": ms_vout}],
            [{dest: Decimal("1.5")}],
        )
        funded = wallets[0].fundrawtransaction(
            raw,
            {"inputs": [{"txid": tx_ms, "vout": ms_vout}], "changeAddress": ms_addr},
        )
        assert_greater = Decimal(str(funded["fee"])) > Decimal("0")
        assert assert_greater

        funded_psbt = wallets[0].walletcreatefundedpsbt(
            inputs=[{"txid": tx_ms, "vout": ms_vout}],
            outputs=[{dest: Decimal("1.5")}],
            options={"changeAddress": ms_addr},
        )
        signed_0 = wallets[0].walletprocesspsbt(funded_psbt["psbt"])
        assert_equal(signed_0["complete"], False)
        signed_1 = wallets[1].walletprocesspsbt(signed_0["psbt"])
        assert_equal(signed_1["complete"], True)
        finalized = node.finalizepsbt(signed_1["psbt"])
        assert_equal(finalized["complete"], True)
        tma = node.testmempoolaccept([finalized["hex"]])
        assert_equal(tma[0]["allowed"], True)

        # 4. Watch-only wallet with explicit includeWatching=False still rejects pre-selected input.
        single_vout = find_vout_for_address(node, tx_single, single_addr)
        raw_wo = node.createrawtransaction(
            [{"txid": tx_single, "vout": single_vout}],
            [{dest: Decimal("0.5")}],
        )
        assert_raises_rpc_error(
            -4,
            "Not solvable pre-selected input",
            wo.fundrawtransaction,
            raw_wo,
            {"inputs": [{"txid": tx_single, "vout": single_vout}], "includeWatching": False, "changeAddress": single_addr},
        )

        # 5. Locked wallet still refuses pre-selected input with Unlock needed.
        assert_raises_rpc_error(
            -13,
            "Error: Please enter the wallet passphrase with walletpassphrase first.",
            locked.fundrawtransaction,
            raw,
            {"inputs": [{"txid": tx_ms, "vout": ms_vout}], "changeAddress": ms_addr},
        )


if __name__ == "__main__":
    WalletP2MRSolvableTest(__file__).main()
