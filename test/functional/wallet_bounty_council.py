#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A bounty council whose members keep their keys in their own wallets.

A lot is funded for a 2-of-3 council. Each member has one key, so no wallet
alone can pay the winner: each signs the award and passes the result on.
"""

from decimal import Decimal

from test_framework.psbt import PSBT
from test_framework.script import SIGHASH_ALL
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

PRINCIPAL = 500_000_000
FEE = 1_000_000
PSBT_IN_P2MR_PQ_SIG = 0x1b


class BountyCouncilTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-modelnet=0", "-autoshieldcoinbase=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        names = ("funder", "anna", "ben", "cora", "winner")
        for name in names:
            node.createwallet(wallet_name=name)
        funder, anna, ben, cora, winner = (node.get_wallet_rpc(name) for name in names)
        address = funder.getnewaddress()
        self.generatetoaddress(node, 105, address)
        council = [w.exportpqkey(w.getnewaddress())["key"] for w in (anna, ben, cora)]

        award_height = node.getblockcount() + 5
        plan = funder.preparebountyfunding({
            "principal_atoms": str(PRINCIPAL), "council_keys": council, "threshold": 2,
            "award_height": award_height, "refund_height": award_height + 50,
        })
        signed = funder.signbountyfunding(plan)
        sent = funder.submitbountyfunding(signed)
        assert_equal(sent["submitted"], True)
        vout = next(o["n"] for o in node.decoderawtransaction(signed["hex"])["vout"]
                    if o["scriptPubKey"]["hex"] == plan["output_script"])
        self.generatetoaddress(node, 6, address)
        target = winner.getnewaddress()
        award = {**{k: plan[k] for k in ("council_keys", "threshold", "award_height", "refund_height", "refund_key")},
                 "outpoint": f"{sent['txid']}:{vout}", "destination": target,
                 "principal_atoms": str(PRINCIPAL), "fee_atoms": str(FEE)}

        self.log.info("Every council member can prepare the award, another wallet cannot")
        for member in (anna, ben, cora):
            assert_equal(member.preparebountyaward(award)["complete"], False)
        for call in ("preparebountyaward", "signbountyaward"):
            assert_raises_rpc_error(-4, "wallet holds 0 of 2 required council keys", getattr(funder, call), award)

        self.log.info("One signature is not enough, and signing twice does not change that")
        first = anna.signbountyaward(award)
        for result in (first, anna.signbountyaward(first)):
            assert_equal(result["complete"], False)
            assert_equal(result["signatures"], 1)
            assert "hex" not in result and "signed_hex" not in result

        self.log.info("A changed award, and a broken psbt, are refused")
        changed = {**first, "destination": ben.getnewaddress()}
        assert_raises_rpc_error(-4, "psbt is not for this award", ben.signbountyaward, changed)
        assert_raises_rpc_error(-4, "psbt is not for this award", ben.signbountyaward, {**first, "fee_atoms": str(FEE + 1)})
        assert_raises_rpc_error(-4, "psbt: ", ben.signbountyaward, {**first, "psbt": "AAAA"})

        self.log.info("A signature that is not valid does not count")
        psbt = PSBT.from_base64(first["psbt"])
        damaged = 0
        for key, value in psbt.i[0].map.items():
            if isinstance(key, bytes) and len(value) >= 2420:
                psbt.i[0].map[key] = value[:-1] + bytes([value[-1] ^ 1]) if len(value) == 2420 else bytes([value[0] ^ 1]) + value[1:]
                damaged += 1
        assert damaged
        broken = ben.signbountyaward({**first, "psbt": psbt.to_base64()})
        assert_equal((broken["complete"], broken["signatures"]), (False, 1))

        self.log.info("Only a signature that covers the whole award counts")
        unsigned = PSBT.from_base64(first["psbt"])
        own = [key for key in unsigned.i[0].map if isinstance(key, bytes) and key[0] == PSBT_IN_P2MR_PQ_SIG]
        assert_equal(len(own), 1)
        del unsigned.i[0].map[own[0]]
        for sighash in ("NONE", "SINGLE", "ALL|ANYONECANPAY", "NONE|ANYONECANPAY", "SINGLE|ANYONECANPAY"):
            other = anna.walletprocesspsbt(unsigned.to_base64(), True, sighash)["psbt"]
            assert len(PSBT.from_base64(other).i[0].map[own[0]]) > 2420
            result = ben.signbountyaward({**first, "psbt": other})
            assert_equal((sighash, result["complete"], result.get("signatures")), (sighash, False, 1))
            assert own[0] not in PSBT.from_base64(result["psbt"]).i[0].map
            # The member who made it signs again, for the whole award.
            again = PSBT.from_base64(anna.signbountyaward({**first, "psbt": other})["psbt"])
            assert_equal(again.i[0].map[own[0]][-1], SIGHASH_ALL)
        default = anna.walletprocesspsbt(unsigned.to_base64(), True, "DEFAULT")["psbt"]
        assert_equal(len(PSBT.from_base64(default).i[0].map[own[0]]), 2420)
        assert_equal(ben.signbountyaward({**first, "psbt": default})["complete"], True)

        self.log.info("The second member completes the award, and it pays the winner")
        second = cora.signbountyaward(first)
        assert_equal(second["complete"], True)
        assert "psbt" not in second
        assert_equal(cora.inspectbountyaward(second)["selected_path"], "award")
        paid = cora.submitbountyaward({"hex": second["hex"]})
        assert_equal((paid["submitted"], paid["error"]), (True, ""))
        self.generatetoaddress(node, 1, address)
        assert_equal(winner.getreceivedbyaddress(target), Decimal(PRINCIPAL - FEE) / 100_000_000)


if __name__ == "__main__":
    BountyCouncilTest(__file__).main()
