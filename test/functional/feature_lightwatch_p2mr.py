#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Verify that lightwatch accepts public P2MR descriptors and refuses private ones."""

import json
import subprocess
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class LightWatchP2MRTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.wallet_names = []
        self.extra_args = [[
            "-autoshieldcoinbase=0", "-modelnet=0", "-modelbind=off", "-blockfilterindex=1",
            "-regtestmatmulbindingheight=2147483647",
            "-regtestmatmulproductdigestheight=2147483647",
            "-regtestmatmulv4height=2147483647",
            "-regtestmatmulrequireproductpayload=0",
        ]]

    def run_test(self):
        node = self.nodes[0]
        node.createwallet("keys")
        w = node.get_wallet_rpc("keys")
        addr1 = w.getnewaddress("", "p2mr")
        addr2 = w.getnewaddress("", "p2mr")
        pk1 = w.exportpqkey(addr1)["pubkey"]
        pk2 = w.exportpqkey(addr2)["pubkey"]
        slh1 = w.exportpqkey(addr1, "slh-dsa-shake-128s")["pubkey"]

        d_ml = node.getdescriptorinfo(f"mr({pk1})")["descriptor"]
        d_slh = node.getdescriptorinfo(f"mr(pk_slh({slh1}))")["descriptor"]
        d_ms = node.getdescriptorinfo(f"mr(multi_pq(1,{pk1},{pk2}))")["descriptor"]
        a_ml = node.deriveaddresses(d_ml)[0]
        a_slh = node.deriveaddresses(d_slh)[0]

        self.generatetoaddress(node, 1, a_ml)
        self.generatetoaddress(node, 1, a_slh)
        self.wait_until(lambda: node.getindexinfo()["basic block filter index"]["best_block_height"] == node.getblockcount())

        # 1. lightwatch must accept keyless public mr(...) descriptors and reject private pqhd(...) ones.
        watchdir = Path(self.options.tmpdir) / "lw-p2mr"

        def watch(*args):
            return subprocess.run([
                node.cli.binary, f"-datadir={node.datadir_path}",
                f"-conf={node.cli.bitcoinconf}", f"-lightwatchdir={watchdir}",
                "lightwatch", *map(str, args),
            ], capture_output=True, text=True, timeout=30)

        init_res = watch("init", d_ml, 0)
        assert_equal(init_res.returncode, 0)
        add_slh = watch("add", d_slh)
        assert_equal(add_slh.returncode, 0)
        add_ms = watch("add", d_ms)
        assert_equal(add_ms.returncode, 0)

        # A descriptor carrying a private PQ seed must still be rejected.
        priv_desc = [d["desc"] for d in w.listdescriptors(True)["descriptors"] if not d.get("internal")][0]
        refused = watch("add", priv_desc)
        assert_equal(refused.returncode, 1)
        assert "BTX_LIGHTWATCH_PRIVATE" in refused.stderr, refused.stderr

        assert_equal(watch("sync").returncode, 0)
        bal = json.loads(watch("balance").stdout)
        assert bal["ready"]
        assert_equal(bal["immature"], 40)

        # A mixed descriptor with one public key and one seed is private as well.
        seed = priv_desc.split("pqhd(", 1)[1].split(")", 1)[0]
        mixed = node.getdescriptorinfo(f"mr({pk2},pk_slh(pqhd({seed})))")
        refused = watch("add", f"mr({pk2},pk_slh(pqhd({seed})))#{mixed['checksum']}")
        assert_equal(refused.returncode, 1)
        assert "BTX_LIGHTWATCH_PRIVATE" in refused.stderr, refused.stderr

        # A wallet with its own seed and a public multisig address still exports its private descriptors.
        w.addpqmultisigaddress(1, [pk1, pk2])
        assert_equal(len(w.listdescriptors(True)["descriptors"]), 3)


if __name__ == "__main__":
    LightWatchP2MRTest(__file__).main()
