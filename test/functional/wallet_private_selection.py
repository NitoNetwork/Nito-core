#!/usr/bin/env python3
# Copyright (c) 2026 The Nito Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Private selection with fragmented funds and consensus-bounded consolidation."""

from decimal import Decimal

from test_framework.test_framework import NitoTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class PrivateSelectionTest(NitoTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, descriptors=True, legacy=True)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-privateactivationheight=1", "-orchardthreads=2"]]
        self.rpc_timeout = 600

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        wallet = node.get_wallet_rpc(self.default_wallet_name)
        self.log.info("Check the process-wide Orchard proof budget and restore automatic selection")
        initial = node.getorchardproverinfo()
        maximum = initial["maximum"]
        assert 1 <= maximum <= 16
        assert_equal(initial, {"requested": 2, "effective": min(maximum, 2), "maximum": maximum})
        for invalid in (-1, 17, 1.5):
            assert_raises_rpc_error(-8, "threads must be an integer from 0 to 16", node.setorchardthreads, invalid)
        assert_equal(node.getorchardproverinfo(), initial)
        for requested in (1, 16, 0):
            assert_equal(wallet.setorchardthreads(threads=requested), True)
            info = node.getorchardproverinfo()
            assert_equal(info["requested"], requested)
            assert_equal(info["effective"], min(maximum, requested or maximum))

        self.generate(node, 110)
        outputs = {wallet.getnewaddress("", "bech32x"): Decimal("0.01") for _ in range(50)}
        wallet.send(outputs=outputs, options={"fee_rate": 1})
        wallet.shieldtoaddress(wallet.getnewaddress("", "bech32x"), 10, fee_rate=1)
        pending = wallet.planprivateconsolidation()
        assert_equal(pending["status"], "waiting_confirmation")
        assert_equal(pending["spendable_notes"], 0)
        assert_equal(pending["total_unspent"], Decimal("10.50"))
        assert_equal(pending["max_amount"], 0)
        assert "plan_id" not in pending
        self.generate(node, 1)
        assert_equal(wallet.getprivatebalance()["trusted"], Decimal("10.50"))

        self.log.info("Review one batch from 51 confirmed notes and leave the singleton untouched")
        assert_equal(wallet.planprivateconsolidation()["batch_count"], 1)
        preview = wallet.planprivateconsolidation(fee_rate=1)
        assert_equal(preview, wallet.planprivateconsolidation(1))
        assert_equal(preview["status"], "ready")
        assert_equal(preview["total_unspent"], Decimal("10.50"))
        assert_equal(preview["spendable_notes"], 51)
        assert_equal(preview["remaining_notes"], 2)
        assert_equal(preview["batch_count"], 1)
        assert_equal(preview["needs_another_round"], False)
        assert not {"next", "round_id", "mode"}.intersection(preview)
        batch, = preview["batches"]
        assert_equal(batch["inputs"], 50)
        assert_equal(batch["amount"], Decimal("10.49"))
        assert_equal(batch["net_amount"], batch["amount"] - batch["fee"])
        assert_equal(preview["max_amount"], batch["net_amount"])
        assert_equal(preview["total_fee"], batch["fee"])
        assert batch["fee"] > 0
        plan_id = preview["plan_id"]
        assert_equal(len(plan_id), 64)
        assert_raises_rpc_error(-8, "required minimum", wallet.planprivateconsolidation, 0)
        assert_raises_rpc_error(-8, "plan changed", wallet.consolidateprivatenotes, plan_id, 2)
        assert_raises_rpc_error(-8, "plan changed", wallet.consolidateprivatenotes, "00" * 32, 1)

        self.log.info("Keep direct payment limits visible if consolidation exceeds the wallet fee cap")
        # Choose a rate just above the 0.1 NITO cap for 50 inputs. A smaller
        # payment still fits. At the second rate even one input is too costly.
        high_rate = int(Decimal("0.1") / batch["fee"]) + 1
        for rate in (high_rate, 1000000):
            unavailable = wallet.planprivateconsolidation(rate)
            assert_equal(unavailable, wallet.planprivateconsolidation(fee_rate=rate))
            assert_equal(unavailable["status"], "unavailable")
            assert_equal(unavailable["total_unspent"], preview["total_unspent"])
            assert_equal(unavailable["spendable_notes"], 51)
            assert_equal(unavailable["remaining_notes"], 51)
            assert_equal(unavailable["batches"], [])
            assert_equal(unavailable["batch_count"], 0)
            assert_equal(unavailable["total_fee"], 0)
            assert "plan_id" not in unavailable
            if rate == high_rate:
                assert 0 < unavailable["max_amount"] < preview["max_amount"]
            else:
                assert_equal(unavailable["max_amount"], 0)
            assert_raises_rpc_error(-4, "Unable to consolidate", wallet.consolidateprivatenotes, plan_id, rate)
            assert_raises_rpc_error(-4, "Unable to consolidate", wallet.consolidateprivatenotes, plan_id=plan_id, fee_rate=rate)
        assert_equal(node.getrawmempool(), [])

        self.log.info("Reject removed arguments before signing, even with a valid plan ID")
        destination = wallet.getnewaddress("", "bech32x")
        amount = Decimal("10.491")
        for mode in ("minimal", "optimized", "complete"):
            assert_raises_rpc_error(-1, "planprivateconsolidation", wallet.planprivateconsolidation, 1, mode)
            assert_raises_rpc_error(-1, "consolidateprivatenotes", wallet.consolidateprivatenotes, plan_id, 1, mode)
        for key, value in {"mode": "optimized", "amount": amount, "address": destination, "subtract_fee": True}.items():
            message = "Unknown named parameter " + key
            assert_raises_rpc_error(-8, message, wallet.planprivateconsolidation, fee_rate=1, **{key: value})
            assert_raises_rpc_error(-8, message, wallet.consolidateprivatenotes, plan_id=plan_id, fee_rate=1, **{key: value})
        assert_equal(node.getrawmempool(), [])

        self.log.info("Refuse fragmented payments without substituting a lower amount")
        assert preview["max_amount"] < amount < preview["total_unspent"]
        assert_raises_rpc_error(-6, "planprivateconsolidation", wallet.sendprivate, destination, amount, fee_rate=1)
        assert_raises_rpc_error(-4, "planprivateconsolidation", wallet.send,
                                outputs={destination: amount}, options={"private": True, "fee_rate": 1})
        assert_equal(node.getrawmempool(), [])

        self.log.info("Select the large note despite fifty smaller confirmed notes")
        result = wallet.send(
            outputs={wallet.getnewaddress(): Decimal("10")},
            options={"private": True, "subtract_fee_from_outputs": [0], "fee_rate": 1},
        )
        assert_equal(result["complete"], True)
        self.generate(node, 1)
        assert_equal(wallet.getprivatebalance()["trusted"], Decimal("0.50"))
        assert_raises_rpc_error(-8, "plan changed", wallet.consolidateprivatenotes, plan_id, 1)
        fifty = wallet.planprivateconsolidation(1)
        assert_equal(fifty["spendable_notes"], 50)
        assert_equal(fifty["remaining_notes"], 1)
        assert_equal(fifty["batch_count"], 1)
        assert_equal(fifty["total_fee"], batch["fee"])
        assert_equal(fifty["max_amount"], Decimal("0.50") - batch["fee"])

        self.log.info("Keep the confirmed maximum available while new notes are pending")
        first, second = list(outputs)[:2]
        outputs[first] = Decimal("0.005")
        outputs[second] = Decimal("0.015")
        wallet.send(outputs=outputs, options={"fee_rate": 1})
        pending = wallet.planprivateconsolidation(1)
        assert_equal(pending["status"], "waiting_confirmation")
        assert_equal(pending["spendable_notes"], 50)
        assert_equal(pending["total_unspent"], Decimal("1.00"))
        assert_equal(pending["max_amount"], fifty["max_amount"])
        assert_equal(pending["batches"], [])
        assert "plan_id" not in pending
        assert_raises_rpc_error(-8, "plan changed", wallet.consolidateprivatenotes, fifty["plan_id"], 1)
        self.generate(node, 1)
        wallet.encryptwallet("regtest-only")
        assert_raises_rpc_error(-13, "wallet passphrase", wallet.planprivateconsolidation)
        assert_raises_rpc_error(-13, "wallet passphrase", wallet.consolidateprivatenotes, plan_id, 1)
        wallet.walletpassphrase("regtest-only", 600)

        self.log.info("Approve exactly the two reviewed batches with one plan ID")
        preview = wallet.planprivateconsolidation(1)
        assert_equal(wallet.planprivateconsolidation(1), preview)
        assert_equal(preview["spendable_notes"], 100)
        assert_equal(preview["total_unspent"], Decimal("1.00"))
        assert_equal(preview["remaining_notes"], 2)
        assert_equal(preview["batch_count"], 2)
        assert_equal(preview["needs_another_round"], False)
        assert_equal([b["inputs"] for b in preview["batches"]], [50, 50])
        assert_equal([b["amount"] for b in preview["batches"]], [Decimal("0.505"), Decimal("0.495")])
        assert_equal(sum(b["fee"] for b in preview["batches"]), preview["total_fee"])
        plan_id = preview["plan_id"]
        assert_raises_rpc_error(-8, "plan changed", wallet.consolidateprivatenotes, plan_id, 2)
        assert_equal(node.getrawmempool(), [])
        result = wallet.consolidateprivatenotes(plan_id=plan_id, fee_rate=1)
        assert_equal(result["status"], "submitted")
        assert_equal(result["submitted"], 2)
        assert_equal(result["needs_another_round"], False)
        assert_equal(result["total_fee"], preview["total_fee"])
        assert not {"txid", "fee", "net_amount"}.intersection(result)
        assert_equal(sorted(node.getrawmempool()), sorted(result["txids"]))
        assert_equal(len(set(result["txids"])), 2)
        for txid, batch in zip(result["txids"], preview["batches"]):
            decoded = node.decoderawtransaction(node.getrawtransaction(txid))
            assert_equal(decoded["vin"], [])
            assert_equal(decoded["vout"], [])
            assert_equal(decoded["private_bundle"]["actions"], batch["inputs"])
            assert_equal(decoded["private_bundle"]["value_balance"], batch["fee"])
            assert decoded["weight"] <= 400000
        assert_equal(wallet.planprivateconsolidation(1)["status"], "waiting_confirmation")
        assert_raises_rpc_error(-8, "plan changed", wallet.consolidateprivatenotes, plan_id, 1)
        self.generate(node, 1)
        wallet.walletlock()
        assert_raises_rpc_error(-13, "wallet passphrase", wallet.planprivateconsolidation, 1)
        assert_raises_rpc_error(-13, "wallet passphrase", wallet.consolidateprivatenotes, plan_id, 1)
        wallet.walletpassphrase("regtest-only", 600)
        assert_raises_rpc_error(-8, "plan changed", wallet.consolidateprivatenotes, plan_id, 1)
        balance = Decimal("1.00") - preview["total_fee"]
        assert_equal(wallet.getprivatebalance()["trusted"], balance)

        self.log.info("Stop after the approved pass and require a new plan for any further transfer")
        final = wallet.planprivateconsolidation(1)
        assert_equal(final["spendable_notes"], 2)
        assert_equal(final["remaining_notes"], 1)
        assert_equal(final["needs_another_round"], False)
        assert_equal(node.getrawmempool(), [])
        result = wallet.consolidateprivatenotes(final["plan_id"], 1)
        assert_equal(result["submitted"], 1)
        assert_equal(len(result["txids"]), 1)
        assert_equal(result["total_fee"], final["total_fee"])
        assert_equal(result["needs_another_round"], False)
        self.generate(node, 1)
        assert_equal(wallet.getprivatebalance()["trusted"], balance - final["total_fee"])
        finished = wallet.planprivateconsolidation(1)
        assert_equal(finished["status"], "not_needed")
        assert_equal(finished["spendable_notes"], 1)
        assert_equal(finished["total_unspent"], balance - final["total_fee"])
        assert 0 < finished["max_amount"] < finished["total_unspent"]
        assert "plan_id" not in finished

        # A confirmed batch output can fund the next consolidation/payment.
        wallet.sendprivate(wallet.getnewaddress("", "bech32x"), Decimal("0.01"), fee_rate=1)
        self.generate(node, 1)

        self.log.info("Runtime changes leave the configured option intact")
        assert_equal(node.getorchardproverinfo()["requested"], 0)
        self.restart_node(0)
        assert_equal(node.getorchardproverinfo(), initial)


if __name__ == "__main__":
    PrivateSelectionTest().main()
