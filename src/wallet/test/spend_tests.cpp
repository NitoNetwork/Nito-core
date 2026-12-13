// Copyright (c) 2021-2022 The Bitcoin Core developers
// Copyright (c) 2024 The Nito Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <consensus/amount.h>
#include <consensus/private_tx_verify.h>
#include <crypto/common.h>
#include <interfaces/wallet.h>
#include <policy/fees.h>
#include <private/private_address.h>
#include <script/solver.h>
#include <validation.h>
#include <wallet/coincontrol.h>
#include <wallet/spend.h>
#include <wallet/test/util.h>
#include <wallet/test/wallet_test_fixture.h>

#include <algorithm>
#include <array>
#include <boost/test/unit_test.hpp>
#include <set>

namespace wallet {
BOOST_FIXTURE_TEST_SUITE(spend_tests, WalletTestingSetup)

static uint256 AddConfirmedNote(CWallet& wallet, const CBlockIndex& tip, unsigned id, CAmount value)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    CPrivateWalletNote note;
    WriteLE32(note.cmx.data(), id);
    note.nullifier = note.cmx;
    note.txid = note.cmx;
    note.block_hash = tip.GetBlockHash();
    note.block_height = tip.nHeight;
    note.commitment_index = id;
    note.value = value;
    note.decrypted = true;
    note.recipient_raw.resize(NITO_ORCHARD_RAW_ADDRESS_SIZE, 1);
    note.rho.resize(32, 1);
    note.rseed.resize(32, 1);
    wallet.mapPrivateNotes.emplace(note.cmx, note);
    return note.cmx;
}

BOOST_AUTO_TEST_CASE(private_note_selection_and_consolidation)
{
    LOCK(m_wallet.cs_wallet);
    const CBlockIndex* tip = Assert(m_node.chainman)->ActiveChain().Tip();
    BOOST_REQUIRE(tip);
    m_wallet.SetLastBlockProcessed(tip->nHeight, tip->GetBlockHash());
    CCoinControl automatic, consolidate;
    for (unsigned i = 1; i <= MAX_PRIVATE_ORCHARD_ACTIONS; ++i) {
        consolidate.SelectPrivateNote(AddConfirmedNote(m_wallet, *tip, i, COIN / 100));
    }
    const uint256 large = AddConfirmedNote(m_wallet, *tip, 100, 10 * COIN);
    std::vector<const CPrivateWalletNote*> selected;
    CAmount value{0};
    BOOST_REQUIRE(SelectPrivateNotes(m_wallet, COIN, automatic, selected, value));
    BOOST_REQUIRE_EQUAL(selected.size(), 1U);
    BOOST_CHECK(selected.front()->cmx == large);

    // A wallet with more than 50 notes can still consolidate a chosen batch.
    BOOST_REQUIRE(SelectPrivateNotes(m_wallet, COIN / 4, consolidate, selected, value));
    BOOST_CHECK_EQUAL(selected.size(), MAX_PRIVATE_ORCHARD_ACTIONS);
    BOOST_CHECK_EQUAL(value, COIN / 2);
    consolidate.SelectPrivateNote(large);
    BOOST_CHECK(!SelectPrivateNotes(m_wallet, COIN / 4, consolidate, selected, value));
    consolidate.UnSelectPrivateNote(large);
    m_wallet.mapPrivateNotes[uint256{1}].spent = true;
    BOOST_CHECK(!SelectPrivateNotes(m_wallet, COIN / 4, consolidate, selected, value));
    m_wallet.mapPrivateNotes[uint256{1}].spent = false;
    m_wallet.mapPrivateNotes[large].spent = true;
    BOOST_CHECK(!SelectPrivateNotes(m_wallet, COIN, automatic, selected, value));
    BOOST_REQUIRE(SelectPrivateNotes(m_wallet, COIN / 2, automatic, selected, value));
    BOOST_CHECK_EQUAL(selected.size(), MAX_PRIVATE_ORCHARD_ACTIONS);
    m_wallet.mapPrivateNotes[uint256{1}].block_hash = uint256{255};
    BOOST_CHECK(!SelectPrivateNotes(m_wallet, COIN / 2, automatic, selected, value));
}

BOOST_AUTO_TEST_CASE(private_spend_preview)
{
    LOCK(m_wallet.cs_wallet);
    const CBlockIndex* tip = Assert(m_node.chainman)->ActiveChain().Tip();
    BOOST_REQUIRE(tip);
    m_wallet.SetLastBlockProcessed(tip->nHeight, tip->GetBlockHash());
    CCoinControl automatic;
    automatic.m_private_tx_source = CCoinControl::PrivateTxSource::PRIVATE_NOTES;
    automatic.m_feerate = CFeeRate{1000};
    CCoinControl manual{automatic};
    for (unsigned i = 1; i <= 50; ++i) {
        manual.SelectPrivateNote(AddConfirmedNote(m_wallet, *tip, i, COIN));
    }

    const auto exact = PlanPrivateSpend(m_wallet, {}, automatic);
    BOOST_CHECK_EQUAL(exact.maximum, 50 * COIN);
    BOOST_CHECK(exact.fee > 0);
    BOOST_CHECK(!exact.fragmented);
    BOOST_CHECK(exact.batches.empty());
    const auto extra = AddConfirmedNote(m_wallet, *tip, 51, COIN);
    BOOST_CHECK(!PlanPrivateSpend(m_wallet, {}, manual).fragmented);
    manual.SelectPrivateNote(extra);
    BOOST_CHECK(PlanPrivateSpend(m_wallet, {}, manual).selection_too_large);
    manual.UnSelectPrivateNote(extra);
    m_wallet.mapPrivateNotes.at(uint256{1}).spent = true;
    BOOST_CHECK_EQUAL(PlanPrivateSpend(m_wallet, {}, manual).maximum, 0);
    BOOST_CHECK_EQUAL(PlanPrivateSpend(m_wallet, {}, automatic).note_count, 50U);
    m_wallet.mapPrivateNotes.at(uint256{1}).spent = false;
    m_wallet.mapPrivateNotes.at(extra).block_height = -1;
    BOOST_CHECK_EQUAL(PlanPrivateSpend(m_wallet, {}, automatic).note_count, 50U);
    m_wallet.mapPrivateNotes.at(extra).block_height = tip->nHeight;

    const auto fragmented = PlanPrivateSpend(m_wallet, {}, automatic);
    BOOST_REQUIRE(fragmented.fragmented);
    BOOST_CHECK(fragmented.batches.empty());
    BOOST_CHECK_EQUAL(fragmented.remaining_notes, 51U);
    CCoinControl consolidate{automatic};
    consolidate.m_private_consolidation = true;
    const auto grouped = PlanPrivateSpend(m_wallet, {}, consolidate);
    BOOST_REQUIRE_EQUAL(grouped.batches.size(), 1U);
    BOOST_CHECK_EQUAL(grouped.batches.front().notes.size(), 50U);
    BOOST_CHECK_EQUAL(grouped.batches.front().amount, 50 * COIN);
    BOOST_CHECK_EQUAL(grouped.batches.front().fee, exact.fee);
    BOOST_CHECK_EQUAL(grouped.remaining_notes, 2U);
    BOOST_CHECK(!grouped.needs_another_round);
    std::array<unsigned char, NITO_ORCHARD_RAW_ADDRESS_SIZE> own{};
    own.fill(1);
    BOOST_CHECK_EQUAL(grouped.batches.front().address, EncodeNitoPrivateAddress(own, Params()));

    // At the single-transaction boundary only adding fees needs another note.
    CRecipient recipient{CNoDestination{}, 50 * COIN, true, own};
    BOOST_CHECK(!PlanPrivateSpend(m_wallet, {recipient}, automatic).fragmented);
    recipient.fSubtractFeeFromAmount = false;
    BOOST_CHECK(PlanPrivateSpend(m_wallet, {recipient}, automatic).fragmented);
    recipient.nAmount = 51 * COIN;
    const auto no_fee_room = PlanPrivateSpend(m_wallet, {recipient}, automatic);
    BOOST_CHECK(!no_fee_room.fragmented);
    BOOST_CHECK(no_fee_room.batches.empty());
    recipient.nAmount = COIN / 2;
    recipient.fSubtractFeeFromAmount = true;
    std::vector<CRecipient> many(50, recipient);
    BOOST_CHECK(!PlanPrivateSpend(m_wallet, many, automatic).too_many_outputs);
    auto exact_payment = many;
    for (auto& r : exact_payment) r.fSubtractFeeFromAmount = false;
    exact_payment.front().nAmount -= exact.fee;
    BOOST_CHECK(!PlanPrivateSpend(m_wallet, exact_payment, automatic).too_many_outputs);
    --many.front().nAmount; // 50 recipients plus private change.
    BOOST_CHECK(PlanPrivateSpend(m_wallet, many, automatic).too_many_outputs);
    many.push_back(recipient);
    BOOST_CHECK(PlanPrivateSpend(m_wallet, many, automatic).too_many_outputs);

    // A small recipient cannot absorb the fee. Do not spend money on a
    // consolidation that would leave the requested payment impossible.
    const CRecipient large{CNoDestination{}, 50 * COIN, false, own};
    const CRecipient small{CNoDestination{}, 1, true, own};
    const auto fee_shortfall = PlanPrivateSpend(m_wallet, {large, small}, automatic);
    BOOST_CHECK(fee_shortfall.recipient_too_small);
    BOOST_CHECK(!fee_shortfall.fragmented);
    BOOST_CHECK(fee_shortfall.batches.empty());
    const CRecipient dust_output{PKHash{}, 1, false};
    const auto transparent_dust = PlanPrivateSpend(m_wallet, {large, dust_output}, automatic);
    BOOST_CHECK(transparent_dust.recipient_too_small);
    BOOST_CHECK(!transparent_dust.fragmented);
    BOOST_CHECK(transparent_dust.batches.empty());
    const CRecipient enough{CNoDestination{}, exact.fee + 1, true, own};
    const auto viable = PlanPrivateSpend(m_wallet, {large, enough}, automatic);
    BOOST_CHECK(viable.fragmented);
    BOOST_CHECK(viable.batches.empty());

    for (unsigned i = 52; i <= 201; ++i) AddConfirmedNote(m_wallet, *tip, i, COIN);
    const auto plan = PlanPrivateSpend(m_wallet, {}, consolidate);
    BOOST_CHECK(!plan.fragmented);
    BOOST_CHECK_EQUAL(plan.maximum, exact.maximum);
    BOOST_CHECK_EQUAL(plan.note_count, 201U);
    BOOST_REQUIRE_EQUAL(plan.batches.size(), 4U);
    std::set<uint256> consumed;
    for (const auto& batch : plan.batches) {
        BOOST_CHECK(batch.notes.size() >= 2 && batch.notes.size() <= MAX_PRIVATE_ORCHARD_ACTIONS);
        BOOST_CHECK(batch.amount > batch.fee && batch.fee > 0);
        CCoinControl batch_control{automatic};
        for (const auto& id : batch.notes) {
            BOOST_CHECK(consumed.insert(id).second);
            batch_control.SelectPrivateNote(id);
        }
        const auto batch_plan = PlanPrivateSpend(m_wallet, {}, batch_control);
        BOOST_CHECK_EQUAL(batch_plan.maximum, batch.amount);
        BOOST_CHECK_EQUAL(batch_plan.fee, batch.fee);
    }
    BOOST_CHECK_EQUAL(consumed.size(), 200U);
    BOOST_CHECK_EQUAL(plan.remaining_notes, 5U);
    BOOST_CHECK(!plan.needs_another_round);
    recipient.nAmount = 50 * COIN + COIN / 2;
    const auto partial = PlanPrivateSpend(m_wallet, {recipient}, automatic);
    BOOST_CHECK(partial.fragmented);
    BOOST_CHECK(partial.batches.empty());
    BOOST_CHECK_EQUAL(partial.remaining_notes, 201U);
    BOOST_CHECK(!partial.needs_another_round);
    const CAmount original_max_fee = m_wallet.m_default_max_tx_fee;
    m_wallet.m_default_max_tx_fee = exact.fee - 1;
    const auto capped = PlanPrivateSpend(m_wallet, {}, automatic);
    BOOST_CHECK(capped.consolidation_unavailable);
    BOOST_CHECK(capped.batches.empty());
    const auto capped_group = PlanPrivateSpend(m_wallet, {}, consolidate);
    BOOST_CHECK(capped_group.consolidation_unavailable);
    BOOST_CHECK(capped_group.batches.empty());
    BOOST_CHECK_EQUAL(capped_group.maximum, capped.maximum);
    BOOST_CHECK_EQUAL(capped_group.fee, capped.fee);
    m_wallet.m_default_max_tx_fee = original_max_fee;
    // An individually selected note must cover its own spend fee.
    for (auto& [_, note] : m_wallet.mapPrivateNotes) {
        if (note.commitment_index > 49) note.value = 1;
    }
    BOOST_CHECK(PlanPrivateSpend(m_wallet, {}, automatic).batches.empty());
    CCoinControl dust{automatic};
    dust.SelectPrivateNote(extra);
    BOOST_CHECK_EQUAL(PlanPrivateSpend(m_wallet, {}, dust).maximum, 0);
    // A fiftieth input costing more than its face value must not prevent
    // a payment that can be funded entirely by the first 49 notes.
    manual.UnSelectPrivateNote(uint256{50});
    const auto shorter = PlanPrivateSpend(m_wallet, {}, manual);
    BOOST_REQUIRE(exact.fee > shorter.fee + 1);
    const auto economic = PlanPrivateSpend(m_wallet, {}, automatic);
    BOOST_CHECK(economic.fragmented);
    BOOST_CHECK_EQUAL(economic.maximum, shorter.maximum);
    BOOST_CHECK_EQUAL(economic.fee, shorter.fee);
    recipient.nAmount = 49 * COIN - shorter.fee;
    recipient.fSubtractFeeFromAmount = false;
    BOOST_CHECK(!PlanPrivateSpend(m_wallet, {recipient}, automatic).fragmented);
    // Only explicit selection overrides the best net amount.
    manual.SelectPrivateNote(uint256{50});
    BOOST_CHECK_EQUAL(PlanPrivateSpend(m_wallet, {}, manual).maximum, 49 * COIN + 1);
    for (auto& [_, note] : m_wallet.mapPrivateNotes) note.spent = note.commitment_index > 50;
    const auto send_all = PlanPrivateSpend(m_wallet, {}, automatic);
    BOOST_CHECK(!send_all.fragmented);
    BOOST_CHECK_EQUAL(send_all.maximum, shorter.maximum);
    BOOST_CHECK_EQUAL(send_all.fee, shorter.fee);
    BOOST_CHECK_EQUAL(send_all.available, 49 * COIN + 1);
}

BOOST_AUTO_TEST_CASE(private_live_spend_preview)
{
    LOCK(m_wallet.cs_wallet);
    const CBlockIndex* tip = Assert(m_node.chainman)->ActiveChain().Tip();
    BOOST_REQUIRE(tip);
    m_wallet.SetLastBlockProcessed(tip->nHeight, tip->GetBlockHash());
    CCoinControl control;
    control.m_private_tx_source = CCoinControl::PrivateTxSource::PRIVATE_NOTES;
    control.m_feerate = CFeeRate{1000};
    BOOST_CHECK(!control.m_private_consolidation);
    std::array<unsigned char, NITO_ORCHARD_RAW_ADDRESS_SIZE> own{};
    own.fill(1);
    CRecipient recipient{CNoDestination{}, 0, false, own};
    BOOST_CHECK_EQUAL(PlanPrivateSpend(m_wallet, {recipient}, control).maximum, 0);

    CCoinControl manual{control};
    for (unsigned i = 1; i <= 49; ++i) manual.SelectPrivateNote(AddConfirmedNote(m_wallet, *tip, i, COIN));
    const auto economic = PlanPrivateSpend(m_wallet, {}, control);
    const auto tiny = AddConfirmedNote(m_wallet, *tip, 50, 1);
    manual.SelectPrivateNote(tiny);
    const auto full = PlanPrivateSpend(m_wallet, {}, manual);
    BOOST_REQUIRE(full.fee > economic.fee + 1);
    // Even below the action limit, spending a tiny last note can reduce
    // the net amount. An explicit selection must still be honored exactly.
    const auto idle = PlanPrivateSpend(m_wallet, {recipient}, control);
    BOOST_CHECK_EQUAL(idle.available, full.maximum);
    BOOST_CHECK_EQUAL(idle.maximum, economic.maximum);
    BOOST_CHECK_EQUAL(idle.fee, economic.fee);
    BOOST_CHECK(!idle.fragmented);
    BOOST_CHECK_EQUAL(full.maximum, 49 * COIN + 1);

    // A large note added after the small ones must still be in the prefix.
    AddConfirmedNote(m_wallet, *tip, 51, 3 * COIN);
    AddConfirmedNote(m_wallet, *tip, 52, COIN);
    const auto all = PlanPrivateSpend(m_wallet, {}, control);
    BOOST_CHECK_EQUAL(all.maximum, 52 * COIN);
    BOOST_CHECK_EQUAL(all.fee, full.fee);
    BOOST_REQUIRE(all.fragmented);
    BOOST_CHECK(all.batches.empty());
    BOOST_CHECK_EQUAL(all.remaining_notes, all.note_count);
    BOOST_CHECK_EQUAL(PlanPrivateSpend(m_wallet, {}, manual).maximum, full.maximum);
    for (const CAmount amount : {CAmount{0}, all.maximum - all.fee, all.available, all.available + 1, MAX_MONEY}) {
        recipient.nAmount = amount;
        const auto preview = PlanPrivateSpend(m_wallet, {recipient}, control);
        BOOST_CHECK(!preview.fragmented);
        BOOST_CHECK_EQUAL(preview.maximum, all.maximum);
        BOOST_CHECK_EQUAL(preview.fee, all.fee);
        BOOST_CHECK(preview.batches.empty());
    }
    recipient.nAmount = all.maximum - all.fee + 1;
    BOOST_CHECK(PlanPrivateSpend(m_wallet, {recipient}, control).fragmented);
    recipient.nAmount = all.maximum;
    recipient.fSubtractFeeFromAmount = true;
    BOOST_CHECK(!PlanPrivateSpend(m_wallet, {recipient}, control).fragmented);
    ++recipient.nAmount;
    const auto split = PlanPrivateSpend(m_wallet, {recipient}, control);
    BOOST_CHECK(split.fragmented);
    BOOST_CHECK(split.batches.empty());
    recipient.nAmount = all.available + 1;
    BOOST_CHECK(!PlanPrivateSpend(m_wallet, {recipient}, control).fragmented);
    m_wallet.mapPrivateNotes.at(tiny).block_height = -1;
    const auto pending = PlanPrivateSpend(m_wallet, {}, control);
    BOOST_CHECK(pending.pending_confirmation);
    BOOST_CHECK_EQUAL(pending.available, all.available - 1);
    BOOST_CHECK_EQUAL(pending.maximum, all.maximum);
    control.m_private_consolidation = true;
    const auto waiting = PlanPrivateSpend(m_wallet, {}, control);
    BOOST_CHECK(waiting.pending_confirmation);
    BOOST_CHECK(waiting.batches.empty());
    BOOST_CHECK_EQUAL(waiting.maximum, pending.maximum);
    BOOST_CHECK_EQUAL(waiting.fee, pending.fee);
}

BOOST_AUTO_TEST_CASE(private_consolidation_rounds)
{
    LOCK(m_wallet.cs_wallet);
    const CBlockIndex* tip = Assert(m_node.chainman)->ActiveChain().Tip();
    BOOST_REQUIRE(tip);
    m_wallet.SetLastBlockProcessed(tip->nHeight, tip->GetBlockHash());
    CCoinControl control;
    control.m_private_tx_source = CCoinControl::PrivateTxSource::PRIVATE_NOTES;
    control.m_feerate = CFeeRate{1000};
    control.m_private_consolidation = true;
    unsigned next_id{1};
    for (unsigned count : {0U, 1U, 2U, 10U, 11U, 49U, 50U, 51U, 52U, 99U, 100U, 200U, 201U, 412U, 2500U, 2501U}) {
        while (next_id <= count) AddConfirmedNote(m_wallet, *tip, next_id++, COIN);
        const auto plan = PlanPrivateSpend(m_wallet, {}, control);
        const unsigned eligible = std::min(count, 2500U);
        const size_t remaining = count - eligible + (eligible + 49) / 50;
        BOOST_CHECK_EQUAL(plan.note_count, count);
        BOOST_CHECK_EQUAL(plan.available, count * COIN);
        BOOST_CHECK_EQUAL(plan.remaining_notes, remaining);
        BOOST_CHECK_EQUAL(plan.needs_another_round, count > 2500);
        BOOST_CHECK_EQUAL(plan.maximum, std::min(count, 50U) * COIN);
        BOOST_CHECK_EQUAL(plan.fee > 0, count > 0);
        BOOST_CHECK(!plan.consolidation_unavailable);
        BOOST_CHECK(!plan.pending_confirmation);
        BOOST_REQUIRE_EQUAL(plan.batches.size(), eligible / 50 + (eligible % 50 > 1 ? 1 : 0));
        std::set<uint256> consumed;
        for (const auto& batch : plan.batches) {
            BOOST_REQUIRE(batch.notes.size() >= 2 && batch.notes.size() <= 50);
            BOOST_CHECK_EQUAL(batch.amount, static_cast<CAmount>(batch.notes.size()) * COIN);
            BOOST_CHECK(batch.fee > 0 && batch.fee < batch.amount);
            for (const auto& id : batch.notes) BOOST_CHECK(consumed.insert(id).second);
        }
        BOOST_CHECK_EQUAL(count - consumed.size() + plan.batches.size(), remaining);
    }

    // A maintained balance cannot silently become a payment or override a
    // manual selection, even if the caller mixes controls by mistake.
    CCoinControl manual{control};
    manual.SelectPrivateNote(uint256{1});
    BOOST_CHECK(PlanPrivateSpend(m_wallet, {}, manual).consolidation_unavailable);
    const CRecipient payee{PKHash{}, COIN, false};
    BOOST_CHECK(PlanPrivateSpend(m_wallet, {payee}, control).consolidation_unavailable);
}

BOOST_AUTO_TEST_CASE(private_consolidation_round_limit)
{
    LOCK(m_wallet.cs_wallet);
    const CBlockIndex* tip = Assert(m_node.chainman)->ActiveChain().Tip();
    BOOST_REQUIRE(tip);
    m_wallet.SetLastBlockProcessed(tip->nHeight, tip->GetBlockHash());
    CCoinControl control;
    control.m_private_tx_source = CCoinControl::PrivateTxSource::PRIVATE_NOTES;
    control.m_feerate = CFeeRate{1000};
    control.m_private_consolidation = true;

    // Only a capped review needs another round. Confirming 412 inputs
    // leaves nine spendable notes, with no request to combine those nine.
    unsigned next_id{1};
    for (const unsigned count : {412U, 2552U}) {
        m_wallet.mapPrivateNotes.clear();
        for (unsigned i = 0; i < count; ++i) AddConfirmedNote(m_wallet, *tip, next_id++, COIN);
        const auto plan = PlanPrivateSpend(m_wallet, {}, control);
        BOOST_REQUIRE_EQUAL(plan.batches.size(), count == 412 ? 9U : 50U);
        BOOST_CHECK_EQUAL(plan.remaining_notes, count == 412 ? 9U : 102U);
        BOOST_CHECK_EQUAL(plan.needs_another_round, count == 2552);
        CAmount balance = plan.available;
        for (const auto& batch : plan.batches) {
            for (const auto& id : batch.notes) m_wallet.mapPrivateNotes.at(id).spent = true;
            AddConfirmedNote(m_wallet, *tip, next_id++, batch.amount - batch.fee);
            balance -= batch.fee;
        }
        CCoinControl payment{control};
        payment.m_private_consolidation = false;
        const auto preview = PlanPrivateSpend(m_wallet, {}, payment);
        BOOST_CHECK_EQUAL(preview.available, balance);
        BOOST_CHECK_EQUAL(preview.note_count, plan.remaining_notes);
        BOOST_CHECK(preview.batches.empty());
        BOOST_CHECK_EQUAL(preview.fragmented, plan.needs_another_round);
        if (!plan.needs_another_round) {
            BOOST_CHECK_EQUAL(preview.maximum, balance);
            continue;
        }
        const auto next = PlanPrivateSpend(m_wallet, {}, control);
        BOOST_CHECK_EQUAL(next.available, balance);
        BOOST_CHECK_EQUAL(next.batches.size(), 3U);
        BOOST_CHECK_EQUAL(next.remaining_notes, 3U);
        BOOST_CHECK(!next.needs_another_round);
    }
}

BOOST_AUTO_TEST_CASE(private_consolidation_wait_and_fees)
{
    LOCK(m_wallet.cs_wallet);
    const CBlockIndex* tip = Assert(m_node.chainman)->ActiveChain().Tip();
    BOOST_REQUIRE(tip);
    m_wallet.SetLastBlockProcessed(tip->nHeight, tip->GetBlockHash());
    CCoinControl control;
    control.m_private_tx_source = CCoinControl::PrivateTxSource::PRIVATE_NOTES;
    control.m_private_consolidation = true;
    control.m_feerate = CFeeRate{1000};
    auto& output = m_wallet.mapPrivateNotes.at(AddConfirmedNote(m_wallet, *tip, 1, COIN));
    output.block_height = -1;
    m_wallet.mapWallet.try_emplace(output.txid, MakeTransactionRef(CMutableTransaction{}), TxStateInMempool{});
    const auto waiting = PlanPrivateSpend(m_wallet, {}, control);
    BOOST_CHECK(waiting.pending_confirmation);
    BOOST_CHECK_EQUAL(waiting.note_count, 0U);
    BOOST_CHECK(waiting.batches.empty());
    AddConfirmedNote(m_wallet, *tip, 2, COIN);
    AddConfirmedNote(m_wallet, *tip, 3, COIN);
    const auto partial = PlanPrivateSpend(m_wallet, {}, control);
    BOOST_CHECK(partial.pending_confirmation);
    BOOST_CHECK_EQUAL(partial.remaining_notes, 2U);
    BOOST_CHECK(partial.batches.empty());
    BOOST_CHECK_EQUAL(partial.maximum, 2 * COIN);
    m_wallet.mapWallet.at(output.txid).m_state = TxStateInactive{true};
    const auto ready = PlanPrivateSpend(m_wallet, {}, control);
    BOOST_CHECK(!ready.pending_confirmation);
    BOOST_REQUIRE_EQUAL(ready.batches.size(), 1U);
    BOOST_CHECK_EQUAL(ready.remaining_notes, 1U);
    BOOST_CHECK(!ready.needs_another_round);

    // Two valuable notes and 50 tiny ones require redistributing the
    // valuable inputs to avoid a tail whose fees would exceed its value.
    for (unsigned i = 4; i <= 53; ++i) AddConfirmedNote(m_wallet, *tip, i, 1);
    const auto balanced = PlanPrivateSpend(m_wallet, {}, control);
    BOOST_REQUIRE_EQUAL(balanced.batches.size(), 2U);
    BOOST_CHECK_EQUAL(balanced.batches[0].amount, COIN + 49);
    BOOST_CHECK_EQUAL(balanced.batches[1].amount, COIN + 1);
    BOOST_CHECK(!balanced.needs_another_round);
    BOOST_CHECK_EQUAL(balanced.remaining_notes, 2U);
    for (const auto& batch : balanced.batches) {
        CCoinControl manual{control};
        manual.m_private_consolidation = false;
        for (const auto& id : batch.notes) manual.SelectPrivateNote(id);
        std::vector<const CPrivateWalletNote*> selected;
        CAmount value{0};
        BOOST_REQUIRE(SelectPrivateNotes(m_wallet, batch.amount, manual, selected, value));
        BOOST_CHECK_EQUAL(value, batch.amount);
        BOOST_REQUIRE_EQUAL(selected.size(), batch.notes.size());
        for (size_t i = 0; i < selected.size(); ++i) BOOST_CHECK(selected[i]->cmx == batch.notes[i]);
        BOOST_CHECK_EQUAL(PlanPrivateSpend(m_wallet, {}, manual).fee, batch.fee);
    }

    // The reviewed group can cover its fee, with one singleton left intact.
    m_wallet.mapPrivateNotes.at(uint256{53}).spent = true;
    const auto full_fee = balanced.batches.front().fee;
    BOOST_REQUIRE(full_fee > 50);
    m_wallet.mapPrivateNotes.at(uint256{2}).value = full_fee - 48;
    m_wallet.mapPrivateNotes.at(uint256{3}).value = 1;
    const auto one_round = PlanPrivateSpend(m_wallet, {}, control);
    BOOST_REQUIRE_EQUAL(one_round.batches.size(), 1U);
    BOOST_CHECK_EQUAL(one_round.remaining_notes, 2U);
    BOOST_CHECK(!one_round.needs_another_round);
    m_wallet.mapPrivateNotes.at(uint256{2}).value = 1;
    BOOST_CHECK(PlanPrivateSpend(m_wallet, {}, control).consolidation_unavailable);
    m_wallet.mapPrivateNotes.at(uint256{2}).value = MAX_MONEY;
    BOOST_CHECK(PlanPrivateSpend(m_wallet, {}, control).consolidation_unavailable);
}

BOOST_AUTO_TEST_CASE(transaction_change_type)
{
    CWallet wallet(m_node.chain.get(), "", CreateMockableWalletDatabase());
    LOCK(wallet.cs_wallet);
    wallet.SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet.m_keypool_size = 1;
    wallet.SetupDescriptorScriptPubKeyMans();

    // Bitcoin Core prioritizes supported recipient types, not input types.
    const std::array types{OutputType::BECH32M, OutputType::BECH32, OutputType::P2SH_SEGWIT, OutputType::LEGACY};
    std::vector<CRecipient> recipients;
    for (const auto type : types) {
        recipients.push_back({*Assert(wallet.GetNewDestination(type, "")), COIN, false});
    }
    for (const auto default_type : types) {
        wallet.m_default_address_type = default_type;
        for (unsigned mask = 0; mask < (1U << types.size()); ++mask) {
            std::vector<CRecipient> selected;
            OutputType expected{OutputType::BECH32M};
            for (size_t i = 0; i < types.size(); ++i) {
                if (mask & (1U << i)) {
                    if (selected.empty()) expected = types[i];
                    selected.push_back(recipients[i]);
                }
            }
            if (default_type == OutputType::LEGACY) expected = OutputType::LEGACY;
            BOOST_CHECK(wallet.TransactionChangeType(std::nullopt, selected) == expected);
            // Explicit overrides take priority, including over a legacy default.
            for (const auto override_type : types) {
                BOOST_CHECK(wallet.TransactionChangeType(override_type, selected) == override_type);
            }
            std::reverse(selected.begin(), selected.end());
            BOOST_CHECK(wallet.TransactionChangeType(std::nullopt, selected) == expected);
        }
    }

    wallet.m_default_address_type = OutputType::P2SH_SEGWIT;
    // P2WSH is not a native key-hash match; neither is an Orchard recipient's
    // nonstandard transparent placeholder. Both use the supported-type fallback.
    const std::vector<CRecipient> unmatched{{WitnessV0ScriptHash{}, COIN, false}, {CNoDestination{}, COIN, false}};
    BOOST_CHECK(wallet.TransactionChangeType(std::nullopt, unmatched) == OutputType::BECH32M);
    auto* taproot = Assert(wallet.GetScriptPubKeyMan(OutputType::BECH32M, true));
    wallet.DeactivateScriptPubKeyMan(taproot->GetID(), OutputType::BECH32M, true);
    BOOST_CHECK(wallet.TransactionChangeType(std::nullopt, unmatched) == OutputType::BECH32);
    BOOST_CHECK(wallet.TransactionChangeType(std::nullopt, recipients) == OutputType::BECH32);
    BOOST_CHECK(wallet.TransactionChangeType(std::nullopt, {recipients[0], recipients[2]}) == OutputType::P2SH_SEGWIT);
    auto* bech32 = Assert(wallet.GetScriptPubKeyMan(OutputType::BECH32, true));
    wallet.DeactivateScriptPubKeyMan(bech32->GetID(), OutputType::BECH32, true);
    BOOST_CHECK(wallet.TransactionChangeType(std::nullopt, unmatched) == OutputType::P2SH_SEGWIT);
    BOOST_CHECK(wallet.TransactionChangeType(std::nullopt, recipients) == OutputType::P2SH_SEGWIT);
    BOOST_CHECK(wallet.TransactionChangeType(std::nullopt, {recipients[0], recipients[3]}) == OutputType::LEGACY);
}

BOOST_FIXTURE_TEST_CASE(SubtractFee, TestChain100Setup)
{
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    auto wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);

    // Check that a subtract-from-recipient transaction slightly less than the
    // coinbase input amount does not create a change output (because it would
    // be uneconomical to add and spend the output), and make sure it pays the
    // leftover input amount which would have been change to the recipient
    // instead of the miner.
    const CAmount coinbase_input_amount = WITH_LOCK(wallet->cs_wallet, return AvailableCoins(*wallet).GetTotalAmount());
    BOOST_REQUIRE_EQUAL(coinbase_input_amount, GetBlockSubsidy(/*nHeight=*/1, Assert(m_node.chainman)->GetConsensus()));

    auto check_tx = [&wallet, coinbase_input_amount](CAmount leftover_input_amount) {
        CRecipient recipient{PubKeyDestination({}), coinbase_input_amount - leftover_input_amount, /*subtract_fee=*/true};
        CCoinControl coin_control;
        coin_control.m_feerate.emplace(10000);
        coin_control.fOverrideFeeRate = true;
        // We need to use a change type with high cost of change so that the leftover amount will be dropped to fee instead of added as a change output
        coin_control.m_change_type = OutputType::LEGACY;
        auto res = CreateTransaction(*wallet, {recipient}, /*change_pos=*/std::nullopt, coin_control);
        BOOST_CHECK(res);
        const auto& txr = *res;
        BOOST_CHECK_EQUAL(txr.tx->vout.size(), 1);
        BOOST_CHECK_EQUAL(txr.tx->vout[0].nValue, recipient.nAmount + leftover_input_amount - txr.fee);
        BOOST_CHECK_GT(txr.fee, 0);
        return txr.fee;
    };

    // Send full input amount to recipient, check that only nonzero fee is
    // subtracted (to_reduce == fee).
    const CAmount fee{check_tx(0)};

    // Send slightly less than full input amount to recipient, check leftover
    // input amount is paid to recipient not the miner (to_reduce == fee - 123)
    BOOST_CHECK_EQUAL(fee, check_tx(123));

    // Send full input minus fee amount to recipient, check leftover input
    // amount is paid to recipient not the miner (to_reduce == 0)
    BOOST_CHECK_EQUAL(fee, check_tx(fee));

    // Send full input minus more than the fee amount to recipient, check
    // leftover input amount is paid to recipient not the miner (to_reduce ==
    // -123). This overpays the recipient instead of overpaying the miner more
    // than double the necessary fee.
    BOOST_CHECK_EQUAL(fee, check_tx(fee + 123));
}

BOOST_FIXTURE_TEST_CASE(wallet_duplicated_preset_inputs_test, TestChain100Setup)
{
    // Verify that the wallet's Coin Selection process does not include pre-selected inputs twice in a transaction.

    // Add 4 spendable UTXO to the wallet.
    for (int i = 0; i < 4; i++) CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    auto wallet = CreateSyncedWallet(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey);
    const CAmount coinbase_input_amount{GetBlockSubsidy(/*nHeight=*/1, Assert(m_node.chainman)->GetConsensus())};
    const CAmount wallet_balance{4 * coinbase_input_amount};
    const CAmount target_amount{wallet_balance + 99 * COIN};

    LOCK(wallet->cs_wallet);
    auto available_coins = AvailableCoins(*wallet);
    std::vector<COutput> coins = available_coins.All();
    // Preselect the first 3 UTXO.
    std::set<COutPoint> preset_inputs = {coins[0].outpoint, coins[1].outpoint, coins[2].outpoint};

    // Try to create a tx that spends more than what preset inputs + wallet selected inputs are covering for.
    // The wallet can cover up to its balance, and the tx target is intentionally higher.
    std::vector<CRecipient> recipients{{*Assert(wallet->GetNewDestination(OutputType::BECH32, "dummy")),
                                           /*nAmount=*/target_amount, /*fSubtractFeeFromAmount=*/true}};
    CCoinControl coin_control;
    coin_control.m_allow_other_inputs = true;
    for (const auto& outpoint : preset_inputs) {
        coin_control.Select(outpoint);
    }

    // Attempt to send more than the wallet balance. The wallet should exclude
    // the preset inputs from the pool of available coins, realize that there is not enough
    // money to fund the payment, and fail with "Insufficient funds".
    //
    // Even with SFFO, the wallet can only afford to send its balance.
    // If the wallet does not properly exclude preset inputs from the pool of available coins
    // prior to coin selection, it may create a transaction that does not fund the full payment
    // amount or, through SFFO, incorrectly reduce the recipient's amount by the difference
    // between the original target and the wrongly counted inputs
    // so that the recipient's amount is no longer equal to the user's selected target of 299 BTC.

    // First case, use 'subtract_fee_from_outputs=true'
    util::Result<CreatedTransactionResult> res_tx = CreateTransaction(*wallet, recipients, /*change_pos=*/std::nullopt, coin_control);
    BOOST_CHECK(!res_tx.has_value());

    // Second case, don't use 'subtract_fee_from_outputs'.
    recipients[0].fSubtractFeeFromAmount = false;
    res_tx = CreateTransaction(*wallet, recipients, /*change_pos=*/std::nullopt, coin_control);
    BOOST_CHECK(!res_tx.has_value());
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace wallet
