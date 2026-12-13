// Copyright (c) 2020-2022 The Bitcoin Core developers
// Copyright (c) 2024 The Nito Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <consensus/validation.h>
#include <index/orchardindex.h>
#include <index/transparenthistoryindex.h>
#include <interfaces/chain.h>
#include <private/orchard_verifier.h>
#include <private/private_state.h>
#include <script/interpreter.h>
#include <script/solver.h>
#include <test/util/index.h>
#include <test/util/setup_common.h>
#include <validation.h>
#include <validationinterface.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <chrono>
#include <future>
#include <memory>
#include <string>
#include <vector>

using interfaces::FoundBlock;

BOOST_FIXTURE_TEST_SUITE(interfaces_tests, TestChain100Setup)

BOOST_AUTO_TEST_CASE(findBlock)
{
    LOCK(Assert(m_node.chainman)->GetMutex());
    auto& chain = m_node.chain;
    const CChain& active = Assert(m_node.chainman)->ActiveChain();

    uint256 hash;
    BOOST_CHECK(chain->findBlock(active[10]->GetBlockHash(), FoundBlock().hash(hash)));
    BOOST_CHECK_EQUAL(hash, active[10]->GetBlockHash());

    int height = -1;
    BOOST_CHECK(chain->findBlock(active[20]->GetBlockHash(), FoundBlock().height(height)));
    BOOST_CHECK_EQUAL(height, active[20]->nHeight);

    CBlock data;
    BOOST_CHECK(chain->findBlock(active[30]->GetBlockHash(), FoundBlock().data(data)));
    BOOST_CHECK_EQUAL(data.GetHash(), active[30]->GetBlockHash());

    int64_t time = -1;
    BOOST_CHECK(chain->findBlock(active[40]->GetBlockHash(), FoundBlock().time(time)));
    BOOST_CHECK_EQUAL(time, active[40]->GetBlockTime());

    int64_t max_time = -1;
    BOOST_CHECK(chain->findBlock(active[50]->GetBlockHash(), FoundBlock().maxTime(max_time)));
    BOOST_CHECK_EQUAL(max_time, active[50]->GetBlockTimeMax());

    int64_t mtp_time = -1;
    BOOST_CHECK(chain->findBlock(active[60]->GetBlockHash(), FoundBlock().mtpTime(mtp_time)));
    BOOST_CHECK_EQUAL(mtp_time, active[60]->GetMedianTimePast());

    bool cur_active{false}, next_active{false};
    uint256 next_hash;
    BOOST_CHECK_EQUAL(active.Height(), 100);
    BOOST_CHECK(chain->findBlock(active[99]->GetBlockHash(), FoundBlock().inActiveChain(cur_active).nextBlock(FoundBlock().inActiveChain(next_active).hash(next_hash))));
    BOOST_CHECK(cur_active);
    BOOST_CHECK(next_active);
    BOOST_CHECK_EQUAL(next_hash, active[100]->GetBlockHash());
    cur_active = next_active = false;
    BOOST_CHECK(chain->findBlock(active[100]->GetBlockHash(), FoundBlock().inActiveChain(cur_active).nextBlock(FoundBlock().inActiveChain(next_active))));
    BOOST_CHECK(cur_active);
    BOOST_CHECK(!next_active);

    BOOST_CHECK(!chain->findBlock({}, FoundBlock()));
}

BOOST_AUTO_TEST_CASE(findFirstBlockWithTimeAndHeight)
{
    LOCK(Assert(m_node.chainman)->GetMutex());
    auto& chain = m_node.chain;
    const CChain& active = Assert(m_node.chainman)->ActiveChain();
    uint256 hash;
    int height;
    BOOST_CHECK(chain->findFirstBlockWithTimeAndHeight(/* min_time= */ 0, /* min_height= */ 5, FoundBlock().hash(hash).height(height)));
    BOOST_CHECK_EQUAL(hash, active[5]->GetBlockHash());
    BOOST_CHECK_EQUAL(height, 5);
    BOOST_CHECK(!chain->findFirstBlockWithTimeAndHeight(/* min_time= */ active.Tip()->GetBlockTimeMax() + 1, /* min_height= */ 0));
}

BOOST_AUTO_TEST_CASE(findAncestorByHeight)
{
    LOCK(Assert(m_node.chainman)->GetMutex());
    auto& chain = m_node.chain;
    const CChain& active = Assert(m_node.chainman)->ActiveChain();
    uint256 hash;
    BOOST_CHECK(chain->findAncestorByHeight(active[20]->GetBlockHash(), 10, FoundBlock().hash(hash)));
    BOOST_CHECK_EQUAL(hash, active[10]->GetBlockHash());
    BOOST_CHECK(!chain->findAncestorByHeight(active[10]->GetBlockHash(), 20));
}

BOOST_AUTO_TEST_CASE(findAncestorByHash)
{
    LOCK(Assert(m_node.chainman)->GetMutex());
    auto& chain = m_node.chain;
    const CChain& active = Assert(m_node.chainman)->ActiveChain();
    int height = -1;
    BOOST_CHECK(chain->findAncestorByHash(active[20]->GetBlockHash(), active[10]->GetBlockHash(), FoundBlock().height(height)));
    BOOST_CHECK_EQUAL(height, 10);
    BOOST_CHECK(!chain->findAncestorByHash(active[10]->GetBlockHash(), active[20]->GetBlockHash()));
}

BOOST_AUTO_TEST_CASE(findCommonAncestor)
{
    auto& chain = m_node.chain;
    const CChain& active{*WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return &Assert(m_node.chainman)->ActiveChain())};
    auto* orig_tip = active.Tip();
    for (int i = 0; i < 10; ++i) {
        BlockValidationState state;
        m_node.chainman->ActiveChainstate().InvalidateBlock(state, active.Tip());
    }
    BOOST_CHECK_EQUAL(active.Height(), orig_tip->nHeight - 10);
    coinbaseKey.MakeNewKey(true);
    for (int i = 0; i < 20; ++i) {
        CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    }
    BOOST_CHECK_EQUAL(active.Height(), orig_tip->nHeight + 10);
    uint256 fork_hash;
    int fork_height;
    int orig_height;
    BOOST_CHECK(chain->findCommonAncestor(orig_tip->GetBlockHash(), active.Tip()->GetBlockHash(), FoundBlock().height(fork_height).hash(fork_hash), FoundBlock().height(orig_height)));
    BOOST_CHECK_EQUAL(orig_height, orig_tip->nHeight);
    BOOST_CHECK_EQUAL(fork_height, orig_tip->nHeight - 10);
    BOOST_CHECK_EQUAL(fork_hash, active[fork_height]->GetBlockHash());

    uint256 active_hash, orig_hash;
    BOOST_CHECK(!chain->findCommonAncestor(active.Tip()->GetBlockHash(), {}, {}, FoundBlock().hash(active_hash), {}));
    BOOST_CHECK(!chain->findCommonAncestor({}, orig_tip->GetBlockHash(), {}, {}, FoundBlock().hash(orig_hash)));
    BOOST_CHECK_EQUAL(active_hash, active.Tip()->GetBlockHash());
    BOOST_CHECK_EQUAL(orig_hash, orig_tip->GetBlockHash());
}

BOOST_AUTO_TEST_CASE(hasBlocks)
{
    LOCK(::cs_main);
    auto& chain = m_node.chain;
    const CChain& active = Assert(m_node.chainman)->ActiveChain();

    // Test ranges
    BOOST_CHECK(chain->hasBlocks(active.Tip()->GetBlockHash(), 10, 90));
    BOOST_CHECK(chain->hasBlocks(active.Tip()->GetBlockHash(), 10, {}));
    BOOST_CHECK(chain->hasBlocks(active.Tip()->GetBlockHash(), 0, 90));
    BOOST_CHECK(chain->hasBlocks(active.Tip()->GetBlockHash(), 0, {}));
    BOOST_CHECK(chain->hasBlocks(active.Tip()->GetBlockHash(), -1000, 1000));
    active[5]->nStatus &= ~BLOCK_HAVE_DATA;
    BOOST_CHECK(chain->hasBlocks(active.Tip()->GetBlockHash(), 10, 90));
    BOOST_CHECK(chain->hasBlocks(active.Tip()->GetBlockHash(), 10, {}));
    BOOST_CHECK(!chain->hasBlocks(active.Tip()->GetBlockHash(), 0, 90));
    BOOST_CHECK(!chain->hasBlocks(active.Tip()->GetBlockHash(), 0, {}));
    BOOST_CHECK(!chain->hasBlocks(active.Tip()->GetBlockHash(), -1000, 1000));
    active[95]->nStatus &= ~BLOCK_HAVE_DATA;
    BOOST_CHECK(chain->hasBlocks(active.Tip()->GetBlockHash(), 10, 90));
    BOOST_CHECK(!chain->hasBlocks(active.Tip()->GetBlockHash(), 10, {}));
    BOOST_CHECK(!chain->hasBlocks(active.Tip()->GetBlockHash(), 0, 90));
    BOOST_CHECK(!chain->hasBlocks(active.Tip()->GetBlockHash(), 0, {}));
    BOOST_CHECK(!chain->hasBlocks(active.Tip()->GetBlockHash(), -1000, 1000));
    active[50]->nStatus &= ~BLOCK_HAVE_DATA;
    BOOST_CHECK(!chain->hasBlocks(active.Tip()->GetBlockHash(), 10, 90));
    BOOST_CHECK(!chain->hasBlocks(active.Tip()->GetBlockHash(), 10, {}));
    BOOST_CHECK(!chain->hasBlocks(active.Tip()->GetBlockHash(), 0, 90));
    BOOST_CHECK(!chain->hasBlocks(active.Tip()->GetBlockHash(), 0, {}));
    BOOST_CHECK(!chain->hasBlocks(active.Tip()->GetBlockHash(), -1000, 1000));

    // Test edge cases
    BOOST_CHECK(chain->hasBlocks(active.Tip()->GetBlockHash(), 6, 49));
    BOOST_CHECK(!chain->hasBlocks(active.Tip()->GetBlockHash(), 5, 49));
    BOOST_CHECK(!chain->hasBlocks(active.Tip()->GetBlockHash(), 6, 50));
}

BOOST_AUTO_TEST_CASE(orchard_auth_paths_do_not_wait_for_wallet_notifications)
{
    BOOST_REQUIRE(InitOrchardIndex([&] { return interfaces::MakeChain(m_node); }, 1 << 20, true));
    const auto stop = [](OrchardIndex* index) {
        index->Interrupt();
        index->Stop();
        DestroyOrchardIndex();
    };
    std::unique_ptr<OrchardIndex, decltype(stop)> orchard{GetOrchardIndex(), stop};
    BOOST_REQUIRE(orchard->Init());
    BOOST_REQUIRE(orchard->StartBackgroundSync());
    IndexWaitSynced(*orchard, *Assert(m_node.shutdown));
    SyncWithValidationInterfaceQueue();
    auto& chain = *m_node.chain;
    BOOST_REQUIRE_EQUAL(chain.getSyncedOrchardIndexHeight().value_or(-1), 100);

    // Shield a mature coinbase so the block changes both the root and the leaf count.
    const auto& funding = *m_coinbase_txns.front();
    CMutableTransaction tx;
    tx.vin.emplace_back(funding.GetHash(), 0);
    std::array<unsigned char, 32> key{1};
    std::array<unsigned char, NITO_ORCHARD_RAW_ADDRESS_SIZE> recipient{};
    std::string error;
    uint256 anchor;
    BOOST_REQUIRE(GetPrivateEmptyRoot(anchor, error));
    BOOST_REQUIRE(DerivePrivateOrchardRawAddress(key, 0, recipient, error) == PrivateOrchardBuildResult::OK);
    const auto sighash = [&tx](const CPrivateBundle& effects, uint256& hash, std::string&) {
        CMutableTransaction copy{tx};
        copy.m_private_bundle = effects;
        hash = PrivateBundleSighash(copy);
        return true;
    };
    BOOST_REQUIRE(BuildPrivateOrchardOutputBundleWithSighashCallback(
        recipient, funding.vout[0].nValue - 10000, anchor, sighash, tx.m_private_bundle.emplace(), error) ==
        PrivateOrchardBuildResult::OK);
    std::vector<unsigned char> sig;
    BOOST_REQUIRE(coinbaseKey.Sign(SignatureHash(funding.vout[0].scriptPubKey, tx, 0, SIGHASH_ALL, 0, SigVersion::BASE), sig));
    sig.push_back(SIGHASH_ALL);
    tx.vin[0].scriptSig << sig;

    // A wallet callback can be waiting for cs_wallet held by the witness reader.
    // Always release the queue, even when testing the former blocking implementation.
    std::promise<void> release;
    CallFunctionInValidationInterfaceQueue([gate = release.get_future().share()] {
        (void)gate.wait_for(std::chrono::seconds{30});
    });
    CreateAndProcessBlock({tx}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    BOOST_REQUIRE_EQUAL(chain.getHeight().value_or(-1), 101);
    BOOST_REQUIRE_EQUAL(chain.getOrchardIndexHeight().value_or(-1), 100);
    std::vector<std::vector<uint256>> paths{{anchor}};
    uint256 root{anchor};
    auto lookup = std::async(std::launch::async, [&] { return chain.getPrivateAuthPaths({0}, paths, root); });
    const auto status = lookup.wait_for(std::chrono::seconds{5});
    release.set_value();
    BOOST_CHECK(status == std::future_status::ready);
    BOOST_CHECK(!lookup.get());
    BOOST_CHECK(paths.empty());
    BOOST_CHECK(root.IsNull());

    SyncWithValidationInterfaceQueue();
    BOOST_REQUIRE_EQUAL(chain.getSyncedOrchardIndexHeight().value_or(-1), 101);
    BOOST_REQUIRE(chain.getPrivateAuthPaths({0}, paths, root));
    BOOST_REQUIRE_EQUAL(paths.size(), 1U);
    BOOST_CHECK(!paths.front().empty());
    BOOST_CHECK(!root.IsNull() && root != anchor);
}

BOOST_AUTO_TEST_CASE(history_indexes_reject_stale_branch)
{
    const auto make_chain = [&] { return interfaces::MakeChain(m_node); };
    BOOST_REQUIRE(InitTransparentHistoryIndex(make_chain, 1 << 20, true));
    const auto stop_transparent = [](TransparentHistoryIndex* index) {
        index->Interrupt();
        index->Stop();
        DestroyTransparentHistoryIndex();
    };
    std::unique_ptr<TransparentHistoryIndex, decltype(stop_transparent)> transparent{
        GetTransparentHistoryIndex(), stop_transparent};
    BOOST_REQUIRE(InitOrchardIndex(make_chain, 1 << 20, true));
    const auto stop_orchard = [](OrchardIndex* index) {
        index->Interrupt();
        index->Stop();
        DestroyOrchardIndex();
    };
    std::unique_ptr<OrchardIndex, decltype(stop_orchard)> orchard{GetOrchardIndex(), stop_orchard};
    BOOST_REQUIRE(transparent->Init());
    BOOST_REQUIRE(orchard->Init());
    BOOST_REQUIRE(transparent->StartBackgroundSync());
    BOOST_REQUIRE(orchard->StartBackgroundSync());
    IndexWaitSynced(*transparent, *Assert(m_node.shutdown));
    IndexWaitSynced(*orchard, *Assert(m_node.shutdown));
    SyncWithValidationInterfaceQueue();
    const auto& chain = m_node.chain;
    BOOST_CHECK_EQUAL(chain->getSyncedTransparentHistoryIndexHeight().value_or(-1), 100);
    BOOST_CHECK_EQUAL(chain->getSyncedOrchardIndexHeight().value_or(-1), 100);

    // Leave both indexes at the old tip while the active chain reorganizes.
    // A matching height alone cannot prove that an index covers the new branch.
    transparent->Stop();
    orchard->Stop();
    auto& chainman = *Assert(m_node.chainman);
    CBlockIndex* old_tip{WITH_LOCK(cs_main, return chainman.ActiveChain().Tip())};
    BlockValidationState state;
    BOOST_REQUIRE(chainman.ActiveChainstate().InvalidateBlock(state, old_tip));
    coinbaseKey.MakeNewKey(true);
    const CScript replacement_script{GetScriptForRawPubKey(coinbaseKey.GetPubKey())};
    const auto replacement{CreateAndProcessBlock({}, replacement_script)};
    BOOST_REQUIRE(replacement.GetHash() != old_tip->GetBlockHash());
    BOOST_REQUIRE_EQUAL(WITH_LOCK(cs_main, return chainman.ActiveChain().Height()), 100);
    BOOST_CHECK(!chain->getSyncedTransparentHistoryIndexHeight().has_value());
    BOOST_CHECK(!chain->getSyncedOrchardIndexHeight().has_value());
    BOOST_CHECK(!chain->getTransparentHistory({replacement_script}, 100, 100).has_value());
    SyncWithValidationInterfaceQueue();
}

BOOST_AUTO_TEST_SUITE_END()
