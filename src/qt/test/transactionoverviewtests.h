// Copyright (c) 2026 The Nito Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_TEST_TRANSACTIONOVERVIEWTESTS_H
#define BITCOIN_QT_TEST_TRANSACTIONOVERVIEWTESTS_H

#include <QObject>

class TransactionOverviewTests : public QObject
{
    Q_OBJECT
private Q_SLOTS:
    void boundedRowsAndMapping();
    void insertRemoveMoveAndReset();
    void sortingAndFiltering();
    void clickSurvivesHiddenChanges();
    void sourceReplacementAndDestruction();
    void largeHistoryDoesNotScanHiddenRows();
};

#endif // BITCOIN_QT_TEST_TRANSACTIONOVERVIEWTESTS_H
