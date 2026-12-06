// Copyright (c) 2026 The Nito Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/transactionoverviewtests.h>
#include <qt/transactionoverviewproxy.h>

#include <QAbstractItemModelTester>
#include <QAbstractTableModel>
#include <QListView>
#include <QPersistentModelIndex>
#include <QSignalSpy>
#include <QSortFilterProxyModel>
#include <QStringListModel>
#include <QTest>

#include <memory>

namespace {
using FailureMode = QAbstractItemModelTester::FailureReportingMode;

class CountingHistory : public QAbstractTableModel
{
public:
    mutable int reads{0};
    int rowCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : 200000; }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : 6; }
    QVariant data(const QModelIndex& index, int role) const override
    {
        ++reads;
        return index.isValid() && role == Qt::DisplayRole ? QVariant{index.row() * 6 + index.column()} : QVariant{};
    }
    void refreshAll() { Q_EMIT dataChanged(index(0, 0), index(rowCount() - 1, columnCount() - 1), {Qt::DisplayRole}); }
};
} // namespace

void TransactionOverviewTests::boundedRowsAndMapping()
{
    QStringListModel source{{"a", "b", "c", "d", "e", "f", "g"}};
    TransactionOverviewProxy proxy{5};
    QAbstractItemModelTester tester{&proxy, FailureMode::QtTest};
    proxy.setSourceModel(&source);
    QCOMPARE(proxy.rowCount(), 5);
    QVERIFY(!proxy.index(5, 0).isValid());
    QVERIFY(!proxy.mapFromSource(source.index(6, 0)).isValid());
    QCOMPARE(proxy.rowCount(proxy.index(0, 0)), 0);
    for (int i = 0; i < 5; ++i) {
        QCOMPARE(proxy.index(i, 0).data(), source.index(i, 0).data());
        QCOMPARE(proxy.mapToSource(proxy.index(i, 0)), source.index(i, 0));
        QCOMPARE(proxy.mapFromSource(source.index(i, 0)), proxy.index(i, 0));
    }
    QSignalSpy changed{&proxy, &QAbstractItemModel::dataChanged};
    source.setData(source.index(6, 0), "outside");
    QCOMPARE(changed.count(), 0);
    source.setData(source.index(2, 0), "visible");
    QCOMPARE(changed.count(), 1);
    QCOMPARE(proxy.index(2, 0).data().toString(), QString{"visible"});

    TransactionOverviewProxy empty{0};
    QAbstractItemModelTester empty_tester{&empty, FailureMode::QtTest};
    empty.setSourceModel(&source);
    QCOMPARE(empty.rowCount(), 0);
    QVERIFY(!empty.index(0, 0).isValid());
}

void TransactionOverviewTests::insertRemoveMoveAndReset()
{
    QStringListModel source{{"a", "b", "c", "d", "e", "f", "g"}};
    TransactionOverviewProxy proxy{5};
    proxy.setSourceModel(&source);
    QAbstractItemModelTester tester{&proxy, FailureMode::QtTest};
    auto verify = [&] {
        QCOMPARE(proxy.rowCount(), std::min(5, source.rowCount()));
        for (int i = 0; i < proxy.rowCount(); ++i) QCOMPARE(proxy.index(i, 0).data(), source.index(i, 0).data());
    };
    QPersistentModelIndex old{proxy.index(0, 0)};
    QVERIFY(source.insertRow(0));
    source.setData(source.index(0, 0), "newest");
    QVERIFY(!old.isValid());
    verify();
    QVERIFY(source.moveRows({}, 0, 1, {}, source.rowCount()));
    verify();
    QVERIFY(source.removeRows(0, 6));
    verify();
    source.setStringList({"z", "y", "x", "w", "v", "u"});
    verify();
    source.sort(0);
    verify();
    source.setStringList({});
    verify();
}

void TransactionOverviewTests::sortingAndFiltering()
{
    QStringListModel source{{"a", "b", "c", "d", "e", "f", "g"}};
    QSortFilterProxyModel sorted;
    sorted.setSourceModel(&source);
    sorted.setDynamicSortFilter(true);
    sorted.sort(0, Qt::DescendingOrder);
    TransactionOverviewProxy recent{5};
    recent.setSourceModel(&sorted);
    QAbstractItemModelTester tester{&recent, FailureMode::QtTest};
    QCOMPARE(recent.index(0, 0).data().toString(), QString{"g"});
    source.setData(source.index(0, 0), "z");
    QCOMPARE(recent.index(0, 0).data().toString(), QString{"z"});
    // Click mapping must pass through both proxies to the original wallet row.
    QCOMPARE(sorted.mapToSource(recent.mapToSource(recent.index(0, 0))), source.index(0, 0));
    sorted.setFilterRegularExpression("[bc]");
    QCOMPARE(recent.rowCount(), 2);
    sorted.setFilterRegularExpression("");
    QCOMPARE(recent.rowCount(), 5);
}

void TransactionOverviewTests::clickSurvivesHiddenChanges()
{
    QStringListModel source{{"a", "b", "c", "d", "e", "f", "g"}};
    QSortFilterProxyModel sorted;
    sorted.setSourceModel(&source);
    sorted.sort(0, Qt::DescendingOrder);
    TransactionOverviewProxy recent{5};
    recent.setSourceModel(&sorted);
    QListView view;
    view.setModel(&recent);
    view.setSelectionMode(QAbstractItemView::NoSelection);
    view.show();
    QVERIFY(QTest::qWaitForWindowExposed(&view));

    QSignalSpy clicked{&view, &QListView::clicked};
    QSignalSpy resets{&recent, &QAbstractItemModel::modelReset};
    const QPersistentModelIndex first{recent.index(0, 0)};
    const QPoint point = view.visualRect(first).center();
    QTest::mousePress(view.viewport(), Qt::LeftButton, Qt::NoModifier, point);
    const int hidden_row = source.rowCount();
    QVERIFY(source.insertRow(hidden_row));
    QVERIFY(source.setData(source.index(hidden_row, 0), "aa"));
    QVERIFY(source.removeRow(hidden_row));
    QCoreApplication::processEvents();
    QTest::mouseRelease(view.viewport(), Qt::LeftButton, Qt::NoModifier, point);

    QCOMPARE(clicked.count(), 1);
    QCOMPARE(resets.count(), 0);
    QVERIFY(first.isValid());
    QCOMPARE(clicked.constFirst().constFirst().toModelIndex(), QModelIndex(first));
    QCOMPARE(first.data().toString(), QString{"g"});
}

void TransactionOverviewTests::sourceReplacementAndDestruction()
{
    TransactionOverviewProxy proxy{5};
    QAbstractItemModelTester tester{&proxy, FailureMode::QtTest};
    QStringListModel first{{"a", "b"}};
    auto second = std::make_unique<QStringListModel>(QStringList{"c"});
    proxy.setSourceModel(&first);
    proxy.setSourceModel(second.get());
    first.setStringList({"irrelevant"});
    QCOMPARE(proxy.index(0, 0).data().toString(), QString{"c"});
    second.reset();
    QCOMPARE(proxy.rowCount(), 0);
    QVERIFY(!proxy.index(0, 0).isValid());
    proxy.setSourceModel(&first);
    QCOMPARE(proxy.rowCount(), 1);
    proxy.setSourceModel(nullptr);
    QCOMPARE(proxy.rowCount(), 0);
}

void TransactionOverviewTests::largeHistoryDoesNotScanHiddenRows()
{
    CountingHistory source;
    TransactionOverviewProxy proxy{5};
    proxy.setSourceModel(&source);
    QCOMPARE(proxy.rowCount(), 5);
    // Constructing and querying the prefix must not read 200,000 source rows.
    QCOMPARE(proxy.columnCount(), 6);
    QCOMPARE(proxy.mapToSource(proxy.index(3, 4)), source.index(3, 4));
    QCOMPARE(proxy.mapFromSource(source.index(3, 4)), proxy.index(3, 4));
    QCOMPARE(source.reads, 0);
    for (int i = 0; i < 5; ++i) QCOMPARE(proxy.index(i, 0).data().toInt(), i * 6);
    QCOMPARE(source.reads, 5);
    QSignalSpy changed{&proxy, &QAbstractItemModel::dataChanged};
    source.refreshAll();
    QCOMPARE(changed.count(), 1);
    QCOMPARE(qvariant_cast<QModelIndex>(changed.at(0).at(0)).row(), 0);
    QCOMPARE(qvariant_cast<QModelIndex>(changed.at(0).at(1)).row(), 4);
    QCOMPARE(qvariant_cast<QModelIndex>(changed.at(0).at(1)).column(), 5);
    QCOMPARE(source.reads, 5);
}
