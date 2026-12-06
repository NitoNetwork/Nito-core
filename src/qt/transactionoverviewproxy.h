// Copyright (c) 2026 The Nito Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_TRANSACTIONOVERVIEWPROXY_H
#define BITCOIN_QT_TRANSACTIONOVERVIEWPROXY_H

#include <QAbstractProxyModel>
#include <QList>
#include <QMetaObject>
#include <QPersistentModelIndex>

#include <algorithm>
#include <cassert>
#include <utility>

/** Present only the first few rows of an already sorted, flat transaction model.
 *
 * Track the visible source rows by identity so changes elsewhere in the history
 * preserve the view's persistent indexes, including a mouse press in progress.
 */
class TransactionOverviewProxy final : public QAbstractProxyModel
{
public:
    explicit TransactionOverviewProxy(int row_limit, QObject* parent = nullptr)
        : QAbstractProxyModel(parent), m_row_limit(std::max(0, row_limit)) {}

    void setSourceModel(QAbstractItemModel* source) override
    {
        if (source == sourceModel()) return;
        beginResetModel();
        for (const auto& connection : m_connections) disconnect(connection);
        m_connections.clear();
        m_rows.clear();
        QAbstractProxyModel::setSourceModel(source);
        if (source) {
            m_rows = firstRows();
            auto before = [this] { if (m_reset_depth++ == 0) beginResetModel(); };
            auto after = [this] {
                assert(m_reset_depth > 0);
                if (--m_reset_depth == 0) {
                    m_rows = firstRows();
                    endResetModel();
                }
            };
            auto rows_changed = [this](const QModelIndex& parent, int first, int) {
                if (!parent.isValid() && first < m_row_limit) refreshRows();
            };
            m_connections << connect(source, &QAbstractItemModel::rowsInserted, this, rows_changed)
                          << connect(source, &QAbstractItemModel::rowsRemoved, this, rows_changed)
                          << connect(source, &QAbstractItemModel::rowsMoved, this, &TransactionOverviewProxy::refreshRows)
                          << connect(source, &QAbstractItemModel::columnsAboutToBeInserted, this, before)
                          << connect(source, &QAbstractItemModel::columnsInserted, this, after)
                          << connect(source, &QAbstractItemModel::columnsAboutToBeRemoved, this, before)
                          << connect(source, &QAbstractItemModel::columnsRemoved, this, after)
                          << connect(source, &QAbstractItemModel::columnsAboutToBeMoved, this, before)
                          << connect(source, &QAbstractItemModel::columnsMoved, this, after)
                          << connect(source, &QAbstractItemModel::layoutChanged, this, &TransactionOverviewProxy::refreshRows)
                          << connect(source, &QAbstractItemModel::modelAboutToBeReset, this, before)
                          << connect(source, &QAbstractItemModel::modelReset, this, after)
                          << connect(source, &QAbstractItemModel::dataChanged, this,
                              [this](const QModelIndex& first, const QModelIndex& last, const QList<int>& roles) {
                                  if (m_reset_depth || first.parent().isValid() || first.row() >= rowCount()) return;
                                  Q_EMIT dataChanged(index(first.row(), first.column()),
                                      index(std::min(last.row(), rowCount() - 1), last.column()), roles);
                              });
        }
        endResetModel();
    }

    QModelIndex mapToSource(const QModelIndex& proxy_index) const override
    {
        if (!sourceModel() || !proxy_index.isValid() || proxy_index.model() != this ||
            proxy_index.row() >= rowCount() || proxy_index.column() >= columnCount()) return {};
        return QModelIndex(m_rows.at(proxy_index.row())).siblingAtColumn(proxy_index.column());
    }

    QModelIndex mapFromSource(const QModelIndex& source_index) const override
    {
        if (!source_index.isValid() || source_index.model() != sourceModel() || source_index.parent().isValid()) return {};
        const auto row = m_rows.indexOf(source_index.siblingAtColumn(0));
        return row < 0 ? QModelIndex{} : index(static_cast<int>(row), source_index.column());
    }

    QModelIndex index(int row, int column, const QModelIndex& parent = {}) const override
    {
        return hasIndex(row, column, parent) ? createIndex(row, column) : QModelIndex{};
    }

    QModelIndex parent(const QModelIndex&) const override { return {}; }

    int rowCount(const QModelIndex& parent = {}) const override
    {
        return !parent.isValid() && sourceModel() ? static_cast<int>(m_rows.size()) : 0;
    }

    int columnCount(const QModelIndex& parent = {}) const override
    {
        return !parent.isValid() && sourceModel() ? sourceModel()->columnCount() : 0;
    }

private:
    QList<QPersistentModelIndex> firstRows() const
    {
        QList<QPersistentModelIndex> rows;
        const int count = std::min(m_row_limit, sourceModel()->rowCount());
        rows.reserve(count);
        for (int i = 0; i < count; ++i) rows.append(sourceModel()->index(i, 0));
        return rows;
    }

    void refreshRows()
    {
        if (m_reset_depth) return;
        auto rows = firstRows();
        if (rows == m_rows) return;
        beginResetModel();
        m_rows = std::move(rows);
        endResetModel();
    }

    const int m_row_limit;
    int m_reset_depth{0};
    QList<QPersistentModelIndex> m_rows;
    QList<QMetaObject::Connection> m_connections;
};

#endif // BITCOIN_QT_TRANSACTIONOVERVIEWPROXY_H
