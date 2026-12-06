// Copyright (c) 2026 The Nito Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_TRANSACTIONOVERVIEWPROXY_H
#define BITCOIN_QT_TRANSACTIONOVERVIEWPROXY_H

#include <QAbstractProxyModel>
#include <QList>
#include <QMetaObject>

#include <algorithm>
#include <cassert>

/** Present only the first few rows of an already sorted, flat transaction model.
 *
 * Source structural changes reset this small presentation model. Forwarding
 * the source's row insertion/removal ranges unchanged would violate the model
 * contract when those ranges extend beyond the visible prefix.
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
        QAbstractProxyModel::setSourceModel(source);
        if (source) {
            auto before = [this] { if (m_reset_depth++ == 0) beginResetModel(); };
            auto after = [this] {
                assert(m_reset_depth > 0);
                if (--m_reset_depth == 0) endResetModel();
            };
            m_connections << connect(source, &QAbstractItemModel::rowsAboutToBeInserted, this, before)
                          << connect(source, &QAbstractItemModel::rowsInserted, this, after)
                          << connect(source, &QAbstractItemModel::rowsAboutToBeRemoved, this, before)
                          << connect(source, &QAbstractItemModel::rowsRemoved, this, after)
                          << connect(source, &QAbstractItemModel::rowsAboutToBeMoved, this, before)
                          << connect(source, &QAbstractItemModel::rowsMoved, this, after)
                          << connect(source, &QAbstractItemModel::columnsAboutToBeInserted, this, before)
                          << connect(source, &QAbstractItemModel::columnsInserted, this, after)
                          << connect(source, &QAbstractItemModel::columnsAboutToBeRemoved, this, before)
                          << connect(source, &QAbstractItemModel::columnsRemoved, this, after)
                          << connect(source, &QAbstractItemModel::columnsAboutToBeMoved, this, before)
                          << connect(source, &QAbstractItemModel::columnsMoved, this, after)
                          << connect(source, &QAbstractItemModel::layoutAboutToBeChanged, this, before)
                          << connect(source, &QAbstractItemModel::layoutChanged, this, after)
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
        return sourceModel()->index(proxy_index.row(), proxy_index.column());
    }

    QModelIndex mapFromSource(const QModelIndex& source_index) const override
    {
        if (!source_index.isValid() || source_index.model() != sourceModel() || source_index.parent().isValid()) return {};
        return index(source_index.row(), source_index.column());
    }

    QModelIndex index(int row, int column, const QModelIndex& parent = {}) const override
    {
        return hasIndex(row, column, parent) ? createIndex(row, column) : QModelIndex{};
    }

    QModelIndex parent(const QModelIndex&) const override { return {}; }

    int rowCount(const QModelIndex& parent = {}) const override
    {
        return !parent.isValid() && sourceModel() ? std::min(m_row_limit, sourceModel()->rowCount()) : 0;
    }

    int columnCount(const QModelIndex& parent = {}) const override
    {
        return !parent.isValid() && sourceModel() ? sourceModel()->columnCount() : 0;
    }

private:
    const int m_row_limit;
    int m_reset_depth{0};
    QList<QMetaObject::Connection> m_connections;
};

#endif // BITCOIN_QT_TRANSACTIONOVERVIEWPROXY_H
