// Copyright (c) 2026 The Nito Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_RELEASETRANSPORT_H
#define BITCOIN_QT_RELEASETRANSPORT_H

#include <QByteArray>

#include <functional>

class QObject;

/** Call on the GUI thread after checking user consent and node network policy.
 * Returns metadata asynchronously, or an empty array on failure. Destroying
 * context cancels the request and suppresses the callback.
 */
void FetchLatestNitoRelease(QObject* context, std::function<void(QByteArray)> callback);

#endif // BITCOIN_QT_RELEASETRANSPORT_H
