// Copyright (c) 2026 The Nito Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NITO_QT_RELEASECHECK_H
#define NITO_QT_RELEASECHECK_H

#include <QByteArray>
#include <QString>

#include <functional>

QT_BEGIN_NAMESPACE
class QMessageBox;
class QSettings;
class QWidget;
QT_END_NAMESPACE

namespace ReleaseCheck {
inline constexpr char ENABLED[] = "releaseCheck/enabled";
inline constexpr char LAST_ATTEMPT[] = "releaseCheck/lastAttempt";
inline constexpr char SKIPPED_TAG[] = "releaseCheck/skippedTag";

bool Enabled(const QSettings& settings);
/** Return the stable vMAJOR.MINOR.PATCH tag or an empty string. */
QString ParseRelease(const QByteArray& response);
bool IsNewerRelease(const QString& tag, int major, int minor, int patch);
/** Timestamps are Unix seconds. Zero marks a first attempt. */
bool IsDue(qint64 last_check, qint64 now);
bool NetworkAllowed(bool network_active, bool proxy_configured, bool restricted);
/** The caller owns the dialog and supplies the only two explicit actions. */
QMessageBox* CreateNotice(QWidget* parent, const QString& tag, const QString& current,
                          std::function<void()> on_view, std::function<void()> on_skip);
} // namespace ReleaseCheck

#endif // NITO_QT_RELEASECHECK_H
