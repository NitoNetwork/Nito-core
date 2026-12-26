// Copyright (c) 2026 The Nito Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/releasecheck.h>

#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QSettings>
#include <QVersionNumber>

#include <utility>

namespace ReleaseCheck {
bool Enabled(const QSettings& settings)
{
    const QString value{settings.value(ENABLED, true).toString()};
    return settings.status() == QSettings::NoError && (value == "true" || value == "1");
}

static QVersionNumber ParseVersion(const QString& tag)
{
    // Bound each component to a positive int's range and reject suffixes,
    // whitespace, leading zeroes, and partially parsed versions.
    static const QRegularExpression format{QStringLiteral(R"(\Av(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}\z)")};
    if (tag.size() > 30 || !format.match(tag).hasMatch()) return {};
    return QVersionNumber::fromString(QStringView{tag}.sliced(1));
}

QString ParseRelease(const QByteArray& response)
{
    if (response.isEmpty() || response.size() > 512 * 1024) return {};
    const QJsonObject release{QJsonDocument::fromJson(response).object()};
    // Missing or ill-typed flags must not be interpreted as a stable release.
    if (release.value("draft").toBool(true) || release.value("prerelease").toBool(true)) return {};
    const QString tag{release.value("tag_name").toString()};
    return ParseVersion(tag).isNull() ? QString{} : tag;
}

bool IsNewerRelease(const QString& tag, int major, int minor, int patch)
{
    const QVersionNumber version{ParseVersion(tag)};
    return !version.isNull() && version > QVersionNumber(major, minor, patch);
}

bool IsDue(qint64 last_check, qint64 now)
{
    // A clock adjustment backwards must not cause repeated network requests.
    return now > 0 && last_check >= 0 && (last_check == 0 || now - last_check >= 24 * 60 * 60);
}

bool NetworkAllowed(bool network_active, bool proxy_configured, bool restricted)
{
    return network_active && !proxy_configured && !restricted;
}

QMessageBox* CreateNotice(QWidget* parent, const QString& tag, const QString& current,
                          std::function<void()> on_view, std::function<void()> on_skip)
{
    auto* box = new QMessageBox(QMessageBox::Information,
                                QCoreApplication::translate("NitoGUI", "Nito Core update available"),
                                QCoreApplication::translate("NitoGUI", "Nito Core %1 is available. You are using %2.").arg(tag, current),
                                QMessageBox::NoButton, parent);
    box->setTextFormat(Qt::PlainText);
    auto* view = box->addButton(QCoreApplication::translate("NitoGUI", "View release"), QMessageBox::AcceptRole);
    auto* later = box->addButton(QCoreApplication::translate("NitoGUI", "Remind me later"), QMessageBox::RejectRole);
    auto* skip = box->addButton(QCoreApplication::translate("NitoGUI", "Skip this version"), QMessageBox::ActionRole);
    box->setDefaultButton(later);
    box->setEscapeButton(later);
    QObject::connect(view, &QPushButton::clicked, box, std::move(on_view));
    QObject::connect(skip, &QPushButton::clicked, box, std::move(on_skip));
    return box;
}
} // namespace ReleaseCheck
