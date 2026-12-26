// Copyright (c) 2026 The Nito Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/releasetransport.h>

#include <QFutureWatcher>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPromise>
#include <QSslConfiguration>
#include <QSslSocket>
#include <QThreadPool>
#include <QTimer>
#include <QUrl>
#include <QtPlugin>

#include <algorithm>
#include <memory>
#include <utility>

// Dynamic Qt discovers TLS plugins at runtime. Static builds need an explicit
// reference to pull the corresponding plugin out of its archive.
#if defined(QT_STATIC) && QT_CONFIG(ssl)
#if defined(Q_OS_WIN) && QT_CONFIG(schannel)
Q_IMPORT_PLUGIN(QSchannelBackend)
#elif defined(Q_OS_MACOS) && QT_CONFIG(securetransport)
Q_IMPORT_PLUGIN(QSecureTransportBackend)
#elif defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
Q_IMPORT_PLUGIN(QTlsBackendOpenSSL)
#endif
#endif

namespace {
#if QT_CONFIG(ssl)
constexpr int TIMEOUT_MS{15000};
constexpr qsizetype MAX_RESPONSE{512 * 1024};

bool DirectHttpsAvailable(const QUrl& url)
{
    for (const char* name : {"https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY",
                             "all_proxy", "ALL_PROXY", "socks_proxy", "SOCKS_PROXY"}) {
        if (!qEnvironmentVariableIsEmpty(name)) return false;
    }

    // Platform proxy discovery can involve a PAC script. Reject mixed lists
    // too, since they can implicitly fall back to a direct connection.
    const auto direct_only = [](const QList<QNetworkProxy>& proxies) {
        return !proxies.isEmpty() && std::all_of(proxies.begin(), proxies.end(), [](const QNetworkProxy& proxy) {
            return proxy.type() == QNetworkProxy::NoProxy;
        });
    };
    const QNetworkProxyQuery query{url};
    return direct_only(QNetworkProxyFactory::proxyForQuery(query)) &&
           (QNetworkProxyFactory::usesSystemConfiguration() || direct_only(QNetworkProxyFactory::systemProxyForQuery(query))) &&
           QSslSocket::supportsSsl();
}

class ReleaseRequest final : public QObject
{
public:
    ReleaseRequest(QObject* context, std::function<void(QByteArray)> callback)
        : QObject(context), m_callback(std::move(callback))
    {
        QTimer::singleShot(TIMEOUT_MS, this, [this] { finish({}); });
        const QUrl url{QStringLiteral("https://api.github.com/repos/NitoNetwork/Nito-core/releases/latest")};
        // Discover proxies off the GUI thread. The worker holds no reference
        // to the wallet or to the potentially short-lived request object.
        auto* watcher = new QFutureWatcher<bool>(this);
        connect(watcher, &QFutureWatcher<bool>::finished, this, [this, watcher, url] {
            if (!m_callback) return;
            if (!watcher->result()) return finish({});
            get(url);
        });
        auto promise = std::make_shared<QPromise<bool>>();
        promise->start();
        watcher->setFuture(promise->future());
        QThreadPool::globalInstance()->start([promise, url] {
            promise->addResult(DirectHttpsAvailable(url));
            promise->finish();
        });
    }

private:
    void get(const QUrl& url)
    {
        auto* manager = new QNetworkAccessManager(this);
        manager->setProxy(QNetworkProxy::NoProxy);
        QNetworkRequest request{url};
        request.setRawHeader("Accept", "application/vnd.github+json");
        request.setRawHeader("Accept-Encoding", "identity");
        request.setRawHeader("User-Agent", "Nito-Core");
        request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
        request.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Manual);
        request.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Manual);
        request.setAttribute(QNetworkRequest::AuthenticationReuseAttribute, QNetworkRequest::Manual);
        request.setAttribute(QNetworkRequest::CacheLoadControlAttribute, QNetworkRequest::AlwaysNetwork);
        request.setAttribute(QNetworkRequest::CacheSaveControlAttribute, false);
        auto ssl = QSslConfiguration::defaultConfiguration();
        ssl.setPeerVerifyMode(QSslSocket::VerifyPeer);
        ssl.setProtocol(QSsl::TlsV1_2OrLater);
        request.setSslConfiguration(ssl);

        m_reply = manager->get(request);
        m_reply->setReadBufferSize(MAX_RESPONSE + 1);
        connect(m_reply, &QNetworkReply::readyRead, this, [this] {
            if (!readChunk()) finish({});
        });
        connect(m_reply, &QNetworkReply::finished, this, [this] {
            if (!m_callback) return;
            if (m_reply->error() != QNetworkReply::NoError ||
                m_reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt() != 200 ||
                !m_reply->attribute(QNetworkRequest::ConnectionEncryptedAttribute).toBool() ||
                !readChunk()) return finish({});
            finish(std::move(m_body));
        });
    }

    bool readChunk()
    {
        if (m_reply->header(QNetworkRequest::ContentLengthHeader).toLongLong() > MAX_RESPONSE) return false;
        m_body += m_reply->read(MAX_RESPONSE - m_body.size() + 1);
        return m_body.size() <= MAX_RESPONSE;
    }

    void finish(QByteArray body)
    {
        auto callback = std::exchange(m_callback, {});
        if (!callback) return;
        if (m_reply && m_reply->isRunning()) m_reply->abort();
        deleteLater();
        callback(std::move(body));
    }

    std::function<void(QByteArray)> m_callback;
    QNetworkReply* m_reply{nullptr};
    QByteArray m_body;
};
#endif // QT_CONFIG(ssl)
} // namespace

void FetchLatestNitoRelease(QObject* context, std::function<void(QByteArray)> callback)
{
    if (!context || !callback) return;
#if QT_CONFIG(ssl)
    new ReleaseRequest(context, std::move(callback));
#else
    QTimer::singleShot(0, context, [callback = std::move(callback)] { callback({}); });
#endif
}
