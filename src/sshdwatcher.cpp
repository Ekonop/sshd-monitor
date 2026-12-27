#include "sshdwatcher.h"

#include <QAction>
#include <QClipboard>
#include <QDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QHostAddress>
#include <QInputDialog>
#include <QLabel>
#include <QListWidget>
#include <QPushButton>
#include <QSaveFile>
#include <QVBoxLayout>
#include <QDBusConnection>
#include <QDBusInterface>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QGuiApplication>
#include <QIcon>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMenu>
#include <QPainter>
#include <QPixmap>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QSystemTrayIcon>
#include <algorithm>

SshdWatcher *SshdWatcher::s_instance = nullptr;
SshdWatcher::Mode SshdWatcher::s_mode = SshdWatcher::Mode::StandaloneTray;

namespace {
constexpr int kHistoryDays = 7;
constexpr int kMaxSessions = 400;
constexpr int kTrayRows = 6;
// One notification per identity per burst: agents open many short sessions.
constexpr int kNotifyCooldownSecs = 15 * 60;

QString peerKey(const QString &ip, int port)
{
    return ip + QLatin1Char(':') + QString::number(port);
}
} // namespace

SshdWatcher::SshdWatcher(QObject *parent)
    : QObject(parent)
    , m_mode(s_mode)
{
    s_instance = this;

    loadIdentityMaps();
    m_configReloadTimer.setSingleShot(true);
    m_configReloadTimer.setInterval(300);
    connect(&m_configReloadTimer, &QTimer::timeout, this, [this]() {
        loadIdentityMaps();
        watchIdentityConfig();
        publish();
    });
    connect(&m_configWatcher, &QFileSystemWatcher::fileChanged, this,
            [this]() { m_configReloadTimer.start(); });
    connect(&m_configWatcher, &QFileSystemWatcher::directoryChanged, this,
            [this]() { m_configReloadTimer.start(); });
    watchIdentityConfig();

    connect(&m_journalHistory, &QProcess::readyReadStandardOutput, this,
            [this]() { onJournalOutput(&m_journalHistory, false); });
    connect(&m_journalHistory, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this](int, QProcess::ExitStatus) {
                onJournalOutput(&m_journalHistory, false);
                m_historyLoaded = true;
                pollSockets();
                publish();
            });
    connect(&m_journalFollow, &QProcess::readyReadStandardOutput, this,
            [this]() { onJournalOutput(&m_journalFollow, true); });
    connect(&m_journalFollow, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this](int, QProcess::ExitStatus) {
                // journald restarted or the unit vanished; follow again shortly.
                m_followRestartTimer.start(5000);
            });
    m_followRestartTimer.setSingleShot(true);
    connect(&m_followRestartTimer, &QTimer::timeout, this, &SshdWatcher::startJournalFollow);

    connect(&m_ss, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this](int exitCode, QProcess::ExitStatus) {
                QSet<QString> established;
                bool listening = false;
                if (exitCode == 0) {
                    const QString out = QString::fromUtf8(m_ss.readAllStandardOutput());
                    for (const QString &line : out.split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
                        const QVariantMap row = parseSsLine(line);
                        if (row.value(QStringLiteral("state")).toString() == QStringLiteral("ESTAB"))
                            established.insert(peerKey(row.value(QStringLiteral("peerIp")).toString(),
                                                       row.value(QStringLiteral("peerPort")).toInt()));
                        else if (row.value(QStringLiteral("state")).toString() == QStringLiteral("LISTEN"))
                            listening = true;
                    }
                }
                reconcileActive(established, listening);
                publish();
            });

    connect(&m_tailscale, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
            [this](int exitCode, QProcess::ExitStatus) {
                if (exitCode != 0)
                    return;
                const QJsonDocument doc = QJsonDocument::fromJson(m_tailscale.readAllStandardOutput());
                const QJsonObject peers = doc.object().value(QStringLiteral("Peer")).toObject();
                QHash<QString, QString> names;
                for (const QJsonValue &value : peers) {
                    const QJsonObject peer = value.toObject();
                    QString name = peer.value(QStringLiteral("HostName")).toString();
                    if (name.isEmpty()) {
                        name = peer.value(QStringLiteral("DNSName")).toString();
                        name = name.section(QLatin1Char('.'), 0, 0);
                    }
                    if (name.isEmpty())
                        continue;
                    for (const QJsonValue &ip : peer.value(QStringLiteral("TailscaleIPs")).toArray())
                        names.insert(ip.toString(), name);
                }
                if (names != m_tailscaleNameByIp) {
                    m_tailscaleNameByIp = names;
                    publish();
                }
            });

    m_pollTimer.setInterval(4000);
    connect(&m_pollTimer, &QTimer::timeout, this, [this]() {
        pollSockets();
        publish(); // keeps durations / relative times ticking
    });
    m_tailscaleTimer.setInterval(60000);
    connect(&m_tailscaleTimer, &QTimer::timeout, this, &SshdWatcher::pollTailscale);
    m_trayTimer.setInterval(10000);
    connect(&m_trayTimer, &QTimer::timeout, this, [this]() {
        if (!m_trayAvailable)
            setupTray();
    });

    setupTray();
    startJournalHistory();
    startJournalFollow();
    pollSockets();
    pollTailscale();
    m_pollTimer.start();
    m_tailscaleTimer.start();
    m_trayTimer.start();
}

SshdWatcher::~SshdWatcher()
{
    delete m_trayMenu;
    if (s_instance == this)
        s_instance = nullptr;
}

int SshdWatcher::activeCount() const
{
    int count = 0;
    for (const Session &s : m_sessions)
        if (s.status == QStringLiteral("active"))
            ++count;
    return count;
}

int SshdWatcher::failed24h() const
{
    const QDateTime since = QDateTime::currentDateTime().addDays(-1);
    int count = 0;
    for (const Session &s : m_sessions)
        if (s.status == QStringLiteral("failed") && s.started >= since)
            ++count;
    return count;
}

QString SshdWatcher::summary() const
{
    const int active = activeCount();
    QString line = active == 0 ? QStringLiteral("No active SSH sessions")
                 : active == 1 ? QStringLiteral("1 SSH session active")
                               : QStringLiteral("%1 SSH sessions active").arg(active);
    line += m_sshdRunning ? QStringLiteral(" · sshd running") : QStringLiteral(" · sshd not listening");
    const int failed = failed24h();
    if (failed > 0)
        line += QStringLiteral(" · %1 failed in 24h").arg(failed);
    int blacklistedActive = 0;
    for (const Session &session : m_sessions)
        if (session.status == QStringLiteral("active")
            && listStatusFor(session) == QStringLiteral("blacklist"))
            ++blacklistedActive;
    if (blacklistedActive > 0)
        line += QStringLiteral(" · %1 blacklisted active").arg(blacklistedActive);
    return line;
}

void SshdWatcher::refresh()
{
    loadIdentityMaps();
    pollSockets();
    pollTailscale();
    publish();
}

void SshdWatcher::openSshSessions()
{
    if (m_mode == Mode::EmbeddedNoTray) {
        Q_EMIT openSshSessionsRequested();
        return;
    }
    // Standalone tray app: ask Dynamic Island Pro to show its SSH Sessions
    // section, starting it if it is not running yet.
    QDBusInterface island(QStringLiteral("io.github.alnyz.DynamicIslandPro"),
                          QStringLiteral("/Island"),
                          QStringLiteral("io.github.alnyz.DynamicIslandPro"),
                          QDBusConnection::sessionBus());
    if (island.isValid()) {
        island.call(QStringLiteral("openSshSessions"));
        return;
    }
    const QStringList candidates = {
        QDir::homePath() + QStringLiteral("/.local/bin/dynamic-island-pro"),
        QStringLiteral("dynamic-island-pro"),
    };
    for (const QString &program : candidates) {
        if (QProcess::startDetached(program, {QStringLiteral("--ssh-sessions")}))
            return;
    }
}

QString SshdWatcher::statusJson() const
{
    QJsonObject root;
    root.insert(QStringLiteral("summary"), summary());
    root.insert(QStringLiteral("sshdRunning"), m_sshdRunning);
    root.insert(QStringLiteral("activeCount"), activeCount());
    root.insert(QStringLiteral("failed24h"), failed24h());
    root.insert(QStringLiteral("generatedAt"), QDateTime::currentDateTime().toString(Qt::ISODate));
    root.insert(QStringLiteral("activeSessions"),
                QJsonArray::fromVariantList(m_activeSessions));
    root.insert(QStringLiteral("recentAgents"),
                QJsonArray::fromVariantList(m_recentAgents));
    root.insert(QStringLiteral("recentSessions"),
                QJsonArray::fromVariantList(m_recentSessions));
    root.insert(QStringLiteral("identities"),
                QJsonArray::fromVariantList(m_identities));
    return QString::fromUtf8(QJsonDocument(root).toJson(QJsonDocument::Indented));
}

void SshdWatcher::copyStatus()
{
    if (auto *clipboard = QGuiApplication::clipboard())
        clipboard->setText(statusJson());
}

// ---------------------------------------------------------------- identity

QString SshdWatcher::primaryConfigPath() const
{
    return QStandardPaths::writableLocation(QStandardPaths::ConfigLocation)
        + QStringLiteral("/sshd-monitor/agents.json");
}

QString SshdWatcher::canonicalIdentityKey(const QString &raw)
{
    const QString value = raw.trimmed();
    if (value.isEmpty())
        return QString();
    if (value.startsWith(QStringLiteral("fingerprint:"))
        || value.startsWith(QStringLiteral("key:"))
        || value.startsWith(QStringLiteral("ip:"))) {
        const QString rest = value.section(QLatin1Char(':'), 1).trimmed();
        return rest.isEmpty() ? QString()
                              : value.section(QLatin1Char(':'), 0, 0) + QLatin1Char(':') + rest;
    }
    if (value.startsWith(QStringLiteral("SHA256:")))
        return QStringLiteral("fingerprint:") + value;
    if (!QHostAddress(value).isNull())
        return QStringLiteral("ip:") + value;
    return QStringLiteral("key:") + value;
}

QString SshdWatcher::identityKeyForParts(const QString &fingerprint,
                                         const QString &keyComment, const QString &ip)
{
    if (!fingerprint.isEmpty())
        return QStringLiteral("fingerprint:") + fingerprint;
    if (!keyComment.isEmpty())
        return QStringLiteral("key:") + keyComment;
    return QStringLiteral("ip:") + ip;
}

void SshdWatcher::loadIdentityMaps()
{
    m_nameByFingerprint.clear();
    m_nameByKeyComment.clear();
    m_nameByIp.clear();
    m_customNames.clear();
    m_whitelist.clear();
    m_blacklist.clear();

    const QString primary = primaryConfigPath();
    const QString legacy = QStandardPaths::writableLocation(QStandardPaths::ConfigLocation)
        + QStringLiteral("/dynamic-island-pro/sshd-agents.json");
    m_configPath = QFile::exists(primary) ? primary
                   : QFile::exists(legacy) ? legacy
                                           : primary;
    QFile config(m_configPath);
    if (config.open(QIODevice::ReadOnly)) {
        const QJsonObject root = QJsonDocument::fromJson(config.readAll()).object();
        const auto load = [](const QJsonObject &object, QHash<QString, QString> &into) {
            for (auto it = object.constBegin(); it != object.constEnd(); ++it)
                if (!it.value().toString().isEmpty())
                    into.insert(it.key(), it.value().toString());
        };
        load(root.value(QStringLiteral("fingerprints")).toObject(), m_nameByFingerprint);
        load(root.value(QStringLiteral("keys")).toObject(), m_nameByKeyComment);
        load(root.value(QStringLiteral("ips")).toObject(), m_nameByIp);
        const QJsonObject names = root.value(QStringLiteral("names")).toObject();
        for (auto it = names.constBegin(); it != names.constEnd(); ++it) {
            const QString key = canonicalIdentityKey(it.key());
            if (!key.isEmpty() && !it.value().toString().trimmed().isEmpty())
                m_customNames.insert(key, it.value().toString().trimmed());
        }
        const auto loadList = [](const QJsonArray &array, QSet<QString> &into) {
            for (const QJsonValue &value : array) {
                const QString key = canonicalIdentityKey(value.toString());
                if (!key.isEmpty())
                    into.insert(key);
            }
        };
        loadList(root.value(QStringLiteral("whitelist")).toArray(), m_whitelist);
        loadList(root.value(QStringLiteral("blacklist")).toArray(), m_blacklist);
        m_whitelist.subtract(m_blacklist);  // blacklist wins on conflict
    }

    m_commentByFingerprint.clear();
    QFile keys(QDir::homePath() + QStringLiteral("/.ssh/authorized_keys"));
    if (keys.open(QIODevice::ReadOnly | QIODevice::Text)) {
        while (!keys.atEnd()) {
            const QString line = QString::fromUtf8(keys.readLine()).trimmed();
            if (line.isEmpty() || line.startsWith(QLatin1Char('#')))
                continue;
            // [options] type base64 [comment]; the blob is the long base64 field.
            const QStringList fields = line.split(QRegularExpression(QStringLiteral("\\s+")));
            for (int i = 0; i < fields.size(); ++i) {
                if (fields.at(i).size() < 40)
                    continue;
                const QString fingerprint = fingerprintForKeyBlob(fields.at(i));
                if (fingerprint.isEmpty())
                    continue;
                QString comment;
                if (i + 1 < fields.size())
                    comment = fields.mid(i + 1).join(QLatin1Char(' '));
                if (!comment.isEmpty())
                    m_commentByFingerprint.insert(fingerprint, comment);
                break;
            }
        }
    }
}

bool SshdWatcher::saveIdentityConfig()
{
    const QString path = primaryConfigPath();
    QDir dir = QFileInfo(path).dir();
    if (!dir.exists() && !dir.mkpath(QStringLiteral(".")))
        return false;
    // One timestamped backup per run before the first rewrite of a config
    // the user may have hand-edited.
    if (!m_configBackedUp && QFile::exists(path)) {
        const QString backup = path + QStringLiteral(".bak-")
            + QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss"));
        QFile::copy(path, backup);
        m_configBackedUp = true;
    }
    const auto toObject = [](const QHash<QString, QString> &hash) {
        QJsonObject object;
        QStringList keys = hash.keys();
        keys.sort();
        for (const QString &key : keys)
            object.insert(key, hash.value(key));
        return object;
    };
    const auto toArray = [](const QSet<QString> &set) {
        QStringList values(set.constBegin(), set.constEnd());
        values.sort();
        QJsonArray array;
        for (const QString &value : values)
            array.append(value);
        return array;
    };
    QJsonObject root;
    if (!m_customNames.isEmpty())
        root.insert(QStringLiteral("names"), toObject(m_customNames));
    if (!m_whitelist.isEmpty())
        root.insert(QStringLiteral("whitelist"), toArray(m_whitelist));
    if (!m_blacklist.isEmpty())
        root.insert(QStringLiteral("blacklist"), toArray(m_blacklist));
    if (!m_nameByFingerprint.isEmpty())
        root.insert(QStringLiteral("fingerprints"), toObject(m_nameByFingerprint));
    if (!m_nameByKeyComment.isEmpty())
        root.insert(QStringLiteral("keys"), toObject(m_nameByKeyComment));
    if (!m_nameByIp.isEmpty())
        root.insert(QStringLiteral("ips"), toObject(m_nameByIp));

    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly))
        return false;
    file.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
    if (!file.commit())
        return false;
    m_configPath = path;
    watchIdentityConfig();
    return true;
}

void SshdWatcher::watchIdentityConfig()
{
    // Atomic saves replace the file, so watch the directory as well; the
    // island's embedded watcher picks up tray-app renames through this.
    const QStringList watched = m_configWatcher.files() + m_configWatcher.directories();
    if (!watched.isEmpty())
        m_configWatcher.removePaths(watched);
    const QString primary = primaryConfigPath();
    const QString dir = QFileInfo(primary).dir().path();
    QDir().mkpath(dir);
    m_configWatcher.addPath(dir);
    if (QFile::exists(primary))
        m_configWatcher.addPath(primary);
    if (!m_configPath.isEmpty() && m_configPath != primary && QFile::exists(m_configPath))
        m_configWatcher.addPath(m_configPath);
}

bool SshdWatcher::renameIdentity(const QString &identityKey, const QString &name)
{
    const QString key = canonicalIdentityKey(identityKey);
    if (key.isEmpty())
        return false;
    const QString trimmed = name.trimmed();
    if (trimmed.isEmpty())
        m_customNames.remove(key);
    else
        m_customNames.insert(key, trimmed);
    if (!saveIdentityConfig())
        return false;
    publish();
    return true;
}

bool SshdWatcher::setListStatus(const QString &identityKey, const QString &status)
{
    const QString key = canonicalIdentityKey(identityKey);
    if (key.isEmpty())
        return false;
    if (status == QStringLiteral("whitelist")) {
        m_blacklist.remove(key);
        m_whitelist.insert(key);
    } else if (status == QStringLiteral("blacklist")) {
        m_whitelist.remove(key);
        m_blacklist.insert(key);
    } else if (status == QStringLiteral("none")) {
        m_whitelist.remove(key);
        m_blacklist.remove(key);
    } else {
        return false;
    }
    if (!saveIdentityConfig())
        return false;
    publish();
    return true;
}

QString SshdWatcher::listStatusFor(const QString &identityKey) const
{
    const QString key = canonicalIdentityKey(identityKey);
    if (m_blacklist.contains(key))
        return QStringLiteral("blacklist");
    if (m_whitelist.contains(key))
        return QStringLiteral("whitelist");
    return QStringLiteral("none");
}

QString SshdWatcher::identitiesJson() const
{
    return QString::fromUtf8(QJsonDocument(QJsonArray::fromVariantList(m_identities))
                                 .toJson(QJsonDocument::Indented));
}

QString SshdWatcher::fingerprintForKeyBlob(const QString &base64Blob)
{
    const QByteArray blob = QByteArray::fromBase64(base64Blob.toLatin1());
    if (blob.isEmpty())
        return QString();
    QByteArray digest = QCryptographicHash::hash(blob, QCryptographicHash::Sha256).toBase64();
    while (digest.endsWith('='))
        digest.chop(1);
    return QStringLiteral("SHA256:") + QString::fromLatin1(digest);
}

QString SshdWatcher::keyCommentFor(const Session &session) const
{
    return m_commentByFingerprint.value(session.fingerprint);
}

QString SshdWatcher::sourceNameFor(const QString &ip) const
{
    const QString named = m_nameByIp.value(ip);
    if (!named.isEmpty())
        return named;
    return m_tailscaleNameByIp.value(ip);
}

QStringList SshdWatcher::identityKeysFor(const Session &session) const
{
    QStringList keys;
    if (!session.fingerprint.isEmpty())
        keys.append(QStringLiteral("fingerprint:") + session.fingerprint);
    const QString comment = keyCommentFor(session);
    if (!comment.isEmpty())
        keys.append(QStringLiteral("key:") + comment);
    if (!session.ip.isEmpty())
        keys.append(QStringLiteral("ip:") + session.ip);
    return keys;
}

QString SshdWatcher::identityKeyFor(const Session &session) const
{
    return identityKeyForParts(session.fingerprint, keyCommentFor(session), session.ip);
}

QString SshdWatcher::listStatusFor(const Session &session) const
{
    const QStringList keys = identityKeysFor(session);
    for (const QString &key : keys)
        if (m_blacklist.contains(key))
            return QStringLiteral("blacklist");
    for (const QString &key : keys)
        if (m_whitelist.contains(key))
            return QStringLiteral("whitelist");
    return QStringLiteral("none");
}

QString SshdWatcher::labelFor(const Session &session) const
{
    QString label;
    for (const QString &key : identityKeysFor(session)) {
        label = m_customNames.value(key);
        if (!label.isEmpty())
            break;
    }
    if (label.isEmpty())
        label = m_nameByFingerprint.value(session.fingerprint);
    if (label.isEmpty())
        label = m_nameByKeyComment.value(keyCommentFor(session));
    if (label.isEmpty())
        label = sourceNameFor(session.ip);
    if (label.isEmpty())
        label = keyCommentFor(session);
    if (label.isEmpty())
        label = session.ip.isEmpty() ? QStringLiteral("unknown") : session.ip;
    return label;
}

// ------------------------------------------------------------------ journal

void SshdWatcher::startJournalHistory()
{
    if (m_journalHistory.state() != QProcess::NotRunning)
        return;
    m_historyBuffer.clear();
    m_journalHistory.start(QStringLiteral("journalctl"),
                           {QStringLiteral("-u"), QStringLiteral("sshd"),
                            QStringLiteral("--since"),
                            QStringLiteral("-%1 days").arg(kHistoryDays),
                            QStringLiteral("-o"), QStringLiteral("json"),
                            QStringLiteral("--no-pager")});
}

void SshdWatcher::startJournalFollow()
{
    if (m_journalFollow.state() != QProcess::NotRunning)
        return;
    m_followBuffer.clear();
    m_journalFollow.start(QStringLiteral("journalctl"),
                          {QStringLiteral("-u"), QStringLiteral("sshd"),
                           QStringLiteral("-f"), QStringLiteral("-n"), QStringLiteral("0"),
                           QStringLiteral("-o"), QStringLiteral("json"),
                           QStringLiteral("--no-pager")});
}

void SshdWatcher::onJournalOutput(QProcess *process, bool live)
{
    QByteArray &buffer = live ? m_followBuffer : m_historyBuffer;
    buffer += process->readAllStandardOutput();
    int newline = -1;
    bool changedAny = false;
    while ((newline = buffer.indexOf('\n')) >= 0) {
        const QByteArray line = buffer.left(newline);
        buffer.remove(0, newline + 1);
        if (!line.trimmed().isEmpty()) {
            handleJournalLine(line, live);
            changedAny = true;
        }
    }
    if (changedAny) {
        prune();
        publish();
    }
}

void SshdWatcher::handleJournalLine(const QByteArray &line, bool live)
{
    const QJsonObject entry = QJsonDocument::fromJson(line).object();
    if (entry.isEmpty())
        return;
    const QString cursor = entry.value(QStringLiteral("__CURSOR")).toString();
    if (!cursor.isEmpty()) {
        if (m_seenCursors.contains(cursor))
            return;
        if (m_seenCursors.size() > 20000)
            m_seenCursors.clear();
        m_seenCursors.insert(cursor);
    }
    const QString message = entry.value(QStringLiteral("MESSAGE")).toString();
    const qint64 pid = entry.value(QStringLiteral("_PID")).toString().toLongLong();
    const qint64 micros = entry.value(QStringLiteral("__REALTIME_TIMESTAMP")).toString().toLongLong();
    const QDateTime when = micros > 0
        ? QDateTime::fromMSecsSinceEpoch(micros / 1000)
        : QDateTime::currentDateTime();

    QVariantMap event = parseAccepted(message);
    if (!event.isEmpty()) {
        applyAccepted(event, pid, when, live);
        return;
    }
    event = parseFailed(message);
    if (!event.isEmpty()) {
        applyFailed(event, pid, when, live);
        return;
    }
    event = parseClosed(message);
    if (!event.isEmpty())
        applyClosed(event, pid, when);
}

void SshdWatcher::applyAccepted(const QVariantMap &event, qint64 pid, const QDateTime &when, bool live)
{
    Session session;
    session.pid = pid;
    session.user = event.value(QStringLiteral("user")).toString();
    session.ip = event.value(QStringLiteral("ip")).toString();
    session.port = event.value(QStringLiteral("port")).toInt();
    session.method = event.value(QStringLiteral("method")).toString();
    session.keyType = event.value(QStringLiteral("keyType")).toString();
    session.fingerprint = event.value(QStringLiteral("fingerprint")).toString();
    session.status = QStringLiteral("active");
    session.started = when;

    // A socket-first synthetic entry for the same peer is this session.
    for (int i = m_sessions.size() - 1; i >= 0; --i) {
        const Session &other = m_sessions.at(i);
        if (other.synthetic && other.ip == session.ip && other.port == session.port)
            m_sessions.removeAt(i);
    }
    // Same pid + port already recorded (history/follow overlap).
    for (const Session &other : m_sessions) {
        if (other.pid == pid && other.port == session.port
            && other.started == session.started)
            return;
    }
    m_sessions.append(session);
    if (live) {
        if (when.secsTo(QDateTime::currentDateTime()) < 120)
            notifyStarted(session);
        Q_EMIT sessionStarted(sessionMap(session, QDateTime::currentDateTime()));
    }
}

void SshdWatcher::applyFailed(const QVariantMap &event, qint64 pid, const QDateTime &when, bool live)
{
    Session session;
    session.pid = pid;
    session.user = event.value(QStringLiteral("user")).toString();
    session.ip = event.value(QStringLiteral("ip")).toString();
    session.port = event.value(QStringLiteral("port")).toInt();
    session.method = event.value(QStringLiteral("method")).toString();
    session.status = QStringLiteral("failed");
    session.started = when;
    session.ended = when;
    m_sessions.append(session);
    if (live && when.secsTo(QDateTime::currentDateTime()) < 120)
        notifyFailed(session);
}

void SshdWatcher::applyClosed(const QVariantMap &event, qint64 pid, const QDateTime &when)
{
    const QString ip = event.value(QStringLiteral("ip")).toString();
    const int port = event.value(QStringLiteral("port")).toInt();
    for (int i = m_sessions.size() - 1; i >= 0; --i) {
        Session &session = m_sessions[i];
        if (session.status != QStringLiteral("active"))
            continue;
        const bool byPid = pid > 0 && session.pid == pid;
        const bool byPeer = port > 0 && session.port == port
            && (ip.isEmpty() || session.ip == ip);
        if (byPid || byPeer) {
            session.status = QStringLiteral("ended");
            session.ended = when;
            if (m_historyLoaded)
                Q_EMIT sessionEnded(sessionMap(session, QDateTime::currentDateTime()));
            return;
        }
    }
}

// ------------------------------------------------------------------- sockets

void SshdWatcher::pollSockets()
{
    if (m_ss.state() != QProcess::NotRunning)
        return;
    // -a matters: without it ss hides the LISTEN socket, and sshd would
    // look down whenever nobody is connected.
    m_ss.start(QStringLiteral("ss"),
               {QStringLiteral("-H"), QStringLiteral("-tan"),
                QStringLiteral("( sport = :22 )")});
}

void SshdWatcher::pollTailscale()
{
    if (m_tailscale.state() != QProcess::NotRunning)
        return;
    m_tailscale.start(QStringLiteral("tailscale"),
                      {QStringLiteral("status"), QStringLiteral("--json")});
}

void SshdWatcher::reconcileActive(const QSet<QString> &establishedPeers, bool listening)
{
    m_sshdRunning = listening || !establishedPeers.isEmpty();
    const QDateTime now = QDateTime::currentDateTime();

    for (Session &session : m_sessions) {
        if (session.status != QStringLiteral("active"))
            continue;
        const bool established = establishedPeers.contains(peerKey(session.ip, session.port));
        const bool pidAlive = session.pid > 0
            && QFile::exists(QStringLiteral("/proc/%1").arg(session.pid));
        if (established || pidAlive) {
            session.seenActive = true;
        } else if (m_historyLoaded) {
            session.status = QStringLiteral("ended");
            // Only stamp an end time we actually observed.
            if (session.seenActive)
                session.ended = now;
        }
    }

    // Established peers with no journal session: logged in before the
    // history window. Wait one extra poll so a just-accepted session's
    // journal line wins the race.
    QSet<QString> knownPeers;
    for (const Session &session : m_sessions)
        if (session.status == QStringLiteral("active"))
            knownPeers.insert(peerKey(session.ip, session.port));
    for (const QString &peer : establishedPeers) {
        if (knownPeers.contains(peer)) {
            m_unmatchedPeerSince.remove(peer);
            continue;
        }
        const QDateTime since = m_unmatchedPeerSince.value(peer);
        if (!since.isValid()) {
            m_unmatchedPeerSince.insert(peer, now);
            continue;
        }
        if (since.secsTo(now) < 5)
            continue;
        const int colon = peer.lastIndexOf(QLatin1Char(':'));
        Session session;
        session.ip = peer.left(colon);
        session.port = peer.mid(colon + 1).toInt();
        session.status = QStringLiteral("active");
        session.synthetic = true;
        session.seenActive = true;
        m_sessions.append(session);
        m_unmatchedPeerSince.remove(peer);
    }
}

void SshdWatcher::prune()
{
    const QDateTime cutoff = QDateTime::currentDateTime().addDays(-kHistoryDays - 1);
    for (int i = m_sessions.size() - 1; i >= 0; --i) {
        const Session &s = m_sessions.at(i);
        if (s.status != QStringLiteral("active") && s.started.isValid() && s.started < cutoff)
            m_sessions.removeAt(i);
    }
    std::sort(m_sessions.begin(), m_sessions.end(),
              [](const Session &a, const Session &b) { return a.started < b.started; });
    while (m_sessions.size() > kMaxSessions) {
        // Drop the oldest finished entry; never drop an active session.
        int drop = -1;
        for (int i = 0; i < m_sessions.size(); ++i) {
            if (m_sessions.at(i).status != QStringLiteral("active")) {
                drop = i;
                break;
            }
        }
        if (drop < 0)
            break;
        m_sessions.removeAt(drop);
    }
}

// ------------------------------------------------------------------ publish

QString SshdWatcher::durationText(qint64 seconds)
{
    if (seconds < 0)
        return QStringLiteral("—");
    if (seconds < 60)
        return QStringLiteral("%1s").arg(seconds);
    if (seconds < 3600)
        return QStringLiteral("%1m %2s").arg(seconds / 60).arg(seconds % 60, 2, 10, QLatin1Char('0'));
    if (seconds < 86400)
        return QStringLiteral("%1h %2m").arg(seconds / 3600).arg((seconds % 3600) / 60, 2, 10, QLatin1Char('0'));
    return QStringLiteral("%1d %2h").arg(seconds / 86400).arg((seconds % 86400) / 3600);
}

QString SshdWatcher::relativeText(const QDateTime &when, const QDateTime &now)
{
    if (!when.isValid())
        return QStringLiteral("unknown start");
    const qint64 delta = when.secsTo(now);
    if (delta < 45)
        return QStringLiteral("just now");
    if (delta < 3600)
        return QStringLiteral("%1m ago").arg(qMax<qint64>(1, delta / 60));
    if (delta < 86400)
        return QStringLiteral("%1h ago").arg(delta / 3600);
    if (delta < 7 * 86400)
        return QStringLiteral("%1d ago").arg(delta / 86400);
    return when.toString(QStringLiteral("d MMM"));
}

QVariantMap SshdWatcher::sessionMap(const Session &session, const QDateTime &now) const
{
    const QString label = labelFor(session);
    const QString source = sourceNameFor(session.ip);
    const QString comment = keyCommentFor(session);
    const qint64 duration = !session.started.isValid() ? -1
        : session.status == QStringLiteral("active") ? session.started.secsTo(now)
        : session.ended.isValid()                    ? session.started.secsTo(session.ended)
                                                     : -1;

    QString detail;
    if (!session.user.isEmpty())
        detail += session.user + QLatin1Char('@');
    detail += session.ip;
    if (session.port > 0)
        detail += QLatin1Char(':') + QString::number(session.port);
    if (!source.isEmpty() && source != label)
        detail += QStringLiteral(" · ") + source;
    if (!session.method.isEmpty())
        detail += QStringLiteral(" · ") + session.method;
    if (!comment.isEmpty() && comment != label)
        detail += QStringLiteral(" · key ") + comment;

    QVariantMap map;
    map.insert(QStringLiteral("label"), label);
    map.insert(QStringLiteral("identityKey"), identityKeyFor(session));
    map.insert(QStringLiteral("identityKeys"), identityKeysFor(session));
    map.insert(QStringLiteral("listStatus"), listStatusFor(session));
    map.insert(QStringLiteral("sourceName"), source);
    map.insert(QStringLiteral("user"), session.user);
    map.insert(QStringLiteral("ip"), session.ip);
    map.insert(QStringLiteral("port"), session.port);
    map.insert(QStringLiteral("method"), session.method);
    map.insert(QStringLiteral("keyType"), session.keyType);
    map.insert(QStringLiteral("keyComment"), comment);
    map.insert(QStringLiteral("fingerprint"), session.fingerprint);
    map.insert(QStringLiteral("status"), session.status);
    map.insert(QStringLiteral("detail"), detail);
    map.insert(QStringLiteral("startedText"),
               session.started.isValid() ? session.started.toString(QStringLiteral("HH:mm")) : QStringLiteral("—"));
    map.insert(QStringLiteral("startedRelative"), relativeText(session.started, now));
    map.insert(QStringLiteral("durationText"),
               session.status == QStringLiteral("failed") ? QStringLiteral("failed")
                                                          : durationText(duration));
    map.insert(QStringLiteral("startedEpoch"),
               session.started.isValid() ? session.started.toSecsSinceEpoch() : 0);
    map.insert(QStringLiteral("endedEpoch"),
               session.ended.isValid() ? session.ended.toSecsSinceEpoch() : 0);
    return map;
}

void SshdWatcher::publish()
{
    const QDateTime now = QDateTime::currentDateTime();
    QList<Session> sorted = m_sessions;
    std::sort(sorted.begin(), sorted.end(), [](const Session &a, const Session &b) {
        return a.started > b.started;
    });

    m_activeSessions.clear();
    m_recentSessions.clear();
    for (const Session &session : sorted) {
        if (session.status == QStringLiteral("active"))
            m_activeSessions.append(sessionMap(session, now));
        if (m_recentSessions.size() < 30)
            m_recentSessions.append(sessionMap(session, now));
    }

    // Grouped history: one row per identity, so an agent's burst of short
    // sessions reads as one line instead of flooding the list.
    struct Group {
        QVariantMap map;
        int count = 0;
        int failed = 0;
        int unknownDuration = 0;
        qint64 totalSecs = 0;
        QDateTime lastSeen;
        bool active = false;
    };
    QHash<QString, Group> groups;
    QStringList order;
    for (const Session &session : sorted) {
        const QString label = labelFor(session);
        const QString key = identityKeyFor(session) + QLatin1Char('|') + session.user;
        if (!groups.contains(key)) {
            Group group;
            group.map = sessionMap(session, now);
            group.lastSeen = session.started;
            groups.insert(key, group);
            order.append(key);
        }
        Group &group = groups[key];
        group.count += 1;
        if (session.status == QStringLiteral("failed"))
            group.failed += 1;
        if (session.status == QStringLiteral("active"))
            group.active = true;
        if (session.started.isValid() && session.ended.isValid())
            group.totalSecs += session.started.secsTo(session.ended);
        else if (session.status == QStringLiteral("ended"))
            group.unknownDuration += 1;
        if (session.started > group.lastSeen)
            group.lastSeen = session.started;
    }
    m_recentAgents.clear();
    m_identities.clear();
    for (const QString &key : order) {
        Group &group = groups[key];
        group.map.insert(QStringLiteral("count"), group.count);
        group.map.insert(QStringLiteral("failedCount"), group.failed);
        // sshd does not log disconnects at the default level, so older
        // sessions often have no known end; a partial sum would mislead.
        group.map.insert(QStringLiteral("totalText"),
                         group.unknownDuration == 0 && group.totalSecs > 0
                             ? durationText(group.totalSecs)
                             : QString());
        group.map.insert(QStringLiteral("lastRelative"), relativeText(group.lastSeen, now));
        group.map.insert(QStringLiteral("status"),
                         group.active ? QStringLiteral("active")
                                      : (group.failed == group.count ? QStringLiteral("failed")
                                                                      : QStringLiteral("ended")));
        m_identities.append(group.map);
        if (m_recentAgents.size() < 12)
            m_recentAgents.append(group.map);
    }
    // Configured identities with no sessions in the window still belong in
    // the manage list, or a whitelist/blacklist entry could never be undone.
    QSet<QString> seenKeys;
    for (const QVariant &value : m_identities) {
        const QVariantMap identity = value.toMap();
        seenKeys.insert(identity.value(QStringLiteral("identityKey")).toString());
        for (const QVariant &key : identity.value(QStringLiteral("identityKeys")).toList())
            seenKeys.insert(key.toString());
    }
    QSet<QString> configured = m_whitelist + m_blacklist;
    for (auto it = m_customNames.constBegin(); it != m_customNames.constEnd(); ++it)
        configured.insert(it.key());
    QStringList configuredSorted(configured.constBegin(), configured.constEnd());
    configuredSorted.sort();
    for (const QString &key : configuredSorted) {
        if (seenKeys.contains(key))
            continue;
        QVariantMap map;
        map.insert(QStringLiteral("identityKey"), key);
        const QString rest = key.section(QLatin1Char(':'), 1);
        QString label = m_customNames.value(key);
        if (label.isEmpty() && key.startsWith(QStringLiteral("key:")))
            label = m_nameByKeyComment.value(rest);
        if (label.isEmpty() && key.startsWith(QStringLiteral("ip:")))
            label = sourceNameFor(rest);
        if (label.isEmpty() && key.startsWith(QStringLiteral("fingerprint:")))
            label = m_nameByFingerprint.value(rest, m_commentByFingerprint.value(rest));
        map.insert(QStringLiteral("label"), label.isEmpty() ? rest : label);
        map.insert(QStringLiteral("detail"), key);
        map.insert(QStringLiteral("listStatus"), listStatusFor(key));
        map.insert(QStringLiteral("count"), 0);
        map.insert(QStringLiteral("failedCount"), 0);
        map.insert(QStringLiteral("status"), QStringLiteral("configured"));
        map.insert(QStringLiteral("lastRelative"), QStringLiteral("no recent sessions"));
        m_identities.append(map);
    }
    if (m_manageDialog && m_manageDialog->isVisible())
        rebuildManageList();

    updateTray();
    Q_EMIT changed();
}

// -------------------------------------------------------------- notifications

void SshdWatcher::notifyStarted(const Session &session)
{
    const QString status = listStatusFor(session);
    if (status == QStringLiteral("whitelist"))
        return;  // trusted identity: logins are expected, stay quiet
    const bool blacklisted = status == QStringLiteral("blacklist");
    const QString identity = identityKeyFor(session);
    const QDateTime now = QDateTime::currentDateTime();
    const QDateTime last = m_lastNotifyByIdentity.value(identity);
    if (!blacklisted && last.isValid() && last.secsTo(now) < kNotifyCooldownSecs)
        return;
    m_lastNotifyByIdentity.insert(identity, now);
    if (m_tray && m_trayAvailable) {
        const QVariantMap map = sessionMap(session, now);
        m_tray->showMessage(blacklisted ? QStringLiteral("Blacklisted SSH login")
                                        : QStringLiteral("SSH session started"),
                            map.value(QStringLiteral("label")).toString()
                                + QStringLiteral(" · ")
                                + map.value(QStringLiteral("detail")).toString(),
                            blacklisted ? QSystemTrayIcon::Critical
                                        : QSystemTrayIcon::Information,
                            blacklisted ? 10000 : 6000);
    }
}

void SshdWatcher::notifyFailed(const Session &session)
{
    // Failed attempts notify even from whitelisted sources: a trusted IP can
    // be spoofed or brute-forced. Blacklisted sources bypass the cooldown.
    const bool blacklisted = listStatusFor(session) == QStringLiteral("blacklist");
    const QString identity = QStringLiteral("failed|") + session.ip;
    const QDateTime now = QDateTime::currentDateTime();
    const QDateTime last = m_lastNotifyByIdentity.value(identity);
    if (!blacklisted && last.isValid() && last.secsTo(now) < kNotifyCooldownSecs)
        return;
    m_lastNotifyByIdentity.insert(identity, now);
    if (m_tray && m_trayAvailable) {
        m_tray->showMessage(blacklisted ? QStringLiteral("Blacklisted SSH login failed")
                                        : QStringLiteral("SSH login failed"),
                            QStringLiteral("%1@%2 · %3")
                                .arg(session.user, session.ip, session.method),
                            blacklisted ? QSystemTrayIcon::Critical
                                        : QSystemTrayIcon::Warning,
                            blacklisted ? 10000 : 6000);
    }
}

// ---------------------------------------------------------------------- tray

QIcon SshdWatcher::trayIcon() const
{
    const int size = 64;
    QPixmap pixmap(size, size);
    pixmap.fill(Qt::transparent);
    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing);

    const int active = activeCount();
    bool blacklistedActive = false;
    for (const Session &session : m_sessions)
        if (session.status == QStringLiteral("active")
            && listStatusFor(session) == QStringLiteral("blacklist"))
            blacklistedActive = true;
    const QColor accent = blacklistedActive ? QColor(QStringLiteral("#ef4444"))
                          : !m_sshdRunning  ? QColor(QStringLiteral("#f59e0b"))
                          : active > 0      ? QColor(QStringLiteral("#22c55e"))
                                            : QColor(QStringLiteral("#38bdf8"));

    painter.setPen(Qt::NoPen);
    painter.setBrush(QColor(18, 20, 26, 235));
    painter.drawRoundedRect(QRectF(2, 2, size - 4, size - 4), 14, 14);
    painter.setBrush(Qt::NoBrush);
    painter.setPen(QPen(QColor(255, 255, 255, 40), 2));
    painter.drawRoundedRect(QRectF(3, 3, size - 6, size - 6), 13, 13);

    // Terminal prompt ">_"
    QFont font = painter.font();
    font.setFamily(QStringLiteral("monospace"));
    font.setPixelSize(30);
    font.setBold(true);
    painter.setFont(font);
    painter.setPen(accent);
    painter.drawText(QRectF(0, 6, size, size - 12), Qt::AlignCenter, QStringLiteral("> _"));

    if (active > 0) {
        const QString badge = QString::number(qMin(active, 99));
        const qreal diameter = badge.size() > 1 ? 30 : 24;
        const QRectF circle(size - diameter - 1, 1, diameter, diameter);
        painter.setPen(QPen(QColor(18, 20, 26), 2));
        painter.setBrush(blacklistedActive ? QColor(QStringLiteral("#ef4444"))
                                           : QColor(QStringLiteral("#22c55e")));
        painter.drawEllipse(circle);
        QFont badgeFont = painter.font();
        badgeFont.setPixelSize(badge.size() > 1 ? 16 : 18);
        painter.setFont(badgeFont);
        painter.setPen(QColor(10, 26, 16));
        painter.drawText(circle, Qt::AlignCenter, badge);
    } else if (failed24h() > 0 && m_sshdRunning) {
        painter.setPen(Qt::NoPen);
        painter.setBrush(QColor(QStringLiteral("#f59e0b")));
        painter.drawEllipse(QRectF(size - 18, size - 18, 14, 14));
    }
    painter.end();
    return QIcon(pixmap);
}

void SshdWatcher::setupTray()
{
    if (m_mode == Mode::EmbeddedNoTray) {
        m_trayAvailable = false;
        return;
    }
    if (m_tray) {
        m_trayAvailable = QSystemTrayIcon::isSystemTrayAvailable();
        if (m_trayAvailable && !m_tray->isVisible())
            m_tray->show();
        updateTray();
        return;
    }
    if (!QSystemTrayIcon::isSystemTrayAvailable()) {
        m_trayAvailable = false;
        return;
    }

    m_tray = new QSystemTrayIcon(this);
    m_trayMenu = new QMenu();

    m_trayHeader = m_trayMenu->addAction(QStringLiteral("SSH monitor"));
    m_trayHeader->setEnabled(false);
    m_trayMenu->addSeparator();
    m_trayActiveHeader = m_trayMenu->addAction(QStringLiteral("Active now"));
    m_trayActiveHeader->setEnabled(false);
    for (int i = 0; i < kTrayRows; ++i) {
        QMenu *submenu = m_trayMenu->addMenu(QString());
        submenu->menuAction()->setVisible(false);
        m_trayActiveMenus.append(submenu);
    }
    m_trayNoActive = m_trayMenu->addAction(QStringLiteral("No active sessions"));
    m_trayNoActive->setEnabled(false);
    m_trayMenu->addSeparator();
    m_trayRecentHeader = m_trayMenu->addAction(QStringLiteral("Recent"));
    m_trayRecentHeader->setEnabled(false);
    for (int i = 0; i < kTrayRows; ++i) {
        QMenu *submenu = m_trayMenu->addMenu(QString());
        submenu->menuAction()->setVisible(false);
        m_trayRecentMenus.append(submenu);
    }
    m_trayMenu->addSeparator();
    QAction *open = m_trayMenu->addAction(QStringLiteral("Open SSH Sessions"));
    connect(open, &QAction::triggered, this, &SshdWatcher::openSshSessions);
    QAction *manage = m_trayMenu->addAction(QStringLiteral("Manage identities…"));
    connect(manage, &QAction::triggered, this, &SshdWatcher::showManageIdentities);
    QAction *refreshAction = m_trayMenu->addAction(QStringLiteral("Refresh now"));
    connect(refreshAction, &QAction::triggered, this, &SshdWatcher::refresh);
    QAction *copy = m_trayMenu->addAction(QStringLiteral("Copy SSH status (JSON)"));
    connect(copy, &QAction::triggered, this, &SshdWatcher::copyStatus);
    m_trayMenu->addSeparator();
    QAction *quit = m_trayMenu->addAction(QStringLiteral("Quit SSH Monitor"));
    connect(quit, &QAction::triggered, qApp, &QCoreApplication::quit);

    m_tray->setContextMenu(m_trayMenu);
    connect(m_tray, &QSystemTrayIcon::activated, this,
            [this](QSystemTrayIcon::ActivationReason reason) {
                if (reason == QSystemTrayIcon::Trigger
                    || reason == QSystemTrayIcon::DoubleClick)
                    openSshSessions();
                else if (reason == QSystemTrayIcon::MiddleClick)
                    refresh();
            });
    connect(m_tray, &QSystemTrayIcon::messageClicked, this, &SshdWatcher::openSshSessions);

    m_trayAvailable = true;
    updateTray(); // icon first, or Qt warns "No Icon set" on show
    m_tray->show();
}

void SshdWatcher::updateTray()
{
    if (!m_tray)
        return;
    m_tray->setIcon(trayIcon());

    QString tooltip = QStringLiteral("SSH monitor — ") + summary();
    for (const QVariant &value : m_activeSessions) {
        const QVariantMap session = value.toMap();
        tooltip += QStringLiteral("\n● ")
            + session.value(QStringLiteral("label")).toString()
            + QStringLiteral(" · ")
            + session.value(QStringLiteral("detail")).toString()
            + QStringLiteral(" · ")
            + session.value(QStringLiteral("durationText")).toString();
    }
    m_tray->setToolTip(tooltip);

    if (!m_trayMenu)
        return;
    m_trayHeader->setText(summary());

    // Rebuilding submenus every publish (4s) would fight an open menu, so
    // only rebuild when identities/labels/list status actually change.
    QString signature;
    for (const QVariant &value : m_activeSessions) {
        const QVariantMap session = value.toMap();
        signature += session.value(QStringLiteral("identityKey")).toString()
            + session.value(QStringLiteral("label")).toString()
            + session.value(QStringLiteral("listStatus")).toString() + QLatin1Char(';');
    }
    signature += QLatin1Char('|');
    for (const QVariant &value : m_recentAgents) {
        const QVariantMap agent = value.toMap();
        signature += agent.value(QStringLiteral("identityKey")).toString()
            + agent.value(QStringLiteral("label")).toString()
            + agent.value(QStringLiteral("listStatus")).toString()
            + QString::number(agent.value(QStringLiteral("count")).toInt())
            + QString::number(agent.value(QStringLiteral("failedCount")).toInt())
            + QLatin1Char(';');
    }
    if (signature == m_trayMenuSignature)
        return;
    m_trayMenuSignature = signature;

    const auto badge = [](const QString &status) {
        return status == QStringLiteral("whitelist") ? QStringLiteral(" ✓ trusted")
               : status == QStringLiteral("blacklist") ? QStringLiteral(" ⛔ blacklisted")
                                                       : QString();
    };
    const auto fillIdentityMenu = [this](QMenu *menu, const QVariantMap &identity,
                                         bool active) {
        menu->clear();
        const QString key = identity.value(QStringLiteral("identityKey")).toString();
        const QString label = identity.value(QStringLiteral("label")).toString();
        const QString status = identity.value(QStringLiteral("listStatus")).toString();
        QAction *detail = menu->addAction(
            identity.value(QStringLiteral("detail")).toString()
            + (active ? QStringLiteral(" · ")
                            + identity.value(QStringLiteral("durationText")).toString()
                      : QStringLiteral(" · ")
                            + identity.value(QStringLiteral("lastRelative")).toString()));
        detail->setEnabled(false);
        menu->addSeparator();
        QAction *rename = menu->addAction(QStringLiteral("Rename…"));
        connect(rename, &QAction::triggered, this,
                [this, key, label]() { promptRename(key, label); });
        if (status != QStringLiteral("whitelist")) {
            QAction *whitelist = menu->addAction(QStringLiteral("Whitelist (trusted, quiet)"));
            connect(whitelist, &QAction::triggered, this,
                    [this, key]() { setListStatus(key, QStringLiteral("whitelist")); });
        }
        if (status != QStringLiteral("blacklist")) {
            QAction *blacklist = menu->addAction(QStringLiteral("Blacklist (always alert)"));
            connect(blacklist, &QAction::triggered, this,
                    [this, key]() { setListStatus(key, QStringLiteral("blacklist")); });
        }
        if (status != QStringLiteral("none")) {
            QAction *unlist = menu->addAction(QStringLiteral("Remove from lists"));
            connect(unlist, &QAction::triggered, this,
                    [this, key]() { setListStatus(key, QStringLiteral("none")); });
        }
        const QString ip = identity.value(QStringLiteral("ip")).toString();
        if (!ip.isEmpty()) {
            menu->addSeparator();
            QAction *copyIp = menu->addAction(QStringLiteral("Copy source IP"));
            connect(copyIp, &QAction::triggered, this, [ip]() {
                if (auto *clipboard = QGuiApplication::clipboard())
                    clipboard->setText(ip);
            });
        }
    };

    int row = 0;
    for (const QVariant &value : m_activeSessions) {
        if (row >= m_trayActiveMenus.size())
            break;
        const QVariantMap session = value.toMap();
        QMenu *menu = m_trayActiveMenus.at(row++);
        menu->setTitle(QStringLiteral("● %1%2")
                           .arg(session.value(QStringLiteral("label")).toString(),
                                badge(session.value(QStringLiteral("listStatus")).toString())));
        fillIdentityMenu(menu, session, true);
        menu->menuAction()->setVisible(true);
    }
    for (; row < m_trayActiveMenus.size(); ++row)
        m_trayActiveMenus.at(row)->menuAction()->setVisible(false);
    m_trayNoActive->setVisible(m_activeSessions.isEmpty());

    row = 0;
    for (const QVariant &value : m_recentAgents) {
        if (row >= m_trayRecentMenus.size())
            break;
        const QVariantMap agent = value.toMap();
        const int count = agent.value(QStringLiteral("count")).toInt();
        QString text = QStringLiteral("%1%2 — %3 · %4")
                           .arg(agent.value(QStringLiteral("label")).toString(),
                                badge(agent.value(QStringLiteral("listStatus")).toString()),
                                agent.value(QStringLiteral("lastRelative")).toString(),
                                count == 1 ? QStringLiteral("1 session")
                                           : QStringLiteral("%1 sessions").arg(count));
        const int failed = agent.value(QStringLiteral("failedCount")).toInt();
        if (failed > 0)
            text += QStringLiteral(" · %1 failed").arg(failed);
        QMenu *menu = m_trayRecentMenus.at(row++);
        menu->setTitle(text);
        fillIdentityMenu(menu, agent, false);
        menu->menuAction()->setVisible(true);
    }
    for (; row < m_trayRecentMenus.size(); ++row)
        m_trayRecentMenus.at(row)->menuAction()->setVisible(false);
    m_trayRecentHeader->setVisible(!m_recentAgents.isEmpty());
}

// --------------------------------------------------------- identity manager

void SshdWatcher::promptRename(const QString &identityKey, const QString &currentLabel)
{
    bool ok = false;
    const QString name = QInputDialog::getText(
        nullptr, QStringLiteral("Rename identity"),
        QStringLiteral("Name for %1\n(empty clears the custom name)").arg(identityKey),
        QLineEdit::Normal, currentLabel, &ok);
    if (ok)
        renameIdentity(identityKey, name);
}

void SshdWatcher::promptAddToList(const QString &status)
{
    bool ok = false;
    const QString raw = QInputDialog::getText(
        nullptr,
        status == QStringLiteral("whitelist") ? QStringLiteral("Whitelist identity")
                                              : QStringLiteral("Blacklist identity"),
        QStringLiteral("IP address, SHA256: fingerprint, or key comment:"),
        QLineEdit::Normal, QString(), &ok);
    if (!ok || raw.trimmed().isEmpty())
        return;
    const QString key = canonicalIdentityKey(raw);
    if (key.isEmpty() || !setListStatus(key, status))
        return;
    const QString name = QInputDialog::getText(
        nullptr, QStringLiteral("Name it (optional)"),
        QStringLiteral("Display name for %1").arg(key), QLineEdit::Normal, QString(), &ok);
    if (ok && !name.trimmed().isEmpty())
        renameIdentity(key, name);
}

void SshdWatcher::rebuildManageList()
{
    if (!m_manageList)
        return;
    QString selectedKey;
    if (QListWidgetItem *current = m_manageList->currentItem())
        selectedKey = current->data(Qt::UserRole).toString();
    m_manageList->clear();
    for (const QVariant &value : m_identities) {
        const QVariantMap identity = value.toMap();
        const QString status = identity.value(QStringLiteral("listStatus")).toString();
        const QString badge = status == QStringLiteral("whitelist") ? QStringLiteral("✓ trusted")
                              : status == QStringLiteral("blacklist")
                                  ? QStringLiteral("⛔ blacklisted")
                                  : QStringLiteral("—");
        const int count = identity.value(QStringLiteral("count")).toInt();
        auto *item = new QListWidgetItem(
            QStringLiteral("%1  ·  %2  ·  %3%4")
                .arg(identity.value(QStringLiteral("label")).toString(), badge,
                     identity.value(QStringLiteral("lastRelative")).toString(),
                     count > 0 ? QStringLiteral(" · %1 sessions").arg(count) : QString()));
        item->setData(Qt::UserRole, identity.value(QStringLiteral("identityKey")));
        item->setToolTip(identity.value(QStringLiteral("identityKey")).toString()
                         + QStringLiteral("\n")
                         + identity.value(QStringLiteral("detail")).toString());
        m_manageList->addItem(item);
        if (item->data(Qt::UserRole).toString() == selectedKey)
            m_manageList->setCurrentItem(item);
    }
    if (m_identities.isEmpty()) {
        auto *item = new QListWidgetItem(QStringLiteral("No identities seen yet"));
        item->setFlags(Qt::NoItemFlags);
        m_manageList->addItem(item);
    }
}

void SshdWatcher::showManageIdentities()
{
    if (m_manageDialog) {
        rebuildManageList();
        m_manageDialog->show();
        m_manageDialog->raise();
        m_manageDialog->activateWindow();
        return;
    }
    auto *dialog = new QDialog();
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setWindowTitle(QStringLiteral("SSH Monitor — Manage identities"));
    dialog->resize(560, 420);
    m_manageDialog = dialog;

    auto *layout = new QVBoxLayout(dialog);
    auto *hint = new QLabel(
        QStringLiteral("Whitelisted identities are trusted and log in quietly. "
                       "Blacklisted identities always alert and turn the tray red "
                       "while active (flagging only — sshd itself is not blocked)."),
        dialog);
    hint->setWordWrap(true);
    layout->addWidget(hint);

    m_manageList = new QListWidget(dialog);
    layout->addWidget(m_manageList);

    const auto selected = [this]() -> QVariantMap {
        if (!m_manageList || !m_manageList->currentItem())
            return {};
        const QString key = m_manageList->currentItem()->data(Qt::UserRole).toString();
        for (const QVariant &value : m_identities) {
            const QVariantMap identity = value.toMap();
            if (identity.value(QStringLiteral("identityKey")).toString() == key)
                return identity;
        }
        return {};
    };

    auto *buttons = new QHBoxLayout();
    const auto addButton = [dialog, buttons](const QString &text) {
        auto *button = new QPushButton(text, dialog);
        buttons->addWidget(button);
        return button;
    };
    QPushButton *rename = addButton(QStringLiteral("Rename…"));
    QPushButton *whitelist = addButton(QStringLiteral("Whitelist"));
    QPushButton *blacklist = addButton(QStringLiteral("Blacklist"));
    QPushButton *unlist = addButton(QStringLiteral("Remove from lists"));
    layout->addLayout(buttons);

    auto *buttons2 = new QHBoxLayout();
    auto *addWhitelist = new QPushButton(QStringLiteral("Add to whitelist…"), dialog);
    auto *addBlacklist = new QPushButton(QStringLiteral("Add to blacklist…"), dialog);
    auto *close = new QPushButton(QStringLiteral("Close"), dialog);
    buttons2->addWidget(addWhitelist);
    buttons2->addWidget(addBlacklist);
    buttons2->addStretch();
    buttons2->addWidget(close);
    layout->addLayout(buttons2);

    connect(rename, &QPushButton::clicked, this, [this, selected]() {
        const QVariantMap identity = selected();
        if (!identity.isEmpty())
            promptRename(identity.value(QStringLiteral("identityKey")).toString(),
                         identity.value(QStringLiteral("label")).toString());
    });
    connect(m_manageList, &QListWidget::itemDoubleClicked, this,
            [this, selected](QListWidgetItem *) {
                const QVariantMap identity = selected();
                if (!identity.isEmpty())
                    promptRename(identity.value(QStringLiteral("identityKey")).toString(),
                                 identity.value(QStringLiteral("label")).toString());
            });
    connect(whitelist, &QPushButton::clicked, this, [this, selected]() {
        const QVariantMap identity = selected();
        if (!identity.isEmpty())
            setListStatus(identity.value(QStringLiteral("identityKey")).toString(),
                          QStringLiteral("whitelist"));
    });
    connect(blacklist, &QPushButton::clicked, this, [this, selected]() {
        const QVariantMap identity = selected();
        if (!identity.isEmpty())
            setListStatus(identity.value(QStringLiteral("identityKey")).toString(),
                          QStringLiteral("blacklist"));
    });
    connect(unlist, &QPushButton::clicked, this, [this, selected]() {
        const QVariantMap identity = selected();
        if (!identity.isEmpty())
            setListStatus(identity.value(QStringLiteral("identityKey")).toString(),
                          QStringLiteral("none"));
    });
    connect(addWhitelist, &QPushButton::clicked, this,
            [this]() { promptAddToList(QStringLiteral("whitelist")); });
    connect(addBlacklist, &QPushButton::clicked, this,
            [this]() { promptAddToList(QStringLiteral("blacklist")); });
    connect(close, &QPushButton::clicked, dialog, &QDialog::close);

    rebuildManageList();
    dialog->show();
}

// ------------------------------------------------------------------- parsers

QVariantMap SshdWatcher::parseAccepted(const QString &message)
{
    static const QRegularExpression re(
        QStringLiteral(R"(^Accepted (\S+) for (\S+) from (\S+) port (\d+)(?: ssh2(?:: (\S+) (SHA256:\S+))?)?)"));
    const QRegularExpressionMatch match = re.match(message);
    if (!match.hasMatch())
        return {};
    QVariantMap map;
    map.insert(QStringLiteral("method"), match.captured(1));
    map.insert(QStringLiteral("user"), match.captured(2));
    map.insert(QStringLiteral("ip"), match.captured(3));
    map.insert(QStringLiteral("port"), match.captured(4).toInt());
    map.insert(QStringLiteral("keyType"), match.captured(5));
    map.insert(QStringLiteral("fingerprint"), match.captured(6));
    return map;
}

QVariantMap SshdWatcher::parseFailed(const QString &message)
{
    static const QRegularExpression failedRe(
        QStringLiteral(R"(^Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+))"));
    QRegularExpressionMatch match = failedRe.match(message);
    if (match.hasMatch()) {
        QVariantMap map;
        map.insert(QStringLiteral("method"), match.captured(1));
        map.insert(QStringLiteral("user"), match.captured(2));
        map.insert(QStringLiteral("ip"), match.captured(3));
        map.insert(QStringLiteral("port"), match.captured(4).toInt());
        return map;
    }
    static const QRegularExpression invalidRe(
        QStringLiteral(R"(^Invalid user (\S+) from (\S+) port (\d+))"));
    match = invalidRe.match(message);
    if (match.hasMatch()) {
        QVariantMap map;
        map.insert(QStringLiteral("method"), QStringLiteral("invalid user"));
        map.insert(QStringLiteral("user"), match.captured(1));
        map.insert(QStringLiteral("ip"), match.captured(2));
        map.insert(QStringLiteral("port"), match.captured(3).toInt());
        return map;
    }
    return {};
}

QVariantMap SshdWatcher::parseClosed(const QString &message)
{
    static const QRegularExpression disconnectedRe(
        QStringLiteral(R"(^Disconnected from (?:user (\S+) )?(\S+) port (\d+))"));
    QRegularExpressionMatch match = disconnectedRe.match(message);
    if (match.hasMatch()) {
        QVariantMap map;
        map.insert(QStringLiteral("user"), match.captured(1));
        map.insert(QStringLiteral("ip"), match.captured(2));
        map.insert(QStringLiteral("port"), match.captured(3).toInt());
        return map;
    }
    static const QRegularExpression closedRe(
        QStringLiteral(R"(^Connection closed by (?:(?:authenticating|invalid) user (\S+) )?(\S+) port (\d+))"));
    match = closedRe.match(message);
    if (match.hasMatch()) {
        QVariantMap map;
        map.insert(QStringLiteral("user"), match.captured(1));
        map.insert(QStringLiteral("ip"), match.captured(2));
        map.insert(QStringLiteral("port"), match.captured(3).toInt());
        return map;
    }
    static const QRegularExpression pamClosedRe(
        QStringLiteral(R"(session closed for user (\S+))"));
    match = pamClosedRe.match(message);
    if (match.hasMatch()) {
        QVariantMap map;
        map.insert(QStringLiteral("user"), match.captured(1).section(QLatin1Char('('), 0, 0));
        map.insert(QStringLiteral("port"), 0);
        return map;
    }
    return {};
}

QVariantMap SshdWatcher::parseSsLine(const QString &line)
{
    const QStringList fields = line.simplified().split(QLatin1Char(' '), Qt::SkipEmptyParts);
    if (fields.size() < 5)
        return {};
    const QString peer = fields.last();
    const int colon = peer.lastIndexOf(QLatin1Char(':'));
    if (colon <= 0)
        return {};
    QString ip = peer.left(colon);
    if (ip.startsWith(QLatin1Char('[')) && ip.endsWith(QLatin1Char(']')))
        ip = ip.mid(1, ip.size() - 2);
    QVariantMap map;
    map.insert(QStringLiteral("state"), fields.first());
    map.insert(QStringLiteral("peerIp"), ip);
    map.insert(QStringLiteral("peerPort"), peer.mid(colon + 1).toInt());
    return map;
}
