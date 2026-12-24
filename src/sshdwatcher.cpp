#include "sshdwatcher.h"

#include <QAction>
#include <QClipboard>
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
    return QString::fromUtf8(QJsonDocument(root).toJson(QJsonDocument::Indented));
}

void SshdWatcher::copyStatus()
{
    if (auto *clipboard = QGuiApplication::clipboard())
        clipboard->setText(statusJson());
}

// ---------------------------------------------------------------- identity

void SshdWatcher::loadIdentityMaps()
{
    m_nameByFingerprint.clear();
    m_nameByKeyComment.clear();
    m_nameByIp.clear();

    const QString configBase = QStandardPaths::writableLocation(QStandardPaths::ConfigLocation);
    QString configPath = configBase + QStringLiteral("/sshd-monitor/agents.json");
    if (!QFile::exists(configPath))
        configPath = configBase + QStringLiteral("/dynamic-island-pro/sshd-agents.json");
    QFile config(configPath);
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

QString SshdWatcher::labelFor(const Session &session) const
{
    QString label = m_nameByFingerprint.value(session.fingerprint);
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
        const QString key = label + QLatin1Char('|') + session.ip + QLatin1Char('|') + session.user;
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
        m_recentAgents.append(group.map);
        if (m_recentAgents.size() >= 12)
            break;
    }

    updateTray();
    Q_EMIT changed();
}

// -------------------------------------------------------------- notifications

void SshdWatcher::notifyStarted(const Session &session)
{
    const QString identity = labelFor(session) + QLatin1Char('|') + session.ip;
    const QDateTime now = QDateTime::currentDateTime();
    const QDateTime last = m_lastNotifyByIdentity.value(identity);
    if (last.isValid() && last.secsTo(now) < kNotifyCooldownSecs)
        return;
    m_lastNotifyByIdentity.insert(identity, now);
    if (m_tray && m_trayAvailable) {
        const QVariantMap map = sessionMap(session, now);
        m_tray->showMessage(QStringLiteral("SSH session started"),
                            map.value(QStringLiteral("label")).toString()
                                + QStringLiteral(" · ")
                                + map.value(QStringLiteral("detail")).toString(),
                            QSystemTrayIcon::Information, 6000);
    }
}

void SshdWatcher::notifyFailed(const Session &session)
{
    const QString identity = QStringLiteral("failed|") + session.ip;
    const QDateTime now = QDateTime::currentDateTime();
    const QDateTime last = m_lastNotifyByIdentity.value(identity);
    if (last.isValid() && last.secsTo(now) < kNotifyCooldownSecs)
        return;
    m_lastNotifyByIdentity.insert(identity, now);
    if (m_tray && m_trayAvailable) {
        m_tray->showMessage(QStringLiteral("SSH login failed"),
                            QStringLiteral("%1@%2 · %3")
                                .arg(session.user, session.ip, session.method),
                            QSystemTrayIcon::Warning, 6000);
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
    const QColor accent = !m_sshdRunning ? QColor(QStringLiteral("#f59e0b"))
                          : active > 0   ? QColor(QStringLiteral("#22c55e"))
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
        painter.setBrush(QColor(QStringLiteral("#22c55e")));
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
        QAction *action = m_trayMenu->addAction(QString());
        action->setVisible(false);
        connect(action, &QAction::triggered, this, [this, action]() {
            if (auto *clipboard = QGuiApplication::clipboard())
                clipboard->setText(action->data().toString());
        });
        m_trayActiveActions.append(action);
    }
    m_trayNoActive = m_trayMenu->addAction(QStringLiteral("No active sessions"));
    m_trayNoActive->setEnabled(false);
    m_trayMenu->addSeparator();
    m_trayRecentHeader = m_trayMenu->addAction(QStringLiteral("Recent"));
    m_trayRecentHeader->setEnabled(false);
    for (int i = 0; i < kTrayRows; ++i) {
        QAction *action = m_trayMenu->addAction(QString());
        action->setEnabled(false);
        action->setVisible(false);
        m_trayRecentActions.append(action);
    }
    m_trayMenu->addSeparator();
    QAction *open = m_trayMenu->addAction(QStringLiteral("Open SSH Sessions"));
    connect(open, &QAction::triggered, this, &SshdWatcher::openSshSessions);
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

    int row = 0;
    for (const QVariant &value : m_activeSessions) {
        if (row >= m_trayActiveActions.size())
            break;
        const QVariantMap session = value.toMap();
        QAction *action = m_trayActiveActions.at(row++);
        action->setText(QStringLiteral("● %1 — %2 · %3")
                            .arg(session.value(QStringLiteral("label")).toString(),
                                 session.value(QStringLiteral("detail")).toString(),
                                 session.value(QStringLiteral("durationText")).toString()));
        action->setData(session.value(QStringLiteral("ip")).toString());
        action->setToolTip(QStringLiteral("Click to copy the source IP"));
        action->setVisible(true);
    }
    for (; row < m_trayActiveActions.size(); ++row)
        m_trayActiveActions.at(row)->setVisible(false);
    m_trayNoActive->setVisible(m_activeSessions.isEmpty());

    row = 0;
    for (const QVariant &value : m_recentAgents) {
        if (row >= m_trayRecentActions.size())
            break;
        const QVariantMap agent = value.toMap();
        const int count = agent.value(QStringLiteral("count")).toInt();
        QString text = QStringLiteral("%1 — %2 · %3")
                           .arg(agent.value(QStringLiteral("label")).toString(),
                                agent.value(QStringLiteral("lastRelative")).toString(),
                                count == 1 ? QStringLiteral("1 session")
                                           : QStringLiteral("%1 sessions").arg(count));
        const int failed = agent.value(QStringLiteral("failedCount")).toInt();
        if (failed > 0)
            text += QStringLiteral(" · %1 failed").arg(failed);
        QAction *action = m_trayRecentActions.at(row++);
        action->setText(text);
        action->setVisible(true);
    }
    for (; row < m_trayRecentActions.size(); ++row)
        m_trayRecentActions.at(row)->setVisible(false);
    m_trayRecentHeader->setVisible(!m_recentAgents.isEmpty());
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
