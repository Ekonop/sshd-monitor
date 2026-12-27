#pragma once

#include <QDateTime>
#include <QFileSystemWatcher>
#include <QPointer>
#include <QHash>
#include <QIcon>
#include <QList>
#include <QObject>
#include <QProcess>
#include <QSet>
#include <QString>
#include <QTimer>
#include <QVariantList>
#include <QVariantMap>
#include <qqmlintegration.h>

class QAction;
class QDialog;
class QListWidget;
class QMenu;
class QSystemTrayIcon;

// SSH session monitor: who is logged into this machine over SSH right now,
// and who has been recently (agents included).
//
// Sources, all unprivileged:
//   * `journalctl -u sshd -o json` for accepted / failed / disconnected
//     events (history + live follow). The accepted line carries the key
//     fingerprint, which is matched against ~/.ssh/authorized_keys comments
//     and an optional name map at
//     ~/.config/sshd-monitor/agents.json (falling back to
//     ~/.config/dynamic-island-pro/sshd-agents.json):
//       { "names":     {"fingerprint:SHA256:...": "Tan (Muse)",
//                       "key:hatch": "Tan (Muse)", "ip:100.64.0.2": "muse"},
//         "whitelist": ["key:hatch"],
//         "blacklist": ["ip:203.0.113.9"],
//         "fingerprints": {"SHA256:...": "Tan (Muse)"},   // legacy, still read
//         "keys":         {"hatch": "Tan (Muse)"},
//         "ips":          {"100.64.0.2": "muse"} }
//     Whitelisted identities are trusted: no login notifications.
//     Blacklisted identities always alert (no cooldown) and turn the tray
//     red while active. This is a monitor, so blacklisting flags and alerts;
//     it does not block sshd itself.
//   * `ss -tn '( sport = :22 )'` to confirm which sessions are still
//     established and whether sshd is listening at all.
//   * `tailscale status --json` to name Tailscale peers by hostname.
//
// The watcher also owns the system-tray icon, so the tray and the Developer
// SSH Sessions section always show the same live model.
class SshdWatcher : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    QML_SINGLETON

    Q_PROPERTY(bool sshdRunning READ sshdRunning NOTIFY changed)
    Q_PROPERTY(bool trayAvailable READ trayAvailable NOTIFY changed)
    Q_PROPERTY(int activeCount READ activeCount NOTIFY changed)
    Q_PROPERTY(int failed24h READ failed24h NOTIFY changed)
    Q_PROPERTY(QString summary READ summary NOTIFY changed)
    Q_PROPERTY(QVariantList activeSessions READ activeSessions NOTIFY changed)
    Q_PROPERTY(QVariantList recentSessions READ recentSessions NOTIFY changed)
    Q_PROPERTY(QVariantList recentAgents READ recentAgents NOTIFY changed)
    Q_PROPERTY(QVariantList identities READ identities NOTIFY changed)

public:
    enum class Mode {
        StandaloneTray,  // independent tray application
        EmbeddedNoTray,  // data only, e.g. inside Dynamic Island Pro
    };
    // Call before the first watcher is created.
    static void setMode(Mode mode) { s_mode = mode; }
    static Mode mode() { return s_mode; }

    explicit SshdWatcher(QObject *parent = nullptr);
    ~SshdWatcher() override;

    static SshdWatcher *instance() { return s_instance; }

    bool sshdRunning() const { return m_sshdRunning; }
    bool trayAvailable() const { return m_trayAvailable; }
    int activeCount() const;
    int failed24h() const;
    QString summary() const;
    QVariantList activeSessions() const { return m_activeSessions; }
    QVariantList recentSessions() const { return m_recentSessions; }
    QVariantList recentAgents() const { return m_recentAgents; }
    QVariantList identities() const { return m_identities; }

    Q_INVOKABLE void refresh();
    Q_INVOKABLE QString statusJson() const;
    Q_INVOKABLE void copyStatus();
    Q_INVOKABLE void openSshSessions();
    // Identity management. Keys are "fingerprint:SHA256:...", "key:<comment>"
    // or "ip:<address>"; a bare fingerprint/IP/comment is canonicalised.
    // An empty name clears the custom name. Status is "whitelist",
    // "blacklist" or "none". Both persist to agents.json immediately.
    Q_INVOKABLE bool renameIdentity(const QString &identityKey, const QString &name);
    Q_INVOKABLE bool setListStatus(const QString &identityKey, const QString &status);
    Q_INVOKABLE QString listStatusFor(const QString &identityKey) const;
    Q_INVOKABLE QString identitiesJson() const;
    Q_INVOKABLE void showManageIdentities();

    // Parsers, static so the unit tests can pin the journal/ss formats.
    // Each returns an empty map when the line is not that kind of event.
    static QVariantMap parseAccepted(const QString &message);
    static QVariantMap parseFailed(const QString &message);
    static QVariantMap parseClosed(const QString &message);
    static QVariantMap parseSsLine(const QString &line);
    static QString fingerprintForKeyBlob(const QString &base64Blob);
    static QString durationText(qint64 seconds);
    static QString relativeText(const QDateTime &when, const QDateTime &now);
    static QString canonicalIdentityKey(const QString &raw);
    static QString identityKeyForParts(const QString &fingerprint,
                                       const QString &keyComment, const QString &ip);

Q_SIGNALS:
    void changed();
    void openSshSessionsRequested();
    void sessionStarted(const QVariantMap &session);
    void sessionEnded(const QVariantMap &session);

private:
    struct Session {
        qint64 pid = 0;
        QString user;
        QString ip;
        int port = 0;
        QString method;       // publickey, password, ...
        QString keyType;      // ED25519, RSA, ...
        QString fingerprint;  // SHA256:...
        QString status;       // active, ended, failed
        QDateTime started;
        QDateTime ended;
        bool synthetic = false;  // seen in ss, no journal line (old session)
        bool seenActive = false; // confirmed live at least once by this run
    };

    void loadIdentityMaps();
    bool saveIdentityConfig();
    void watchIdentityConfig();
    QString primaryConfigPath() const;
    QString identityKeyFor(const Session &session) const;
    QStringList identityKeysFor(const Session &session) const;
    QString listStatusFor(const Session &session) const;
    void promptRename(const QString &identityKey, const QString &currentLabel);
    void promptAddToList(const QString &status);
    void rebuildManageList();
    void startJournalHistory();
    void startJournalFollow();
    void onJournalOutput(QProcess *process, bool live);
    void handleJournalLine(const QByteArray &line, bool live);
    void applyAccepted(const QVariantMap &event, qint64 pid, const QDateTime &when, bool live);
    void applyFailed(const QVariantMap &event, qint64 pid, const QDateTime &when, bool live);
    void applyClosed(const QVariantMap &event, qint64 pid, const QDateTime &when);
    void pollSockets();
    void pollTailscale();
    void reconcileActive(const QSet<QString> &establishedPeers, bool listening);
    void publish();
    QVariantMap sessionMap(const Session &session, const QDateTime &now) const;
    QString labelFor(const Session &session) const;
    QString sourceNameFor(const QString &ip) const;
    QString keyCommentFor(const Session &session) const;
    void prune();
    void notifyStarted(const Session &session);
    void notifyFailed(const Session &session);

    void setupTray();
    void updateTray();
    QIcon trayIcon() const;

    static SshdWatcher *s_instance;
    static Mode s_mode;
    Mode m_mode = Mode::StandaloneTray;

    QList<Session> m_sessions;
    QVariantList m_activeSessions;
    QVariantList m_recentSessions;
    QVariantList m_recentAgents;
    QVariantList m_identities;
    bool m_sshdRunning = false;
    bool m_trayAvailable = false;
    bool m_historyLoaded = false;

    QHash<QString, QString> m_nameByFingerprint;
    QHash<QString, QString> m_nameByKeyComment;
    QHash<QString, QString> m_nameByIp;
    QHash<QString, QString> m_customNames;  // canonical identity key -> name
    QSet<QString> m_whitelist;
    QSet<QString> m_blacklist;
    QString m_configPath;
    bool m_configBackedUp = false;
    QFileSystemWatcher m_configWatcher;
    QTimer m_configReloadTimer;
    QHash<QString, QString> m_commentByFingerprint;
    QHash<QString, QString> m_tailscaleNameByIp;
    QHash<QString, QDateTime> m_lastNotifyByIdentity;
    QHash<QString, QDateTime> m_unmatchedPeerSince;
    QSet<QString> m_seenCursors;

    QProcess m_journalHistory;
    QProcess m_journalFollow;
    QProcess m_ss;
    QProcess m_tailscale;
    QByteArray m_historyBuffer;
    QByteArray m_followBuffer;
    QTimer m_pollTimer;
    QTimer m_tailscaleTimer;
    QTimer m_trayTimer;
    QTimer m_followRestartTimer;

    QSystemTrayIcon *m_tray = nullptr;
    QMenu *m_trayMenu = nullptr;
    QAction *m_trayHeader = nullptr;
    QAction *m_trayActiveHeader = nullptr;
    QAction *m_trayNoActive = nullptr;
    QList<QMenu *> m_trayActiveMenus;
    QAction *m_trayRecentHeader = nullptr;
    QList<QMenu *> m_trayRecentMenus;
    QString m_trayMenuSignature;
    QPointer<QDialog> m_manageDialog;
    QPointer<QListWidget> m_manageList;
};
