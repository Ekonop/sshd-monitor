#include <QApplication>
#include <QCoreApplication>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusInterface>
#include <QDBusReply>
#include <QObject>
#include <QString>
#include <QTextStream>

#include "sshdwatcher.h"

namespace {
const QString kService = QStringLiteral("io.github.alnyz.SshdMonitor");
const QString kPath = QStringLiteral("/Monitor");
const QString kInterface = QStringLiteral("io.github.alnyz.SshdMonitor");
} // namespace

// D-Bus face of the running tray app: status for scripts/agents, and a way
// for a second launch to ask the first instance to open the SSH section.
class MonitorBridge : public QObject
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "io.github.alnyz.SshdMonitor")

public:
    explicit MonitorBridge(SshdWatcher *watcher, QObject *parent = nullptr)
        : QObject(parent), m_watcher(watcher)
    {
    }

public Q_SLOTS:
    QString status() { return m_watcher->statusJson(); }
    QString identities() { return m_watcher->identitiesJson(); }
    bool renameIdentity(const QString &key, const QString &name)
    {
        return m_watcher->renameIdentity(key, name);
    }
    bool setListStatus(const QString &key, const QString &status)
    {
        return m_watcher->setListStatus(key, status);
    }
    void openSshSessions() { m_watcher->openSshSessions(); }
    void refresh() { m_watcher->refresh(); }

private:
    SshdWatcher *m_watcher;
};

int main(int argc, char *argv[])
{
    QStringList args;
    for (int i = 1; i < argc; ++i)
        args.append(QString::fromLocal8Bit(argv[i]));

    if (args.contains(QStringLiteral("--help")) || args.contains(QStringLiteral("-h"))) {
        QTextStream(stdout)
            << "sshd-monitor — SSH session monitor for the system tray\n\n"
            << "Usage: sshd-monitor [--status] [--open] [--identities]\n"
            << "                    [--rename KEY NAME...] [--whitelist KEY]\n"
            << "                    [--blacklist KEY] [--unlist KEY]\n\n"
            << "  (no flags)  Run the tray app (or open the SSH section if already running)\n"
            << "  --status    Print live SSH sessions as JSON (needs the tray app running;\n"
            << "              works headless, e.g. over SSH)\n"
            << "  --open      Open the SSH Sessions section in Dynamic Island Pro\n"
            << "  --identities  List known identities with whitelist/blacklist status (JSON)\n"
            << "  --rename KEY NAME...  Rename an identity (empty NAME clears it)\n"
            << "  --whitelist KEY   Trust an identity: logins stay quiet\n"
            << "  --blacklist KEY   Flag an identity: always alert, red tray while active\n"
            << "  --unlist KEY      Remove an identity from both lists\n\n"
            << "KEY is fingerprint:SHA256:..., key:<comment> or ip:<address>\n"
            << "(a bare fingerprint, IP or key comment also works).\n";
        return 0;
    }

    // Headless remote control of the already-running tray app.
    const QStringList remoteFlags = {QStringLiteral("--status"), QStringLiteral("--open"),
                                     QStringLiteral("--identities"), QStringLiteral("--rename"),
                                     QStringLiteral("--whitelist"), QStringLiteral("--blacklist"),
                                     QStringLiteral("--unlist")};
    bool remote = false;
    for (const QString &flag : remoteFlags)
        remote = remote || args.contains(flag);
    if (remote) {
        QCoreApplication coreApp(argc, argv);
        auto bus = QDBusConnection::sessionBus();
        const bool running = bus.isConnected() && bus.interface()
            && bus.interface()->isServiceRegistered(kService).value();
        if (!running) {
            QTextStream(stderr) << "sshd-monitor is not running. Start it with: "
                                   "systemctl --user start sshd-monitor\n";
            return 1;
        }
        QDBusInterface remote(kService, kPath, kInterface, bus);
        const auto printJson = [&remote](const QString &method) {
            const QDBusReply<QString> reply = remote.call(method);
            if (reply.isValid())
                QTextStream(stdout) << reply.value() << '\n';
            else
                QTextStream(stderr) << method << " failed: " << reply.error().message() << '\n';
            return reply.isValid() ? 0 : 1;
        };
        if (args.contains(QStringLiteral("--status")))
            return printJson(QStringLiteral("status"));
        if (args.contains(QStringLiteral("--identities")))
            return printJson(QStringLiteral("identities"));
        const auto argAfter = [&args](const QString &flag) {
            const int index = args.indexOf(flag);
            return index >= 0 && index + 1 < args.size() ? args.at(index + 1) : QString();
        };
        const auto applyBool = [](const QDBusReply<bool> &reply, const QString &what) {
            if (reply.isValid() && reply.value()) {
                QTextStream(stdout) << what << '\n';
                return 0;
            }
            QTextStream(stderr) << "failed: "
                                << (reply.isValid() ? QStringLiteral("rejected")
                                                    : reply.error().message())
                                << '\n';
            return 1;
        };
        if (args.contains(QStringLiteral("--rename"))) {
            const int index = args.indexOf(QStringLiteral("--rename"));
            const QString key = argAfter(QStringLiteral("--rename"));
            if (key.isEmpty()) {
                QTextStream(stderr) << "usage: sshd-monitor --rename KEY NAME...\n";
                return 2;
            }
            const QString name = args.mid(index + 2).join(QLatin1Char(' '));
            return applyBool(remote.call(QStringLiteral("renameIdentity"), key, name),
                             QStringLiteral("renamed %1 -> %2").arg(key, name));
        }
        for (const auto &[flag, status] :
             {std::pair{QStringLiteral("--whitelist"), QStringLiteral("whitelist")},
              std::pair{QStringLiteral("--blacklist"), QStringLiteral("blacklist")},
              std::pair{QStringLiteral("--unlist"), QStringLiteral("none")}}) {
            if (!args.contains(flag))
                continue;
            const QString key = argAfter(flag);
            if (key.isEmpty()) {
                QTextStream(stderr) << "usage: sshd-monitor " << flag << " KEY\n";
                return 2;
            }
            return applyBool(remote.call(QStringLiteral("setListStatus"), key, status),
                             QStringLiteral("%1 -> %2").arg(key, status));
        }
        remote.call(QStringLiteral("openSshSessions"));
        return 0;
    }

    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("sshd-monitor"));
    app.setApplicationDisplayName(QStringLiteral("SSH Monitor"));
    app.setDesktopFileName(QStringLiteral("sshd-monitor"));
    app.setQuitOnLastWindowClosed(false);

    auto bus = QDBusConnection::sessionBus();
    if (!bus.registerService(kService)) {
        // Already running: a second launch opens the SSH section instead.
        QDBusInterface remote(kService, kPath, kInterface, bus);
        if (remote.isValid())
            remote.call(QStringLiteral("openSshSessions"));
        return 0;
    }

    SshdWatcher::setMode(SshdWatcher::Mode::StandaloneTray);
    SshdWatcher watcher;
    MonitorBridge bridge(&watcher);
    bus.registerObject(kPath, &bridge,
                       QDBusConnection::ExportAllSlots
                           | QDBusConnection::ExportAllProperties
                           | QDBusConnection::ExportAllSignals);

    return app.exec();
}

#include "main.moc"
