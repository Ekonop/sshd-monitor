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
            << "Usage: sshd-monitor [--status] [--open]\n\n"
            << "  (no flags)  Run the tray app (or open the SSH section if already running)\n"
            << "  --status    Print live SSH sessions as JSON (needs the tray app running;\n"
            << "              works headless, e.g. over SSH)\n"
            << "  --open      Open the SSH Sessions section in Dynamic Island Pro\n";
        return 0;
    }

    // Headless remote control of the already-running tray app.
    if (args.contains(QStringLiteral("--status")) || args.contains(QStringLiteral("--open"))) {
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
        if (args.contains(QStringLiteral("--status"))) {
            const QDBusReply<QString> reply = remote.call(QStringLiteral("status"));
            if (reply.isValid())
                QTextStream(stdout) << reply.value() << '\n';
            else
                QTextStream(stderr) << "status failed: " << reply.error().message() << '\n';
            return reply.isValid() ? 0 : 1;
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
