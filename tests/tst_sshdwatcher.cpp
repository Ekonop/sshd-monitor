#include "sshdwatcher.h"

#include <QTest>

class TstSshdWatcher : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void acceptedPublickey()
    {
        const QVariantMap event = SshdWatcher::parseAccepted(
            QStringLiteral("Accepted publickey for vansh from 100.64.0.2 port 45120 "
                           "ssh2: ED25519 SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
        QCOMPARE(event.value(QStringLiteral("method")).toString(), QStringLiteral("publickey"));
        QCOMPARE(event.value(QStringLiteral("user")).toString(), QStringLiteral("vansh"));
        QCOMPARE(event.value(QStringLiteral("ip")).toString(), QStringLiteral("100.64.0.2"));
        QCOMPARE(event.value(QStringLiteral("port")).toInt(), 45120);
        QCOMPARE(event.value(QStringLiteral("keyType")).toString(), QStringLiteral("ED25519"));
        QVERIFY(event.value(QStringLiteral("fingerprint")).toString().startsWith(QStringLiteral("SHA256:")));
    }

    void acceptedPassword()
    {
        const QVariantMap event = SshdWatcher::parseAccepted(
            QStringLiteral("Accepted password for vansh from 192.168.1.20 port 51234 ssh2"));
        QCOMPARE(event.value(QStringLiteral("method")).toString(), QStringLiteral("password"));
        QVERIFY(event.value(QStringLiteral("fingerprint")).toString().isEmpty());
    }

    void failedAndInvalid()
    {
        QVariantMap event = SshdWatcher::parseFailed(
            QStringLiteral("Failed password for invalid user admin from 203.0.113.9 port 40000 ssh2"));
        QCOMPARE(event.value(QStringLiteral("user")).toString(), QStringLiteral("admin"));
        QCOMPARE(event.value(QStringLiteral("ip")).toString(), QStringLiteral("203.0.113.9"));

        event = SshdWatcher::parseFailed(
            QStringLiteral("Invalid user ekonop from 100.64.0.2 port 59732"));
        QCOMPARE(event.value(QStringLiteral("method")).toString(), QStringLiteral("invalid user"));
        QCOMPARE(event.value(QStringLiteral("port")).toInt(), 59732);
    }

    void closedVariants()
    {
        QVariantMap event = SshdWatcher::parseClosed(
            QStringLiteral("Disconnected from user vansh 100.64.0.2 port 45120"));
        QCOMPARE(event.value(QStringLiteral("ip")).toString(), QStringLiteral("100.64.0.2"));
        QCOMPARE(event.value(QStringLiteral("port")).toInt(), 45120);

        event = SshdWatcher::parseClosed(
            QStringLiteral("Connection closed by authenticating user vansh 10.0.0.5 port 2200 [preauth]"));
        QCOMPARE(event.value(QStringLiteral("user")).toString(), QStringLiteral("vansh"));
        QCOMPARE(event.value(QStringLiteral("port")).toInt(), 2200);

        event = SshdWatcher::parseClosed(
            QStringLiteral("pam_unix(sshd:session): session closed for user vansh"));
        QCOMPARE(event.value(QStringLiteral("user")).toString(), QStringLiteral("vansh"));
        QCOMPARE(event.value(QStringLiteral("port")).toInt(), 0);
    }

    void unrelatedLinesAreIgnored()
    {
        QVERIFY(SshdWatcher::parseAccepted(QStringLiteral("Server listening on 0.0.0.0 port 22.")).isEmpty());
        QVERIFY(SshdWatcher::parseFailed(QStringLiteral("pam_unix(sshd:session): session opened for user vansh")).isEmpty());
        QVERIFY(SshdWatcher::parseClosed(QStringLiteral("Accepted publickey for vansh from 1.2.3.4 port 5 ssh2")).isEmpty());
    }

    void ssLines()
    {
        QVariantMap row = SshdWatcher::parseSsLine(
            QStringLiteral("ESTAB 0 7832 100.88.117.108:22 100.64.0.2:42588"));
        QCOMPARE(row.value(QStringLiteral("state")).toString(), QStringLiteral("ESTAB"));
        QCOMPARE(row.value(QStringLiteral("peerIp")).toString(), QStringLiteral("100.64.0.2"));
        QCOMPARE(row.value(QStringLiteral("peerPort")).toInt(), 42588);

        row = SshdWatcher::parseSsLine(
            QStringLiteral("LISTEN 0 128 0.0.0.0:22 0.0.0.0:*"));
        QCOMPARE(row.value(QStringLiteral("state")).toString(), QStringLiteral("LISTEN"));

        row = SshdWatcher::parseSsLine(
            QStringLiteral("ESTAB 0 0 [fd7a:115c:a1e0::1]:22 [fd7a:115c:a1e0::2]:51000"));
        QCOMPARE(row.value(QStringLiteral("peerIp")).toString(), QStringLiteral("fd7a:115c:a1e0::2"));
        QCOMPARE(row.value(QStringLiteral("peerPort")).toInt(), 51000);
    }

    void fingerprintMatchesSshKeygenFormat()
    {
        // SHA256 of the decoded blob, base64, padding stripped — as ssh-keygen -lf prints.
        QCOMPARE(SshdWatcher::fingerprintForKeyBlob(QStringLiteral("dGVzdA==")),
                 QStringLiteral("SHA256:n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg"));
        QVERIFY(SshdWatcher::fingerprintForKeyBlob(QString()).isEmpty());
    }

    void identityKeys()
    {
        QCOMPARE(SshdWatcher::canonicalIdentityKey(QStringLiteral("100.64.0.2")),
                 QStringLiteral("ip:100.64.0.2"));
        QCOMPARE(SshdWatcher::canonicalIdentityKey(QStringLiteral("SHA256:abc")),
                 QStringLiteral("fingerprint:SHA256:abc"));
        QCOMPARE(SshdWatcher::canonicalIdentityKey(QStringLiteral("hatch")),
                 QStringLiteral("key:hatch"));
        QCOMPARE(SshdWatcher::canonicalIdentityKey(QStringLiteral(" key:hatch ")),
                 QStringLiteral("key:hatch"));
        QCOMPARE(SshdWatcher::canonicalIdentityKey(QStringLiteral("fingerprint:SHA256:abc")),
                 QStringLiteral("fingerprint:SHA256:abc"));
        QVERIFY(SshdWatcher::canonicalIdentityKey(QString()).isEmpty());
        QVERIFY(SshdWatcher::canonicalIdentityKey(QStringLiteral("ip:")).isEmpty());

        QCOMPARE(SshdWatcher::identityKeyForParts(QStringLiteral("SHA256:abc"),
                                                  QStringLiteral("hatch"),
                                                  QStringLiteral("100.64.0.2")),
                 QStringLiteral("fingerprint:SHA256:abc"));
        QCOMPARE(SshdWatcher::identityKeyForParts(QString(), QStringLiteral("hatch"),
                                                  QStringLiteral("100.64.0.2")),
                 QStringLiteral("key:hatch"));
        QCOMPARE(SshdWatcher::identityKeyForParts(QString(), QString(),
                                                  QStringLiteral("100.64.0.2")),
                 QStringLiteral("ip:100.64.0.2"));
    }

    void durations()
    {
        QCOMPARE(SshdWatcher::durationText(-1), QStringLiteral("—"));
        QCOMPARE(SshdWatcher::durationText(42), QStringLiteral("42s"));
        QCOMPARE(SshdWatcher::durationText(125), QStringLiteral("2m 05s"));
        QCOMPARE(SshdWatcher::durationText(3725), QStringLiteral("1h 02m"));
        QCOMPARE(SshdWatcher::durationText(90000), QStringLiteral("1d 1h"));
    }
};

QTEST_MAIN(TstSshdWatcher)
#include "tst_sshdwatcher.moc"
