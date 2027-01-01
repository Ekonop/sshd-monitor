# SSH Monitor

![Platform](https://img.shields.io/badge/platform-Linux%20(Qt6%20%2F%20KDE)-0284c7?style=flat-square) ![Language](https://img.shields.io/badge/language-C%2B%2B-1f2937?style=flat-square) ![Security](https://img.shields.io/badge/privileges-unprivileged-0f766e?style=flat-square)


<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg" />
    <img src="docs/assets/architecture-dark.svg" width="900" alt="Unprivileged Qt6/KDE system tray monitor watching SSH sessions on Linux with live session status and connection history." />
  </picture>
  <br />
  <sub>Generated from <a href="diagrams/architecture.motion"><code>diagrams/architecture.motion</code></a> using <a href="https://github.com/Ekonop/readme-motion">readme-motion</a>.</sub>
</p>

A system-tray application that shows **who is logged into your Linux machine
over SSH right now** — including AI agents and other automation — plus a
recent history of who has been in.

The tray icon is a terminal prompt (`>_`) that turns green with a count badge
while sessions are active, amber when sshd is not listening, and shows an
amber dot after failed login attempts. Hover for the live list; the menu
shows active sessions and recent history, and clicking opens the SSH Sessions
section in [Dynamic Island Pro](https://github.com/Ekonop/dynamic-island-pro)
(if installed).

## Why

If you give agents, scripts, or other machines SSH access to your laptop, you
should be able to *see* them come and go. SSH Monitor watches sshd and tells
you, in the tray, the moment someone logs in — and who it was.

## Features

- **Live tray icon** with active-session count badge and status colours.
- **Identity resolution**: the key fingerprint from the sshd journal is
  matched against `~/.ssh/authorized_keys` comments and Tailscale peer
  hostnames, so a session reads as a name ("Tan (Muse) · muse") instead of a
  bare IP address. Name your agents in `~/.config/sshd-monitor/agents.json`:

  ```json
  { "keys":         { "hatch": "Tan (Muse)" },
    "fingerprints": { "SHA256:...": "Codex" },
    "ips":          { "100.64.0.2": "muse" } }
  ```

- **Rename, whitelist, blacklist**: every identity in the tray menu has a
  submenu (Rename…, Whitelist, Blacklist, copy IP), and *Manage identities…*
  opens a dialog listing everyone seen plus configured entries, with manual
  add by IP, fingerprint, or key comment. Whitelisted identities are trusted
  and log in quietly; blacklisted identities always alert (no cooldown) and
  turn the tray red while active. Blacklisting flags and alerts only — this
  is an unprivileged monitor, so it does not block sshd itself. Changes
  persist to `~/.config/sshd-monitor/agents.json` and are picked up live by
  Dynamic Island Pro's SSH Sessions section too:

  ```json
  { "names":     { "key:hatch": "Tan (Muse)" },
    "whitelist": ["key:hatch"],
    "blacklist": ["ip:203.0.113.9"] }
  ```

  Identity keys are `fingerprint:SHA256:...`, `key:<comment>`, or
  `ip:<address>`; the older `fingerprints`/`keys`/`ips` name maps still work.
- **Login notifications**, coalesced to once per identity per 15 minutes so
  an agent's burst of short sessions does not spam you. Failed logins notify
  too, throttled the same way (blacklisted sources bypass the cooldown).
- **Recent history** (7 days), grouped per identity — 49 short agent
  sessions read as one line, not 49.
- **No root, no daemon**: reads `journalctl -u sshd`, `ss`, and
  `tailscale status` unprivileged.
- **Scriptable**: `sshd-monitor --status` prints live sessions as JSON and
  works headless (e.g. over SSH itself). Identity management is scriptable
  too: `--identities`, `--rename KEY NAME...`, `--whitelist KEY`,
  `--blacklist KEY`, `--unlist KEY`. The same operations are on D-Bus
  (`io.github.alnyz.SshdMonitor`).

## How it works

| Source | What it provides |
|---|---|
| `journalctl -u sshd -o json` (history + follow) | Accepted / failed / disconnected events, key fingerprints |
| `ss -tn '( sport = :22 )'` (polled) | Which sessions are still established; whether sshd is listening |
| `tailscale status --json` | Hostnames for Tailscale peers |
| `~/.ssh/authorized_keys` | Key comments by fingerprint |

Note: sshd does not log disconnects at the default log level, so historical
session durations are often unknown; live sessions are timed by socket
polling.

## Build and install

Requires Qt 6.8+ (Gui, Widgets, DBus, Qml) and CMake. On Arch/CachyOS:

```sh
sudo pacman -S --needed cmake qt6-base qt6-declarative
cmake -S . -B build
cmake --build build
cmake --install build   # installs to ~/.local by default
```

Run it, and start it at login:

```sh
systemctl --user enable --now sshd-monitor
```

Run the tests with:

```sh
cd build && ctest
```

## Dynamic Island Pro integration

SSH Monitor is independent, but it integrates with
[Dynamic Island Pro](https://github.com/Ekonop/dynamic-island-pro): clicking
the tray icon opens its dedicated **SSH Sessions** section (active now,
recent history, session log), and `sshd-monitor --open` does the same from
the command line. Without Dynamic Island Pro, the tray app works on its own.

## License

MIT, see [LICENSE](LICENSE).
