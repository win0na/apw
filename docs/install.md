# Install

Installs `apw`. On Linux it also opens the interface; the macOS build is the
command line.

## Install script

```sh
curl -fsSL https://raw.githubusercontent.com/win0na/apw/main/scripts/install.sh | sh
```

The script verifies the release checksum and installs `~/.local/bin/apw`; add
that directory to `PATH`. `--prefix DIR` installs elsewhere and
`--version vX.Y.Z` pins a release.

## Cargo

```sh
cargo install --git https://github.com/win0na/apw --locked
```

The command above builds the Linux version. The macOS section has the
`--no-default-features` command.

Cargo needs Rust 1.88 or newer. On Linux it also needs Zig 0.17.1,
`libdbus-1`, and `pkg-config`; install `libdbus-1-dev` on Debian and Ubuntu,
or `dbus` and `pkgconf` on Arch. Use this path on aarch64 Linux; the prebuilt
packages are x86_64.

## Packages

| Package | Command |
| --- | --- |
| Debian | `sudo apt install ./apw_0.5.1_amd64.deb`, after downloading it from the [release](https://github.com/win0na/apw/releases) |
| Nix | `nix profile install github:win0na/apw` |

The AUR recipe in `packaging/aur/` is updated by hand, and the published
`apw-cli` package still carries 0.3.0; use another path until it catches up.

## macOS

The macOS build (macOS 15 or newer) is the command line only: no interface, no
Secret Service, and no systemd timer. It keeps the snapshot key in
`$XDG_STATE_HOME/apw/snapshot.key` with mode 0600. Install it with Nix:

```sh
nix profile install github:win0na/apw
```

Or build a checkout with submodules:

```sh
cargo install --path . --locked --no-default-features
```

Run `apw login`, `apw join` when the trust needs it, and `apw sync`. The
interface is not part of this build, so use commands such as `apw list` and
`apw get`. An unentitled binary cannot read the Apple Passwords item through
`SecItemCopyMatching`; `apw` reads its own CloudKit snapshot instead.
[Troubleshooting](troubleshooting.md) has the access-group details and the
`apw export` file bridge for another host.

## Sign in

Run `apw` and run `login` from the command palette (`ctrl+p`). The wizard asks
for the Apple ID password, a two-factor code when Apple asks, and your escrow
passcode, then joins the Octagon trust circle and syncs. Later sign-ins usually
ask only for the password.

For a headless host or a script, `apw login` runs the same steps. `--refresh`
re-reads the service URLs without signing in.

The escrow passcode is your device passcode, or the iCloud Security Code when
you set one. It is used once, never stored, and is not the snapshot passphrase.
A join spends one of about ten attempts. For a non-interactive run, set
`APW_ESCROW_PASSCODE`.

The snapshot key goes to Secret Service when the build and session provide it.
A build without Secret Service, such as the macOS build, uses the mode 0600 key
file. A build with Secret Service falls back to an apw passphrase and derives
the key with Argon2id when the service is unavailable; set `APW_PASSPHRASE` to
choose that mode from the start.

Apple expects a device identity on every account request. `apw` provisions one
in process and stores it under `$XDG_STATE_HOME/apw/adi/`; delete that directory
to provision a new identity. A release before 0.5.0 required a separate
anisette service: delete `anisette_url` from `~/.config/apw/config.toml` and
sign in again. [Secrets](secrets.md) covers the identity and escrow details.

## Start the sync timer

```sh
apw install-units
systemctl --user daemon-reload
systemctl --user enable --now apw-sync.timer
```

The timer runs `apw sync` hourly. It reads `~/.config/apw/sync.env` when that
file exists, so a headless passphrase can live in a mode 0600 file:

```sh
install -m 600 /dev/null ~/.config/apw/sync.env
printf 'APW_PASSPHRASE=%s\n' 'your apw passphrase' > ~/.config/apw/sync.env
```

Use the apw passphrase, never the device passcode. In Secret Service mode the
timer needs an unlocked collection instead. `apw` no longer reads the kernel
keyring cache, so set `APW_PASSPHRASE` whenever the timer runs without an
unlocked session.

`Persistent=true` catches up after suspend or a missed run. Enable lingering
when the user session is not always active:

```sh
loginctl enable-linger "$USER"
```

The timer is Linux-only. On macOS, run `apw sync` from launchd or your own
scheduler.

## Check the install

```sh
apw
apw status
```

Bare `apw` opens the interface on Linux. On macOS, run a subcommand such as
`apw status`; `apw --help` lists them. `apw status` prints the account, source,
entry counts, last sync, and snapshot path. Next, read [Operate](operate.md) for
day-to-day use, or [Troubleshooting](troubleshooting.md) when a step fails.
