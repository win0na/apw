<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/icon/renders/icon-512-dark.png">
    <img alt="apw" src="assets/icon/renders/icon-512.png" width="56" valign="middle">
  </picture>
  &nbsp;apw
</h1>
Apple Passwords in the terminal, on Linux and macOS.

![apw showing the login list with Example selected and its fields in the item pane](assets/apw-tui.png)

## Install

With the install script:

```sh
curl -fsSL https://raw.githubusercontent.com/win0na/apw/main/scripts/install.sh | sh
```

With Cargo:

```sh
cargo install --git https://github.com/win0na/apw --locked
```

With a package manager:

```sh
curl -fsSLO https://github.com/win0na/apw/releases/download/v0.5.1/apw_0.5.1_amd64.deb \
  && sudo apt install ./apw_0.5.1_amd64.deb   # Debian
nix profile install github:win0na/apw          # Nix
```

The script installs to `~/.local/bin`; add it to `PATH` if needed. Linux
packages are x86_64 and need `libdbus-1`; on aarch64 use Cargo. macOS tarballs
cover arm64 and x86_64, and the build is the command line only.

## Sign in

Run `apw`, then run `login` from the command palette (`ctrl+p`). The wizard
asks for the Apple ID password, a two-factor code when Apple asks, and your
escrow passcode, then joins the trust circle and syncs. The passcode spends one
of about ten attempts and is never stored; `apw login` and `apw sync` run the
same steps from a script or the timer.

## Use the interface

Run `apw`. Type to search the vault, `ctrl+p` opens the command palette, and
`enter` opens the highlighted result, or the Logins list when no query is set.

| Key | Action |
| --- | --- |
| `y` | Copy the password |
| `o` | Copy the current one-time code |
| `r` | Reveal the password for 20 seconds |
| `e` / `a` | Edit the item, or add a login |
| `t` | Move the item to Recently Deleted |

The in-app Help lists every key and mouse target.

## Command line

Every subcommand answers from the snapshot, for scripts and the systemd timer.

```sh
apw list github
apw get github --password-only
apw otp github
apw sync --force
```

See [Reference](docs/reference.md).

## Requirements

- Linux x86_64 or aarch64 with glibc and `libdbus-1`; macOS 15 or newer on
  arm64 or x86_64 for the command line.
- An Apple ID with iCloud Passwords and network access on the first sign-in.

## Docs

[Install](docs/install.md) · [Operate](docs/operate.md) ·
[Reference](docs/reference.md) · [Secrets](docs/secrets.md) ·
[Troubleshooting](docs/troubleshooting.md) · [Design](docs/design.md) ·
[Changelog](CHANGELOG.md)

## License

GPL-3.0-only.
