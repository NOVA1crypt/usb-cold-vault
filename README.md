# USB Crypto Wallet

Portable encrypted crypto vault designed to run from a USB drive.

USB Crypto Wallet stores a BIP-39 seed phrase in an encrypted local vault and lets you derive accounts, view addresses, and sign selected offline transactions from a small Rust desktop app.

> **Security warning**
>
> This project is an educational prototype. A normal USB drive is not a hardware wallet and does not provide a secure element, physical confirmation, firmware isolation, or supply-chain protections. For meaningful funds, use a dedicated hardware wallet such as Ledger or Trezor.

## Features

- **Encrypted vault**: ChaCha20-Poly1305 encryption with an Argon2id-derived key.
- **BIP-39 seed support**: generate a new 24-word seed phrase or import an existing seed.
- **Account derivation**: BTC, ETH, SOL, Railgun-compatible ETH path, and placeholder XMR support.
- **Offline signing**: BTC P2WPKH PSBT, ETH EIP-155 legacy transactions, and SOL System Program transfers.
- **Desktop UI**: dark themed egui interface with Accounts, Send, and Backup tabs.
- **USB mode**: detects when the app is launched from a USB volume and stores the vault beside the app.
- **Account lock**: optionally prevent adding or deleting accounts after setup.
- **Cross-platform build scripts**: macOS, Linux x64, and Windows x64 distribution targets.

## Supported Assets

| Asset | Derivation | Address | Offline signing |
| --- | --- | --- | --- |
| BTC | `m/84'/0'/i'/0/0` | Native SegWit `bc1q...` | PSBT P2WPKH |
| ETH | `m/44'/60'/i'/0/0` | EIP-55 checksum | EIP-155 legacy |
| SOL | `m/44'/501'/i'/0'/0'` | Base58 | System Program transfer |
| Railgun | `m/44'/60'/i'/0/0` | ETH-compatible | Not implemented |
| XMR | Not implemented | Not implemented | Not implemented |

## Quick Start

Install Rust first:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

Run the desktop app:

```bash
cargo run
```

Or explicitly launch the GUI:

```bash
cargo run -- gui
```

The default vault path is:

```text
.usb-wallet/vault.json
```

Vault files are intentionally ignored by Git.

## Install On A USB Drive

1. Run the app from your computer with `cargo run`.
2. Open the **Sauvegarde** tab.
3. Choose a detected USB volume.
4. Click **Installer sur la cle USB**.
5. Launch the copied app from the USB drive.

On macOS the app is copied as:

```text
USB Crypto Wallet.app
```

On Linux and Windows the executable is copied directly to the USB root.

## CLI Usage

Create a new encrypted vault:

```bash
cargo run -- init
```

Check vault status:

```bash
cargo run -- status
```

List accounts:

```bash
cargo run -- list
```

Add an account:

```bash
cargo run -- add-account eth --label "Cold ETH"
```

Reveal the seed phrase:

```bash
cargo run -- reveal-seed
```

Use a custom vault path:

```bash
cargo run -- --vault /Volumes/MY_USB/.usb-wallet/vault.json status
```

## Development

Run the standard checks:

```bash
cargo fmt --check
cargo clippy -- -D warnings
cargo test
cargo build
```

The repository also includes a GitHub Actions workflow at:

```text
.github/workflows/ci.yml
```

## Distribution Builds

The multi-platform build script requires Rust, Zig, and `cargo-zigbuild`.

On macOS:

```bash
brew install zig
cargo install cargo-zigbuild
bash scripts/build-all.sh
```

Artifacts are written to `dist/`:

| Folder | Platform |
| --- | --- |
| `macos-universal/` | macOS ARM64 + x64 universal app |
| `linux-x64/` | Linux x64 binary |
| `windows-x64/` | Windows x64 executable |

For a local macOS `.app` package only:

```bash
bash scripts/package-macos-app.sh
```

## Security Model

USB Crypto Wallet is designed for offline workflows:

- Create or import the seed on a trusted offline machine.
- Store the vault only on media you physically control.
- Use a long passphrase that is not reused anywhere else.
- Back up the seed phrase on paper or metal.
- Never store the seed phrase in cloud notes, screenshots, password managers, or chat apps.
- Use `reveal-seed` only on an offline machine.

The encrypted vault protects against casual file disclosure, but it cannot protect against malware, keyloggers, compromised operating systems, malicious binaries, weak passphrases, or physical attacks on the USB drive.

## Project Layout

```text
src/main.rs                  Rust app, GUI, vault, derivation, signing, tests
scripts/build-all.sh         Cross-platform release build script
scripts/package-macos-app.sh Local macOS .app packager
.github/workflows/ci.yml     GitHub Actions checks
```

## Roadmap

- XMR account derivation and offline transaction support.
- Railgun SDK integration and viewing key workflow.
- Read-only mode for public addresses without decrypting the seed.
- Signed and notarized release binaries.
- More integration tests for transaction signing flows.

## License

No license has been selected yet. Add a `LICENSE` file before publishing if you want others to reuse, modify, or distribute the code.
