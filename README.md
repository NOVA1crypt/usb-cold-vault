# USB Crypto Wallet

Un coffre-fort crypto portable et chiffré, conçu pour tourner depuis une clé USB.

> **Avertissement** : Ce projet est un prototype éducatif. Pour des montants importants, utilisez un vrai hardware wallet (Ledger, Trezor) avec secure element. Une clé USB classique n'offre pas les mêmes garanties de sécurité.

## Fonctionnalités

- **Coffre chiffré** — ChaCha20-Poly1305 + Argon2id, la seed n'est jamais stockée en clair
- **BIP-39** — génération de seed phrase 24 mots (ou import d'une seed existante)
- **Multi-crypto** — BTC (BIP-84 native segwit), ETH (BIP-44 + EIP-55 checksum), SOL (SLIP-0010 / BIP-44)
- **Signature offline** — BTC (PSBT P2WPKH), ETH (EIP-155 legacy), SOL (System Program transfer)
- **Interface graphique** — thème sombre avec onglets Comptes / Envoyer / Sauvegarde
- **Mode USB** — détecte automatiquement si le binaire tourne depuis une clé USB
- **Verrouillage de compte** — une fois installé sur la clé, on peut bloquer l'ajout de nouveaux comptes
- **Cross-platform** — macOS (ARM64 + x64 Universal), Linux x64, Windows x64

## Installation sur une clé USB

1. Depuis votre machine, lancez l'app :
   ```bash
   cargo run
   ```
2. Dans l'onglet **Sauvegarde**, cliquez **Installer sur clé USB**.
3. L'app copie le binaire sur la clé et crée le coffre chiffré.
4. Depuis la clé, double-cliquez sur `USB Crypto Wallet.app` (macOS) ou lancez le binaire directement.

## Utilisation

### Interface graphique

```bash
cargo run
# ou forcer le GUI :
cargo run -- gui
```

### Mode terminal

```bash
cargo run -- init                                    # créer un nouveau coffre
cargo run -- status                                  # état du coffre
cargo run -- list                                    # lister les comptes
cargo run -- add-account eth --label "Cold ETH"     # ajouter un compte
cargo run -- reveal-seed                             # afficher la seed (machine offline seulement !)
```

Chemin du coffre par défaut : `.usb-wallet/vault.json`  
Chemin personnalisé :
```bash
usb-crypto-wallet --vault /Volumes/MACLE/.usb-wallet/vault.json init
```

## Compilation

### Développement

```bash
cargo build
cargo test
```

### Distribution multi-plateforme

Requiert [Rust](https://rustup.rs), [Zig](https://ziglang.org) (`brew install zig`) et `cargo-zigbuild` :

```bash
bash scripts/build-all.sh
```

Produit dans `dist/` :
| Dossier | Plateforme |
|---|---|
| `macos-universal/` | macOS ARM64 + x64 (Universal Binary) |
| `linux-x64/` | Linux x64 |
| `windows-x64/` | Windows x64 |

## Cryptos supportées

| Asset | Dérivation | Adresse | Signature |
|---|---|---|---|
| BTC | BIP-84 (`m/84'/0'/i'/0/0`) | `bc1q…` P2WPKH | PSBT |
| ETH | BIP-44 (`m/44'/60'/i'/0/0`) | EIP-55 checksum | EIP-155 legacy |
| SOL | SLIP-0010 (`m/44'/501'/i'/0'/0'`) | base58 | System Program transfer |
| XMR | — | — | non implémenté |
| Railgun | — | — | non implémenté |

## Sécurité

- La seed phrase n'est jamais écrite en clair sur le disque
- Le coffre est chiffré avec ChaCha20-Poly1305, la clé dérivée par Argon2id depuis votre passphrase
- Initialisez toujours la seed sur une machine **offline**
- Notez votre seed phrase sur papier ou métal, jamais dans le cloud
- N'utilisez pas `reveal-seed` sur une machine connectée à internet

## Roadmap

- [ ] XMR : spend/view keys + transactions offline
- [ ] Railgun : integration SDK + viewing keys
- [ ] Mode lecture seule (adresses publiques sans déchiffrer la seed)
- [ ] Tests automatisés chiffrement/déchiffrement
- [ ] Binaires signés (notarisés macOS, signés Windows)
