use std::{
    fs,
    path::{Path, PathBuf},
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use anyhow::{Context, Result, anyhow, bail};
use argon2::Argon2;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use bip39::{Language, Mnemonic};
use bitcoin::{
    Address, Network, PublicKey as BtcPublicKey,
    bip32::{ChildNumber, DerivationPath, Xpriv},
    ecdsa as btc_ecdsa,
    key::CompressedPublicKey,
    psbt::Psbt,
    sighash::{EcdsaSighashType, SighashCache},
};
use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, KeyInit},
};
use clap::{Parser, Subcommand, ValueEnum};
use ed25519_dalek::SigningKey;
use eframe::egui;
use hmac::{Hmac, Mac};
use rand::{RngCore, rngs::OsRng};
use rpassword::prompt_password;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use sha3::{Digest, Keccak256};
use zeroize::Zeroize;

const VAULT_VERSION: u8 = 1;
const DEFAULT_VAULT_PATH: &str = ".usb-wallet/vault.json";
const KDF_MEMO: &str = "argon2id-default";
#[cfg(target_os = "macos")]
const USB_APP_NAME: &str = "USB Crypto Wallet.app";
#[cfg(not(target_os = "macos"))]
const USB_BIN_NAME: &str = if cfg!(target_os = "windows") {
    "usb-crypto-wallet.exe"
} else {
    "usb-crypto-wallet"
};
const USB_DATA_DIR: &str = ".usb-crypto-wallet";

const CHAINS: &[(&str, u64)] = &[
    ("Ethereum", 1),
    ("Polygon", 137),
    ("Arbitrum", 42161),
    ("Optimism", 10),
    ("Base", 8453),
    ("BSC", 56),
];

#[derive(Parser)]
#[command(name = "usb-crypto-wallet")]
#[command(about = "Encrypted USB crypto wallet vault", long_about = None)]
struct Cli {
    #[arg(short, long, default_value = DEFAULT_VAULT_PATH)]
    vault: PathBuf,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    Gui,
    Init {
        #[arg(long, default_value = "USB Crypto Wallet")]
        name: String,
    },
    Status,
    AddAccount {
        #[arg(value_enum)]
        asset: Asset,

        #[arg(long)]
        label: String,

        #[arg(long)]
        path: Option<String>,
    },
    List,
    RevealSeed,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
enum Asset {
    Btc,
    Eth,
    Sol,
    Xmr,
    Railgun,
}

impl Asset {
    const ALL: [Asset; 5] = [
        Asset::Btc,
        Asset::Eth,
        Asset::Sol,
        Asset::Xmr,
        Asset::Railgun,
    ];

    fn as_str(self) -> &'static str {
        match self {
            Asset::Btc => "BTC",
            Asset::Eth => "ETH",
            Asset::Sol => "SOL",
            Asset::Xmr => "XMR",
            Asset::Railgun => "Railgun",
        }
    }

    fn color(self) -> egui::Color32 {
        match self {
            Asset::Btc => egui::Color32::from_rgb(242, 169, 0),
            Asset::Eth => egui::Color32::from_rgb(98, 126, 234),
            Asset::Sol => egui::Color32::from_rgb(153, 69, 255),
            Asset::Xmr => egui::Color32::from_rgb(255, 102, 0),
            Asset::Railgun => egui::Color32::from_rgb(0, 211, 149),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct VaultFile {
    version: u8,
    kdf: String,
    salt_hex: String,
    nonce_hex: String,
    ciphertext_hex: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct VaultPlaintext {
    name: String,
    seed_phrase: String,
    accounts: Vec<Account>,
    created_at_unix: u64,
    #[serde(default)]
    accounts_locked: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Account {
    asset: Asset,
    label: String,
    derivation_path: String,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Init { name }) => init_vault(&cli.vault, name),
        Some(Commands::Status) => status(&cli.vault),
        Some(Commands::AddAccount { asset, label, path }) => {
            add_account(&cli.vault, asset, label, path)
        }
        Some(Commands::List) => list_accounts(&cli.vault),
        Some(Commands::RevealSeed) => reveal_seed(&cli.vault),
        Some(Commands::Gui) | None => run_gui(cli.vault),
    }
}

fn run_gui(vault_path: PathBuf) -> Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([760.0, 560.0])
            .with_min_inner_size([560.0, 440.0]),
        ..Default::default()
    };

    eframe::run_native(
        "USB Crypto Wallet",
        options,
        Box::new(|_cc| Ok(Box::new(WalletGui::new(vault_path)))),
    )
    .map_err(|err| anyhow!("failed to launch GUI: {err}"))
}

// ── GUI state ─────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq)]
enum WalletTab {
    Accounts,
    Send,
    Backup,
}

#[derive(Clone, Debug)]
enum GuiMode {
    Installer,
    Wallet,
}

struct WalletGui {
    mode: GuiMode,
    vault_path: PathBuf,
    name: String,
    passphrase: String,
    confirm_passphrase: String,
    unlocked: Option<VaultPlaintext>,
    cached_addresses: Vec<Option<String>>,
    message: String,
    // Accounts tab
    new_asset: Asset,
    new_label: String,
    show_advanced: bool,
    tab: WalletTab,
    // Send tab
    send_asset: Asset,
    send_from_idx: usize,
    send_to: String,
    send_amount: String,
    send_nonce: String,
    send_gas_price: String,
    send_gas_limit: String,
    send_chain_idx: usize,
    send_result: String,
    // BTC PSBT
    btc_psbt: String,
    btc_psbt_result: String,
    // SOL transfer
    sol_recipient: String,
    sol_amount: String,
    sol_blockhash: String,
    sol_result: String,
    // Confirmation dialogs
    confirm_reset: bool,
    confirm_lock: bool,
    // Backup tab
    show_seed: bool,
    // Create screen — import mode
    import_mode: bool,
    import_seed_text: String,
    // USB installer
    usb_mounts: Vec<PathBuf>,
    selected_usb: usize,
}

impl WalletGui {
    fn new(vault_path: PathBuf) -> Self {
        let portable_root = usb_volume_root_for_current_exe();
        let mode = if portable_root.is_some() {
            GuiMode::Wallet
        } else {
            GuiMode::Installer
        };
        let vault_path = portable_root
            .map(|root| usb_vault_path(&root))
            .unwrap_or(vault_path);
        let usb_mounts = usb_mounts();

        Self {
            mode,
            vault_path,
            name: "USB Crypto Wallet".to_string(),
            passphrase: String::new(),
            confirm_passphrase: String::new(),
            unlocked: None,
            cached_addresses: Vec::new(),
            message: String::new(),
            new_asset: Asset::Btc,
            new_label: String::new(),
            show_advanced: false,
            tab: WalletTab::Accounts,
            send_asset: Asset::Eth,
            send_from_idx: 0,
            send_to: String::new(),
            send_amount: String::new(),
            send_nonce: String::new(),
            send_gas_price: "20".to_string(),
            send_gas_limit: "21000".to_string(),
            send_chain_idx: 0,
            send_result: String::new(),
            btc_psbt: String::new(),
            btc_psbt_result: String::new(),
            sol_recipient: String::new(),
            sol_amount: String::new(),
            sol_blockhash: String::new(),
            sol_result: String::new(),
            confirm_reset: false,
            confirm_lock: false,
            show_seed: false,
            import_mode: false,
            import_seed_text: String::new(),
            usb_mounts,
            selected_usb: 0,
        }
    }

    fn create_vault(&mut self) {
        if self.passphrase != self.confirm_passphrase {
            self.message = "Les mots de passe ne correspondent pas.".to_string();
            return;
        }
        if self.passphrase.len() < 12 {
            self.message = "Le mot de passe doit faire au moins 12 caracteres.".to_string();
            return;
        }
        match create_vault_with_passphrase(
            &self.vault_path,
            self.name.clone(),
            self.passphrase.clone(),
        ) {
            Ok(plaintext) => {
                self.cached_addresses = compute_addresses(&plaintext);
                self.unlocked = Some(plaintext);
                self.confirm_passphrase.clear();
                self.message = "Coffre cree et deverrouille.".to_string();
            }
            Err(err) => self.message = err.to_string(),
        }
    }

    fn create_usb_wallet(&mut self) {
        if self.usb_mounts.is_empty() {
            self.message = "Aucune cle USB detectee.".to_string();
            return;
        }
        if self.passphrase != self.confirm_passphrase {
            self.message = "Les mots de passe ne correspondent pas.".to_string();
            return;
        }
        if self.passphrase.len() < 12 {
            self.message = "Le mot de passe doit faire au moins 12 caracteres.".to_string();
            return;
        }
        let Some(usb_root) = self.usb_mounts.get(self.selected_usb).cloned() else {
            self.message = "Selection de cle USB invalide.".to_string();
            return;
        };
        match install_wallet_app_on_usb(&usb_root) {
            Ok(()) => {
                let vault_path = usb_vault_path(&usb_root);
                match create_vault_with_passphrase(
                    &vault_path,
                    self.name.clone(),
                    self.passphrase.clone(),
                ) {
                    Ok(_) => {
                        self.message = format!(
                            "Wallet installe sur {}. Lance l'app depuis la cle USB.",
                            usb_root.display()
                        );
                        self.confirm_passphrase.clear();
                    }
                    Err(err) => self.message = err.to_string(),
                }
            }
            Err(err) => self.message = err.to_string(),
        }
    }

    fn unlock(&mut self) {
        match decrypt_vault(&self.vault_path, &self.passphrase) {
            Ok(plaintext) => {
                self.cached_addresses = compute_addresses(&plaintext);
                self.unlocked = Some(plaintext);
                self.show_seed = false;
                self.message = "Coffre deverrouille.".to_string();
            }
            Err(err) => self.message = err.to_string(),
        }
    }

    fn lock(&mut self) {
        self.unlocked = None;
        self.cached_addresses.clear();
        self.passphrase.clear();
        self.confirm_passphrase.clear();
        self.show_seed = false;
        self.send_result.clear();
        self.message = "Coffre verrouille.".to_string();
    }

    fn add_account(&mut self) {
        let Some(mut vault) = self.unlocked.clone() else {
            self.message = "Deverrouille le coffre avant d'ajouter un compte.".to_string();
            return;
        };
        let label = if self.new_label.trim().is_empty() {
            next_account_label(&vault, self.new_asset)
        } else {
            self.new_label.trim().to_string()
        };
        let derivation_path = next_account_path(&vault, self.new_asset);
        vault.accounts.push(Account {
            asset: self.new_asset,
            label,
            derivation_path,
        });
        match write_vault(&self.vault_path, &vault, self.passphrase.clone()) {
            Ok(()) => {
                self.cached_addresses = compute_addresses(&vault);
                self.unlocked = Some(vault);
                self.new_label.clear();
                self.message = format!("Compte {} ajoute.", self.new_asset.as_str());
            }
            Err(err) => self.message = err.to_string(),
        }
    }

    fn lock_accounts(&mut self) {
        let Some(mut vault) = self.unlocked.clone() else {
            return;
        };
        vault.accounts_locked = true;
        match write_vault(&self.vault_path, &vault, self.passphrase.clone()) {
            Ok(()) => {
                self.unlocked = Some(vault);
                self.confirm_lock = false;
                self.message = "Comptes verrouilles. Seul un reset effacera le coffre.".to_string();
            }
            Err(err) => self.message = err.to_string(),
        }
    }

    fn reset_vault(&mut self) {
        if let Err(e) = fs::remove_file(&self.vault_path) {
            self.message = format!("Erreur lors du reset : {e}");
            return;
        }
        self.unlocked = None;
        self.cached_addresses.clear();
        self.passphrase.clear();
        self.confirm_passphrase.clear();
        self.show_seed = false;
        self.confirm_reset = false;
        self.confirm_lock = false;
        self.send_result.clear();
        self.btc_psbt_result.clear();
        self.sol_result.clear();
        self.message = "Coffre efface. Vous pouvez creer un nouveau wallet.".to_string();
    }

    fn sign_btc_send(&mut self) {
        let Some(vault) = self.unlocked.as_ref() else {
            return;
        };
        let btc_accounts: Vec<(usize, &Account)> = vault
            .accounts
            .iter()
            .enumerate()
            .filter(|(_, a)| a.asset == Asset::Btc)
            .collect();
        let Some((_, account)) = btc_accounts.get(self.send_from_idx) else {
            self.message = "Aucun compte BTC selectionne.".to_string();
            return;
        };
        match sign_btc_psbt(
            &vault.seed_phrase,
            &account.derivation_path,
            self.btc_psbt.trim(),
        ) {
            Ok(signed) => {
                self.btc_psbt_result = signed;
                self.message =
                    "PSBT signe. Copiez-le et diffusez-le via Sparrow, Electrum ou un full node."
                        .to_string();
            }
            Err(e) => self.message = format!("Erreur PSBT : {e}"),
        }
    }

    fn sign_sol_send(&mut self) {
        let Some(vault) = self.unlocked.as_ref() else {
            return;
        };
        let sol_accounts: Vec<(usize, &Account)> = vault
            .accounts
            .iter()
            .enumerate()
            .filter(|(_, a)| a.asset == Asset::Sol)
            .collect();
        let Some((_, account)) = sol_accounts.get(self.send_from_idx) else {
            self.message = "Aucun compte SOL selectionne.".to_string();
            return;
        };
        let amount_sol: f64 = match self.sol_amount.trim().replace(',', ".").parse() {
            Ok(n) => n,
            Err(_) => {
                self.message = "Montant SOL invalide.".to_string();
                return;
            }
        };
        let lamports = (amount_sol * 1_000_000_000.0) as u64;
        match sign_sol_transfer(
            &vault.seed_phrase,
            &account.derivation_path,
            self.sol_recipient.trim(),
            lamports,
            self.sol_blockhash.trim(),
        ) {
            Ok(tx) => {
                self.sol_result = tx;
                self.message =
                    "Transaction SOL signee. Diffusez-la via solana CLI ou Solscan.".to_string();
            }
            Err(e) => self.message = format!("Erreur SOL : {e}"),
        }
    }

    fn import_vault(&mut self) {
        if self.passphrase != self.confirm_passphrase {
            self.message = "Les mots de passe ne correspondent pas.".to_string();
            return;
        }
        if self.passphrase.len() < 12 {
            self.message = "Le mot de passe doit faire au moins 12 caracteres.".to_string();
            return;
        }
        let seed_phrase = self.import_seed_text.trim().to_string();
        if let Err(e) = Mnemonic::parse(&seed_phrase) {
            self.message = format!("Seed invalide : {e}");
            return;
        }
        match create_vault_from_seed(
            &self.vault_path,
            self.name.clone(),
            seed_phrase,
            self.passphrase.clone(),
        ) {
            Ok(plaintext) => {
                self.cached_addresses = compute_addresses(&plaintext);
                self.unlocked = Some(plaintext);
                self.confirm_passphrase.clear();
                self.import_seed_text.clear();
                self.message = "Seed importee et coffre cree.".to_string();
            }
            Err(err) => self.message = err.to_string(),
        }
    }

    fn delete_account(&mut self, index: usize) {
        let Some(mut vault) = self.unlocked.clone() else {
            return;
        };
        if index >= vault.accounts.len() {
            return;
        }
        let label = vault.accounts[index].label.clone();
        vault.accounts.remove(index);
        match write_vault(&self.vault_path, &vault, self.passphrase.clone()) {
            Ok(()) => {
                self.cached_addresses = compute_addresses(&vault);
                self.unlocked = Some(vault);
                self.message = format!("Compte « {label} » supprime.");
            }
            Err(err) => self.message = err.to_string(),
        }
    }

    fn sign_send(&mut self) {
        let Some(vault) = self.unlocked.as_ref() else {
            return;
        };

        let eth_accounts: Vec<(usize, &Account)> = vault
            .accounts
            .iter()
            .enumerate()
            .filter(|(_, a)| matches!(a.asset, Asset::Eth | Asset::Railgun))
            .collect();

        let Some((account_idx, account)) = eth_accounts.get(self.send_from_idx) else {
            self.message = "Aucun compte ETH selectionne.".to_string();
            return;
        };

        let nonce: u64 = match self.send_nonce.trim().parse() {
            Ok(n) => n,
            Err(_) => {
                self.message = "Nonce invalide.".to_string();
                return;
            }
        };
        let gas_price_gwei: u64 = match self.send_gas_price.trim().parse() {
            Ok(n) => n,
            Err(_) => {
                self.message = "Prix du gas invalide.".to_string();
                return;
            }
        };
        let gas_limit: u64 = match self.send_gas_limit.trim().parse() {
            Ok(n) => n,
            Err(_) => {
                self.message = "Limite de gas invalide.".to_string();
                return;
            }
        };
        let amount_eth: f64 = match self.send_amount.trim().replace(',', ".").parse() {
            Ok(n) => n,
            Err(_) => {
                self.message = "Montant invalide.".to_string();
                return;
            }
        };
        let chain_id = CHAINS
            .get(self.send_chain_idx)
            .map(|(_, id)| *id)
            .unwrap_or(1);
        let value_wei = (amount_eth * 1e18) as u64;
        let gas_price_wei = gas_price_gwei * 1_000_000_000;

        let tx = EthTx {
            nonce,
            gas_price_wei,
            gas_limit,
            to: self.send_to.trim(),
            value_wei,
            chain_id,
        };

        match sign_eth_tx(&vault.seed_phrase, &account.derivation_path, tx) {
            Ok(hex) => {
                self.send_result = hex;
                self.message =
                    "Transaction signee. Copiez le hex et diffusez-le depuis un noeud connecte."
                        .to_string();
                let _ = account_idx; // suppress unused warning
            }
            Err(err) => self.message = format!("Erreur de signature: {err}"),
        }
    }
}

// ── eframe App ────────────────────────────────────────────────────────────────

impl eframe::App for WalletGui {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = egui::Color32::from_rgb(18, 20, 28);
        visuals.window_fill = egui::Color32::from_rgb(18, 20, 28);
        visuals.faint_bg_color = egui::Color32::from_rgb(26, 29, 40);
        ctx.set_visuals(visuals);

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.spacing_mut().item_spacing = egui::vec2(10.0, 10.0);
            ui.add_space(8.0);

            // Header
            ui.horizontal(|ui| {
                ui.heading(egui::RichText::new("USB Crypto Wallet").strong().size(20.0));
                ui.add_space(10.0);
                match self.mode {
                    GuiMode::Installer => {
                        ui.label(
                            egui::RichText::new("Installateur")
                                .color(egui::Color32::from_rgb(200, 180, 100)),
                        );
                    }
                    GuiMode::Wallet => {
                        status_badge(ui, self.vault_path.exists(), self.unlocked.is_some());
                    }
                }
            });

            if !self.message.is_empty() {
                ui.add_space(4.0);
                message_bar(ui, &self.message);
            }

            ui.add_space(4.0);

            match self.mode {
                GuiMode::Installer => self.installer_screen(ui),
                GuiMode::Wallet => {
                    if let Some(vault) = self.unlocked.clone() {
                        self.wallet_home(ui, vault);
                    } else if self.vault_path.exists() {
                        self.unlock_screen(ui);
                    } else {
                        self.create_screen(ui);
                    }
                }
            }
        });
    }
}

// ── Screens ───────────────────────────────────────────────────────────────────

impl WalletGui {
    fn installer_screen(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            ui.label(
                egui::RichText::new("Creer une cle USB wallet")
                    .size(16.0)
                    .strong(),
            );
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new("L'app va etre copiee sur la cle USB avec le coffre chiffre.")
                    .color(egui::Color32::GRAY),
            );
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                ui.label("Cle USB :");
                if ui.small_button("Rafraichir").clicked() {
                    self.usb_mounts = usb_mounts();
                    self.selected_usb = 0;
                }
            });

            if self.usb_mounts.is_empty() {
                ui.label(
                    egui::RichText::new("Aucune cle USB detectee.")
                        .color(egui::Color32::from_rgb(220, 120, 80)),
                );
            } else {
                egui::ComboBox::from_id_salt("usb_mount")
                    .selected_text(
                        self.usb_mounts
                            .get(self.selected_usb)
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "Aucune".to_string()),
                    )
                    .show_ui(ui, |ui| {
                        for (i, mount) in self.usb_mounts.iter().enumerate() {
                            ui.selectable_value(
                                &mut self.selected_usb,
                                i,
                                mount.display().to_string(),
                            );
                        }
                    });

                ui.add_space(6.0);
                labeled_field(ui, "Nom du wallet", &mut self.name, false);
                labeled_field(
                    ui,
                    "Mot de passe (12 car. min.)",
                    &mut self.passphrase,
                    true,
                );
                labeled_field(
                    ui,
                    "Repeter le mot de passe",
                    &mut self.confirm_passphrase,
                    true,
                );
                ui.add_space(6.0);
                if primary_button(ui, "Installer sur la cle USB").clicked() {
                    self.create_usb_wallet();
                }
            }
        });

        ui.add_space(4.0);
        card(ui, |ui| {
            ui.label(egui::RichText::new("Apres installation").strong());
            ui.label(egui::RichText::new("Ouvre USB Crypto Wallet.app depuis la cle USB pour acceder au vrai wallet. Depuis l'ordinateur, tu resteras sur cet installateur.").color(egui::Color32::GRAY));
        });
    }

    fn create_screen(&mut self, ui: &mut egui::Ui) {
        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
        card(ui, |ui| {
            ui.horizontal(|ui| {
                if ui
                    .selectable_label(!self.import_mode, "Nouveau wallet")
                    .clicked()
                {
                    self.import_mode = false;
                }
                if ui
                    .selectable_label(self.import_mode, "Importer une seed")
                    .clicked()
                {
                    self.import_mode = true;
                }
            });
            ui.separator();
            ui.add_space(4.0);

            if self.import_mode {
                ui.label(
                    egui::RichText::new(
                        "Entrez votre seed BIP-39 (12 ou 24 mots separes par des espaces).",
                    )
                    .color(egui::Color32::GRAY)
                    .size(12.0),
                );
                ui.add_space(6.0);
                labeled_field(ui, "Nom du wallet", &mut self.name, false);
                ui.label(
                    egui::RichText::new("Seed phrase")
                        .color(egui::Color32::GRAY)
                        .size(12.0),
                );
                ui.add(
                    egui::TextEdit::multiline(&mut self.import_seed_text)
                        .desired_rows(3)
                        .desired_width(f32::INFINITY)
                        .hint_text("abandon abandon abandon ..."),
                );
                labeled_field(
                    ui,
                    "Mot de passe (12 car. min.)",
                    &mut self.passphrase,
                    true,
                );
                labeled_field(
                    ui,
                    "Repeter le mot de passe",
                    &mut self.confirm_passphrase,
                    true,
                );
                ui.add_space(6.0);
                if primary_button(ui, "Importer").clicked() || enter {
                    self.import_vault();
                }
            } else {
                ui.label(
                    egui::RichText::new(
                        "Une seed BIP-39 de 24 mots sera generee et chiffree automatiquement.",
                    )
                    .color(egui::Color32::GRAY)
                    .size(12.0),
                );
                ui.add_space(6.0);
                labeled_field(ui, "Nom du wallet", &mut self.name, false);
                labeled_field(
                    ui,
                    "Mot de passe (12 car. min.)",
                    &mut self.passphrase,
                    true,
                );
                labeled_field(
                    ui,
                    "Repeter le mot de passe",
                    &mut self.confirm_passphrase,
                    true,
                );
                ui.add_space(6.0);
                if primary_button(ui, "Creer mon wallet").clicked() || enter {
                    self.create_vault();
                }
            }
        });
    }

    fn unlock_screen(&mut self, ui: &mut egui::Ui) {
        let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
        card(ui, |ui| {
            ui.label(egui::RichText::new("Wallet verrouille").size(16.0).strong());
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new("Entre ton mot de passe pour acceder au coffre.")
                    .color(egui::Color32::GRAY),
            );
            ui.add_space(8.0);
            labeled_field(ui, "Mot de passe", &mut self.passphrase, true);
            ui.add_space(4.0);
            if primary_button(ui, "Ouvrir").clicked() || enter {
                self.unlock();
            }
        });
    }

    fn wallet_home(&mut self, ui: &mut egui::Ui, vault: VaultPlaintext) {
        // Header card
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(&vault.name).size(17.0).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .button(
                            egui::RichText::new("Verrouiller")
                                .color(egui::Color32::from_rgb(220, 100, 80)),
                        )
                        .clicked()
                    {
                        self.lock();
                    }
                });
            });
        });

        // Tabs
        ui.horizontal(|ui| {
            if tab_button(ui, "Comptes", self.tab == WalletTab::Accounts).clicked() {
                self.tab = WalletTab::Accounts;
            }
            if tab_button(ui, "Envoyer ETH", self.tab == WalletTab::Send).clicked() {
                self.tab = WalletTab::Send;
            }
            if tab_button(ui, "Sauvegarde", self.tab == WalletTab::Backup).clicked() {
                self.tab = WalletTab::Backup;
            }
        });

        match self.tab.clone() {
            WalletTab::Accounts => self.tab_accounts(ui, &vault),
            WalletTab::Send => self.tab_send(ui, &vault),
            WalletTab::Backup => self.tab_backup(ui, &vault),
        }
    }

    fn tab_accounts(&mut self, ui: &mut egui::Ui, vault: &VaultPlaintext) {
        if vault.accounts_locked {
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("🔒 Comptes verrouilles").color(egui::Color32::from_rgb(220, 160, 60)).strong());
                    ui.label(egui::RichText::new("— ajout et suppression desactives. Voir Sauvegarde > Reinitialiser pour repartir.").color(egui::Color32::GRAY).size(12.0));
                });
            });
            ui.add_space(4.0);
        }

        if !vault.accounts_locked {
            card(ui, |ui| {
                ui.label(egui::RichText::new("Ajouter un compte").strong());
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    for asset in Asset::ALL {
                        let selected = self.new_asset == asset;
                        let text = egui::RichText::new(asset.as_str())
                            .color(if selected {
                                egui::Color32::WHITE
                            } else {
                                asset.color()
                            })
                            .strong();
                        let button = egui::Button::new(text)
                            .min_size(egui::vec2(90.0, 36.0))
                            .fill(if selected {
                                asset.color().linear_multiply(0.5)
                            } else {
                                egui::Color32::from_rgb(30, 34, 46)
                            })
                            .stroke(egui::Stroke::new(1.5, asset.color()));
                        if ui.add(button).clicked() {
                            self.new_asset = asset;
                        }
                    }
                });
                ui.add_space(4.0);
                labeled_field(
                    ui,
                    "Label (laisser vide = auto)",
                    &mut self.new_label,
                    false,
                );
                ui.add_space(4.0);
                if primary_button(ui, "Ajouter").clicked() {
                    self.add_account();
                }
            });
            ui.add_space(4.0);
        } // end !accounts_locked

        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!("Mes comptes ({})", vault.accounts.len())).strong(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.checkbox(&mut self.show_advanced, "Details techniques");
                });
            });
            ui.add_space(4.0);
            if vault.accounts.is_empty() {
                ui.label(
                    egui::RichText::new("Aucun compte. Ajoute-en un ci-dessus.")
                        .color(egui::Color32::GRAY),
                );
            } else {
                let locked = vault.accounts_locked;
                let mut to_delete: Option<usize> = None;
                egui::ScrollArea::vertical()
                    .max_height(300.0)
                    .show(ui, |ui| {
                        for (i, account) in vault.accounts.iter().enumerate() {
                            let address = self.cached_addresses.get(i).and_then(|a| a.as_deref());
                            if account_card(ui, account, address, self.show_advanced, !locked) {
                                to_delete = Some(i);
                            }
                            ui.add_space(4.0);
                        }
                    });
                if let Some(idx) = to_delete {
                    self.delete_account(idx);
                }
            }
        });
    }

    fn tab_send(&mut self, ui: &mut egui::Ui, vault: &VaultPlaintext) {
        // Asset selector
        card(ui, |ui| {
            ui.label(egui::RichText::new("Choisir la crypto a envoyer").strong());
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                for asset in [
                    Asset::Btc,
                    Asset::Eth,
                    Asset::Sol,
                    Asset::Xmr,
                    Asset::Railgun,
                ] {
                    let sel = self.send_asset == asset;
                    let text = egui::RichText::new(asset.as_str())
                        .color(if sel {
                            egui::Color32::WHITE
                        } else {
                            asset.color()
                        })
                        .strong();
                    let btn = egui::Button::new(text)
                        .min_size(egui::vec2(90.0, 34.0))
                        .fill(if sel {
                            asset.color().linear_multiply(0.5)
                        } else {
                            egui::Color32::from_rgb(30, 34, 46)
                        })
                        .stroke(egui::Stroke::new(1.5, asset.color()));
                    if ui.add(btn).clicked() {
                        self.send_asset = asset;
                        self.send_from_idx = 0;
                    }
                }
            });
        });

        ui.add_space(4.0);

        match self.send_asset {
            Asset::Eth | Asset::Railgun => self.tab_send_eth(ui, vault),
            Asset::Btc => self.tab_send_btc(ui, vault),
            Asset::Sol => self.tab_send_sol(ui, vault),
            Asset::Xmr => {
                card(ui, |ui| {
                    ui.label(egui::RichText::new("Monero — non supporte").strong());
                    ui.add_space(4.0);
                    ui.label(egui::RichText::new("Monero utilise RingCT et des spend/view keys specifiques incompatibles avec une derivation BIP-39 standard. Utilisez le CLI officiel monero-wallet-cli pour les transactions XMR.").color(egui::Color32::GRAY).size(12.0));
                });
            }
        }
    }

    fn tab_send_eth(&mut self, ui: &mut egui::Ui, vault: &VaultPlaintext) {
        let asset = self.send_asset;
        let eth_accounts: Vec<(usize, &Account)> = vault
            .accounts
            .iter()
            .enumerate()
            .filter(|(_, a)| a.asset == asset)
            .collect();

        card(ui, |ui| {
            ui.label(egui::RichText::new("Signer une transaction ETH (EIP-155)").strong());
            ui.add_space(2.0);
            ui.label(
                egui::RichText::new(
                    "Signee offline. Collez le hex sur Etherscan → Broadcast Raw Transaction.",
                )
                .color(egui::Color32::GRAY)
                .size(12.0),
            );
            ui.add_space(8.0);

            if eth_accounts.is_empty() {
                ui.label(
                    egui::RichText::new("Aucun compte. Ajoutez-en un dans l'onglet Comptes.")
                        .color(egui::Color32::from_rgb(220, 120, 80)),
                );
                return;
            }

            let sel_label = eth_accounts
                .get(self.send_from_idx)
                .map(|(_, a)| a.label.as_str())
                .unwrap_or("—");
            ui.label("Compte source");
            egui::ComboBox::from_id_salt("eth_send_from")
                .selected_text(sel_label)
                .show_ui(ui, |ui| {
                    for (idx, (_, acc)) in eth_accounts.iter().enumerate() {
                        ui.selectable_value(&mut self.send_from_idx, idx, &acc.label);
                    }
                });

            ui.add_space(4.0);
            labeled_field(ui, "Adresse destinataire (0x...)", &mut self.send_to, false);
            ui.columns(2, |cols| {
                cols[0].label("Montant (ETH)");
                cols[0].add(
                    egui::TextEdit::singleline(&mut self.send_amount).desired_width(f32::INFINITY),
                );
                cols[1].label("Nonce");
                cols[1].add(
                    egui::TextEdit::singleline(&mut self.send_nonce)
                        .hint_text("ex: 5")
                        .desired_width(f32::INFINITY),
                );
            });
            ui.columns(2, |cols| {
                cols[0].label("Gas price (Gwei)");
                cols[0].add(
                    egui::TextEdit::singleline(&mut self.send_gas_price)
                        .desired_width(f32::INFINITY),
                );
                cols[1].label("Gas limit");
                cols[1].add(
                    egui::TextEdit::singleline(&mut self.send_gas_limit)
                        .desired_width(f32::INFINITY),
                );
            });
            ui.label("Reseau");
            let sel_chain = CHAINS
                .get(self.send_chain_idx)
                .map(|(n, _)| *n)
                .unwrap_or("Ethereum");
            egui::ComboBox::from_id_salt("send_chain")
                .selected_text(sel_chain)
                .show_ui(ui, |ui| {
                    for (idx, (name, _)) in CHAINS.iter().enumerate() {
                        ui.selectable_value(&mut self.send_chain_idx, idx, *name);
                    }
                });
            ui.add_space(8.0);
            if primary_button(ui, "Signer la transaction").clicked() {
                self.sign_send();
            }
        });

        if !self.send_result.is_empty() {
            ui.add_space(4.0);
            result_card(
                ui,
                "Transaction signee (hex)",
                &self.send_result.clone(),
                "Diffusez sur Etherscan → Broadcast Raw Transaction.",
            );
        }
    }

    fn tab_send_btc(&mut self, ui: &mut egui::Ui, vault: &VaultPlaintext) {
        let btc_accounts: Vec<(usize, &Account)> = vault
            .accounts
            .iter()
            .enumerate()
            .filter(|(_, a)| a.asset == Asset::Btc)
            .collect();

        card(ui, |ui| {
            ui.label(egui::RichText::new("Signer un PSBT Bitcoin").strong());
            ui.add_space(2.0);
            ui.label(egui::RichText::new("Creez un PSBT non signe dans Sparrow/Electrum (mode watch-only), collez-le ici, signez, puis reimportez le PSBT signe pour diffuser.").color(egui::Color32::GRAY).size(12.0));
            ui.add_space(8.0);

            if btc_accounts.is_empty() {
                ui.label(
                    egui::RichText::new("Aucun compte BTC. Ajoutez-en un dans l'onglet Comptes.")
                        .color(egui::Color32::from_rgb(220, 120, 80)),
                );
                return;
            }

            let sel_label = btc_accounts
                .get(self.send_from_idx)
                .map(|(_, a)| a.label.as_str())
                .unwrap_or("—");
            ui.label("Compte BTC");
            egui::ComboBox::from_id_salt("btc_send_from")
                .selected_text(sel_label)
                .show_ui(ui, |ui| {
                    for (idx, (_, acc)) in btc_accounts.iter().enumerate() {
                        ui.selectable_value(&mut self.send_from_idx, idx, &acc.label);
                    }
                });
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new("PSBT (base64)")
                    .color(egui::Color32::GRAY)
                    .size(12.0),
            );
            ui.add(
                egui::TextEdit::multiline(&mut self.btc_psbt)
                    .desired_rows(4)
                    .desired_width(f32::INFINITY)
                    .hint_text("cHNidP8B..."),
            );
            ui.add_space(6.0);
            if primary_button(ui, "Signer le PSBT").clicked() {
                self.sign_btc_send();
            }
        });

        if !self.btc_psbt_result.is_empty() {
            ui.add_space(4.0);
            result_card(
                ui,
                "PSBT signe (base64)",
                &self.btc_psbt_result.clone(),
                "Reimportez dans Sparrow/Electrum pour finaliser et diffuser.",
            );
        }
    }

    fn tab_send_sol(&mut self, ui: &mut egui::Ui, vault: &VaultPlaintext) {
        let sol_accounts: Vec<(usize, &Account)> = vault
            .accounts
            .iter()
            .enumerate()
            .filter(|(_, a)| a.asset == Asset::Sol)
            .collect();

        card(ui, |ui| {
            ui.label(egui::RichText::new("Signer un transfert SOL").strong());
            ui.add_space(2.0);
            ui.label(egui::RichText::new("Obtenez un recent blockhash via `solana blockhash` ou Solscan API, puis diffusez la transaction signee.").color(egui::Color32::GRAY).size(12.0));
            ui.add_space(8.0);

            if sol_accounts.is_empty() {
                ui.label(
                    egui::RichText::new("Aucun compte SOL. Ajoutez-en un dans l'onglet Comptes.")
                        .color(egui::Color32::from_rgb(220, 120, 80)),
                );
                return;
            }

            let sel_label = sol_accounts
                .get(self.send_from_idx)
                .map(|(_, a)| a.label.as_str())
                .unwrap_or("—");
            ui.label("Compte SOL");
            egui::ComboBox::from_id_salt("sol_send_from")
                .selected_text(sel_label)
                .show_ui(ui, |ui| {
                    for (idx, (_, acc)) in sol_accounts.iter().enumerate() {
                        ui.selectable_value(&mut self.send_from_idx, idx, &acc.label);
                    }
                });
            ui.add_space(4.0);
            labeled_field(
                ui,
                "Adresse destinataire (base58)",
                &mut self.sol_recipient,
                false,
            );
            ui.columns(2, |cols| {
                cols[0].label("Montant (SOL)");
                cols[0].add(
                    egui::TextEdit::singleline(&mut self.sol_amount).desired_width(f32::INFINITY),
                );
                cols[1].label("Recent blockhash");
                cols[1].add(
                    egui::TextEdit::singleline(&mut self.sol_blockhash)
                        .hint_text("4vJ9...")
                        .desired_width(f32::INFINITY),
                );
            });
            ui.add_space(8.0);
            if primary_button(ui, "Signer la transaction").clicked() {
                self.sign_sol_send();
            }
        });

        if !self.sol_result.is_empty() {
            ui.add_space(4.0);
            result_card(
                ui,
                "Transaction SOL signee (base64)",
                &self.sol_result.clone(),
                "Diffusez via `solana send-transaction` ou Solscan → Broadcast.",
            );
        }
    }

    fn tab_backup(&mut self, ui: &mut egui::Ui, vault: &VaultPlaintext) {
        // Seed display
        card(ui, |ui| {
            ui.label(egui::RichText::new("Seed phrase (24 mots)").strong());
            ui.add_space(4.0);
            ui.label(egui::RichText::new("La seed permet de recuperer tous tes comptes. N'affiche que sur une machine offline et de confiance.").color(egui::Color32::from_rgb(220, 160, 60)).size(12.0));
            ui.add_space(8.0);
            if ui
                .button(if self.show_seed {
                    "Masquer la seed"
                } else {
                    "Afficher la seed"
                })
                .clicked()
            {
                self.show_seed = !self.show_seed;
            }
            if self.show_seed {
                ui.add_space(8.0);
                let words: Vec<&str> = vault.seed_phrase.split_whitespace().collect();
                egui::Grid::new("seed_grid")
                    .num_columns(4)
                    .spacing([8.0, 6.0])
                    .show(ui, |ui| {
                        for (i, word) in words.iter().enumerate() {
                            ui.label(
                                egui::RichText::new(format!("{}.", i + 1))
                                    .color(egui::Color32::GRAY)
                                    .size(11.0),
                            );
                            ui.label(egui::RichText::new(*word).monospace().strong());
                            if (i + 1) % 4 == 0 {
                                ui.end_row();
                            }
                        }
                    });
                ui.add_space(8.0);
                if ui.small_button("Copier la seed").clicked() {
                    ui.ctx().copy_text(vault.seed_phrase.clone());
                }
            }
        });

        ui.add_space(4.0);

        // Lock accounts
        card(ui, |ui| {
            ui.label(egui::RichText::new("Securite des comptes").strong());
            ui.add_space(4.0);
            if vault.accounts_locked {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("🔒 Comptes verrouilles")
                            .color(egui::Color32::from_rgb(80, 200, 120)),
                    );
                    ui.label(
                        egui::RichText::new("— aucun ajout ni suppression possible.")
                            .color(egui::Color32::GRAY)
                            .size(12.0),
                    );
                });
            } else {
                ui.label(egui::RichText::new("Verrouillez les comptes pour empecher tout ajout ou suppression. Seul un reset efface le coffre.").color(egui::Color32::GRAY).size(12.0));
                ui.add_space(6.0);
                if !self.confirm_lock {
                    if ui
                        .add(
                            egui::Button::new(
                                egui::RichText::new("Verrouiller les comptes")
                                    .color(egui::Color32::WHITE),
                            )
                            .fill(egui::Color32::from_rgb(180, 120, 30))
                            .min_size(egui::vec2(200.0, 34.0)),
                        )
                        .clicked()
                    {
                        self.confirm_lock = true;
                    }
                } else {
                    ui.label(
                        egui::RichText::new(
                            "Confirmer ? Cette action est irreversible sans reset.",
                        )
                        .color(egui::Color32::from_rgb(220, 160, 60)),
                    );
                    ui.horizontal(|ui| {
                        if primary_button(ui, "Oui, verrouiller").clicked() {
                            self.lock_accounts();
                        }
                        if ui.button("Annuler").clicked() {
                            self.confirm_lock = false;
                        }
                    });
                }
            }
        });

        ui.add_space(4.0);

        // Reset
        card(ui, |ui| {
            ui.label(egui::RichText::new("Reinitialiser le coffre").strong());
            ui.add_space(4.0);
            ui.label(egui::RichText::new("Efface definitivement le fichier vault.json. La seed ne sera recuperable que si vous l'avez notee.").color(egui::Color32::from_rgb(200, 80, 60)).size(12.0));
            ui.add_space(6.0);
            if !self.confirm_reset {
                if ui
                    .add(
                        egui::Button::new(
                            egui::RichText::new("Reinitialiser").color(egui::Color32::WHITE),
                        )
                        .fill(egui::Color32::from_rgb(160, 50, 50))
                        .min_size(egui::vec2(160.0, 34.0)),
                    )
                    .clicked()
                {
                    self.confirm_reset = true;
                }
            } else {
                ui.label(egui::RichText::new("ATTENTION : toutes les cles seront effacees. Vous avez bien note votre seed ?").color(egui::Color32::from_rgb(220, 80, 60)));
                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                egui::RichText::new("Oui, effacer definitivement")
                                    .color(egui::Color32::WHITE),
                            )
                            .fill(egui::Color32::from_rgb(180, 40, 40))
                            .min_size(egui::vec2(230.0, 34.0)),
                        )
                        .clicked()
                    {
                        self.reset_vault();
                    }
                    if ui.button("Annuler").clicked() {
                        self.confirm_reset = false;
                    }
                });
            }
        });
    }
}

// ── Widgets ───────────────────────────────────────────────────────────────────

fn status_badge(ui: &mut egui::Ui, exists: bool, unlocked: bool) {
    let (text, color) = if unlocked {
        ("● Ouvert", egui::Color32::from_rgb(80, 200, 120))
    } else if exists {
        ("● Verrouille", egui::Color32::from_rgb(220, 160, 60))
    } else {
        ("● Nouveau", egui::Color32::GRAY)
    };
    ui.label(egui::RichText::new(text).color(color).size(13.0));
}

fn message_bar(ui: &mut egui::Ui, message: &str) {
    egui::Frame::new()
        .fill(egui::Color32::from_rgb(30, 36, 50))
        .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(60, 80, 120)))
        .corner_radius(6)
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(message).color(egui::Color32::from_rgb(180, 210, 255)));
        });
}

fn card(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(egui::Color32::from_rgb(26, 29, 40))
        .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(50, 56, 76)))
        .corner_radius(10)
        .inner_margin(egui::Margin::same(16))
        .show(ui, add_contents);
}

fn tab_button(ui: &mut egui::Ui, label: &str, selected: bool) -> egui::Response {
    let color = egui::Color32::from_rgb(36, 96, 110);
    let text = egui::RichText::new(label).color(if selected {
        egui::Color32::WHITE
    } else {
        egui::Color32::GRAY
    });
    ui.add(
        egui::Button::new(text)
            .fill(if selected {
                color
            } else {
                egui::Color32::TRANSPARENT
            })
            .stroke(egui::Stroke::new(
                1.0,
                if selected {
                    color
                } else {
                    egui::Color32::from_rgb(60, 66, 86)
                },
            ))
            .min_size(egui::vec2(110.0, 32.0)),
    )
}

fn labeled_field(ui: &mut egui::Ui, label: &str, value: &mut String, password: bool) {
    ui.label(
        egui::RichText::new(label)
            .color(egui::Color32::GRAY)
            .size(12.0),
    );
    ui.add(
        egui::TextEdit::singleline(value)
            .password(password)
            .desired_width(f32::INFINITY),
    );
}

fn primary_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.add(
        egui::Button::new(
            egui::RichText::new(label)
                .color(egui::Color32::WHITE)
                .strong(),
        )
        .fill(egui::Color32::from_rgb(36, 96, 110))
        .min_size(egui::vec2(160.0, 38.0)),
    )
}

/// Returns true if the delete button was clicked.
fn result_card(ui: &mut egui::Ui, title: &str, content: &str, hint: &str) {
    card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(title).strong());
            if ui.small_button("Copier").clicked() {
                ui.ctx().copy_text(content.to_string());
            }
        });
        ui.add_space(4.0);
        let mut text = content.to_string();
        ui.add(
            egui::TextEdit::multiline(&mut text)
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .interactive(false)
                .font(egui::TextStyle::Monospace),
        );
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(hint)
                .color(egui::Color32::GRAY)
                .size(12.0),
        );
    });
}

fn account_card(
    ui: &mut egui::Ui,
    account: &Account,
    address: Option<&str>,
    show_advanced: bool,
    show_delete: bool,
) -> bool {
    let mut delete_clicked = false;
    egui::Frame::new()
        .fill(egui::Color32::from_rgb(22, 25, 36))
        .stroke(egui::Stroke::new(1.0, egui::Color32::from_rgb(44, 50, 70)))
        .corner_radius(8)
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(account.asset.as_str())
                        .color(account.asset.color())
                        .strong()
                        .size(14.0),
                );
                ui.label(egui::RichText::new(&account.label).color(egui::Color32::LIGHT_GRAY));
                if show_delete {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .small_button(
                                egui::RichText::new("×")
                                    .color(egui::Color32::from_rgb(180, 80, 80)),
                            )
                            .clicked()
                        {
                            delete_clicked = true;
                        }
                    });
                }
            });

            if let Some(addr) = address {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(addr)
                                .monospace()
                                .size(11.0)
                                .color(egui::Color32::from_rgb(160, 200, 180)),
                        )
                        .truncate(),
                    );
                    if ui.small_button("Copier").clicked() {
                        ui.ctx().copy_text(addr.to_string());
                    }
                });
            } else {
                ui.label(
                    egui::RichText::new("adresse non derivable (SOL/XMR bientot)")
                        .color(egui::Color32::DARK_GRAY)
                        .size(11.0),
                );
            }

            if show_advanced {
                ui.add_space(2.0);
                ui.label(
                    egui::RichText::new(&account.derivation_path)
                        .monospace()
                        .size(10.0)
                        .color(egui::Color32::DARK_GRAY),
                );
            }
        });
    delete_clicked
}

// ── Account helpers ───────────────────────────────────────────────────────────

fn next_account_label(vault: &VaultPlaintext, asset: Asset) -> String {
    let count = vault.accounts.iter().filter(|a| a.asset == asset).count() + 1;
    format!("{} compte {}", asset.as_str(), count)
}

fn next_account_path(vault: &VaultPlaintext, asset: Asset) -> String {
    let index = vault.accounts.iter().filter(|a| a.asset == asset).count();
    derive_path(asset, index)
}

fn derive_path(asset: Asset, index: usize) -> String {
    match asset {
        Asset::Btc => format!("m/84'/0'/{}'/0/0", index),
        Asset::Eth => format!("m/44'/60'/{}'/0/0", index),
        Asset::Sol => format!("m/44'/501'/{}'/0'", index),
        Asset::Xmr => format!("monero-seed-account-{}", index),
        Asset::Railgun => format!("railgun-evm-wallet-{}", index),
    }
}

// ── Address derivation ────────────────────────────────────────────────────────

fn compute_addresses(vault: &VaultPlaintext) -> Vec<Option<String>> {
    vault
        .accounts
        .iter()
        .map(|account| match account.asset {
            Asset::Btc => derive_btc_address(&vault.seed_phrase, &account.derivation_path),
            Asset::Eth | Asset::Railgun => {
                derive_eth_address(&vault.seed_phrase, &account.derivation_path)
            }
            Asset::Sol => derive_sol_address(&vault.seed_phrase, &account.derivation_path),
            Asset::Xmr => None,
        })
        .collect()
}

fn derive_btc_address(seed_phrase: &str, path_str: &str) -> Option<String> {
    let mnemonic = Mnemonic::parse(seed_phrase).ok()?;
    let seed = mnemonic.to_seed("");
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let xpriv = Xpriv::new_master(Network::Bitcoin, &seed).ok()?;
    let path: DerivationPath = path_str.parse().ok()?;
    let child = xpriv.derive_priv(&secp, &path).ok()?;
    let pubkey = child.private_key.public_key(&secp);
    let compressed = CompressedPublicKey(pubkey);
    let address = Address::p2wpkh(&compressed, Network::Bitcoin);
    Some(address.to_string())
}

fn derive_eth_address(seed_phrase: &str, path_str: &str) -> Option<String> {
    let mnemonic = Mnemonic::parse(seed_phrase).ok()?;
    let seed = mnemonic.to_seed("");
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let xpriv = Xpriv::new_master(Network::Bitcoin, &seed).ok()?;
    let path: DerivationPath = path_str.parse().ok()?;
    let child = xpriv.derive_priv(&secp, &path).ok()?;
    let pubkey = child.private_key.public_key(&secp);
    let uncompressed = pubkey.serialize_uncompressed();
    let hash = Keccak256::digest(&uncompressed[1..]);
    let hex = hex_encode(&hash[12..]);
    Some(eth_checksum_address(&hex))
}

// EIP-55 mixed-case checksum address.
fn eth_checksum_address(hex40: &str) -> String {
    let lower = hex40.to_lowercase();
    let hash = Keccak256::digest(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, c) in lower.chars().enumerate() {
        if c.is_ascii_alphabetic() {
            let nibble = if i % 2 == 0 {
                hash[i / 2] >> 4
            } else {
                hash[i / 2] & 0xf
            };
            if nibble >= 8 {
                out.push(c.to_ascii_uppercase());
            } else {
                out.push(c);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn derive_sol_address(seed_phrase: &str, path_str: &str) -> Option<String> {
    let mnemonic = Mnemonic::parse(seed_phrase).ok()?;
    let seed = mnemonic.to_seed("");
    let key = slip010_derive_ed25519(&seed, path_str).ok()?;
    let signing_key = SigningKey::from_bytes(&key);
    Some(bs58::encode(signing_key.verifying_key().as_bytes()).into_string())
}

// ── BTC PSBT signing ─────────────────────────────────────────────────────────

fn sign_btc_psbt(seed_phrase: &str, path_str: &str, psbt_b64: &str) -> Result<String> {
    let psbt_bytes = B64
        .decode(psbt_b64.trim())
        .context("PSBT base64 invalide")?;
    let mut psbt = Psbt::deserialize(&psbt_bytes).context("PSBT invalide")?;

    let mnemonic = Mnemonic::parse(seed_phrase).map_err(|e| anyhow!("seed invalide: {e}"))?;
    let seed = mnemonic.to_seed("");
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let xpriv = Xpriv::new_master(Network::Bitcoin, &seed).context("derivation master key")?;
    let path: DerivationPath = path_str.parse().context("chemin invalide")?;
    let child = xpriv
        .derive_priv(&secp, &path)
        .context("derivation child key")?;
    let privkey = child.to_priv();
    let pubkey = BtcPublicKey::from_private_key(&secp, &privkey);

    let tx = psbt.unsigned_tx.clone();
    let mut sighash_cache = SighashCache::new(&tx);
    let mut signed = 0usize;

    for (i, input) in psbt.inputs.iter_mut().enumerate() {
        if let Some(utxo) = &input.witness_utxo.clone()
            && utxo.script_pubkey.is_p2wpkh()
        {
            let sighash = sighash_cache
                .p2wpkh_signature_hash(i, &utxo.script_pubkey, utxo.value, EcdsaSighashType::All)
                .context("calcul sighash P2WPKH")?;
            let msg = bitcoin::secp256k1::Message::from_digest_slice(sighash.as_ref())
                .context("sighash invalide")?;
            let sig = secp.sign_ecdsa(&msg, &privkey.inner);
            let ecdsa_sig = btc_ecdsa::Signature {
                signature: sig,
                sighash_type: EcdsaSighashType::All,
            };
            input.partial_sigs.insert(pubkey, ecdsa_sig);
            signed += 1;
        }
    }

    if signed == 0 {
        bail!(
            "Aucun input P2WPKH correspondant a ce compte trouve dans le PSBT. Verifiez que le PSBT vient bien d'un wallet watch-only configure avec votre xpub BIP84."
        );
    }

    Ok(B64.encode(psbt.serialize()))
}

// ── SOL transaction signing ───────────────────────────────────────────────────

fn slip010_derive_ed25519(seed: &[u8], path_str: &str) -> Result<[u8; 32]> {
    type HmacSha512 = Hmac<Sha512>;
    let mut mac = <HmacSha512 as KeyInit>::new_from_slice(b"ed25519 seed")
        .map_err(|_| anyhow!("hmac init error"))?;
    mac.update(seed);
    let result = mac.finalize().into_bytes();
    let mut key = [0u8; 32];
    let mut chain_code = [0u8; 32];
    key.copy_from_slice(&result[..32]);
    chain_code.copy_from_slice(&result[32..]);

    let path: DerivationPath = path_str.parse().context("chemin invalide")?;
    for child_num in &path {
        let raw = u32::from(*child_num);
        let hardened = match child_num {
            ChildNumber::Hardened { .. } => raw,
            ChildNumber::Normal { .. } => raw | 0x80000000,
        };
        let mut mac = <HmacSha512 as KeyInit>::new_from_slice(&chain_code)
            .map_err(|_| anyhow!("hmac init error"))?;
        mac.update(&[0x00]);
        mac.update(&key);
        mac.update(&hardened.to_be_bytes());
        let result = mac.finalize().into_bytes();
        key.copy_from_slice(&result[..32]);
        chain_code.copy_from_slice(&result[32..]);
    }
    Ok(key)
}

fn sign_sol_transfer(
    seed_phrase: &str,
    path_str: &str,
    recipient_b58: &str,
    lamports: u64,
    blockhash_b58: &str,
) -> Result<String> {
    use ed25519_dalek::Signer;

    let mnemonic = Mnemonic::parse(seed_phrase).map_err(|e| anyhow!("seed invalide: {e}"))?;
    let seed = mnemonic.to_seed("");
    let key = slip010_derive_ed25519(&seed, path_str)?;
    let signing_key = SigningKey::from_bytes(&key);
    let sender: [u8; 32] = signing_key.verifying_key().to_bytes();

    let rec_bytes = bs58::decode(recipient_b58)
        .into_vec()
        .map_err(|e| anyhow!("adresse SOL invalide: {e}"))?;
    if rec_bytes.len() != 32 {
        bail!("adresse SOL doit faire 32 octets");
    }
    let mut recipient = [0u8; 32];
    recipient.copy_from_slice(&rec_bytes);

    let bh_bytes = bs58::decode(blockhash_b58)
        .into_vec()
        .map_err(|e| anyhow!("blockhash invalide: {e}"))?;
    if bh_bytes.len() != 32 {
        bail!("blockhash doit faire 32 octets");
    }
    let mut blockhash = [0u8; 32];
    blockhash.copy_from_slice(&bh_bytes);

    let message = sol_build_message(&sender, &recipient, &blockhash, lamports);
    let sig = signing_key.sign(&message);

    let mut tx = Vec::new();
    tx.extend(compact_u16(1));
    tx.extend_from_slice(&sig.to_bytes());
    tx.extend_from_slice(&message);

    Ok(B64.encode(&tx))
}

fn sol_build_message(
    sender: &[u8; 32],
    recipient: &[u8; 32],
    blockhash: &[u8; 32],
    lamports: u64,
) -> Vec<u8> {
    let system_program = [0u8; 32];
    let mut msg = Vec::new();
    msg.extend_from_slice(&[1u8, 0u8, 1u8]); // header
    msg.extend(compact_u16(3)); // 3 account keys
    msg.extend_from_slice(sender);
    msg.extend_from_slice(recipient);
    msg.extend_from_slice(&system_program);
    msg.extend_from_slice(blockhash);
    msg.extend(compact_u16(1)); // 1 instruction
    msg.push(2); // program_id_index = system program
    msg.extend(compact_u16(2)); // 2 accounts
    msg.push(0); // sender index
    msg.push(1); // recipient index
    // SystemInstruction::Transfer { lamports }
    let mut data = Vec::new();
    data.extend_from_slice(&2u32.to_le_bytes());
    data.extend_from_slice(&lamports.to_le_bytes());
    msg.extend(compact_u16(data.len() as u16));
    msg.extend(data);
    msg
}

fn compact_u16(val: u16) -> Vec<u8> {
    let mut out = Vec::new();
    let mut v = val;
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
    out
}

// ── ETH transaction signing ───────────────────────────────────────────────────

struct EthTx<'a> {
    nonce: u64,
    gas_price_wei: u64,
    gas_limit: u64,
    to: &'a str,
    value_wei: u64,
    chain_id: u64,
}

fn sign_eth_tx(seed_phrase: &str, path_str: &str, tx: EthTx<'_>) -> Result<String> {
    let to_hex = tx.to.trim_start_matches("0x");
    if to_hex.len() != 40 {
        bail!("adresse destinataire invalide (doit faire 40 caracteres hex)");
    }
    let to_bytes = hex_decode(to_hex).context("adresse destinataire invalide")?;

    let mnemonic = Mnemonic::parse(seed_phrase).map_err(|e| anyhow!("seed invalide: {e}"))?;
    let seed = mnemonic.to_seed("");
    let secp = secp256k1::Secp256k1::signing_only();
    let bitcoin_secp = bitcoin::secp256k1::Secp256k1::new();
    let xpriv = Xpriv::new_master(Network::Bitcoin, &seed).context("derivation master key")?;
    let path: DerivationPath = path_str.parse().context("chemin de derivation invalide")?;
    let child = xpriv
        .derive_priv(&bitcoin_secp, &path)
        .context("derivation child key")?;

    let secret_key = secp256k1::SecretKey::from_slice(child.private_key.as_ref())
        .context("cle privee invalide")?;

    // EIP-155 signing hash
    let unsigned = rlp_list(&[
        rlp_uint(tx.nonce),
        rlp_uint(tx.gas_price_wei),
        rlp_uint(tx.gas_limit),
        rlp_bytes(&to_bytes),
        rlp_uint(tx.value_wei),
        rlp_bytes(&[]), // data
        rlp_uint(tx.chain_id),
        rlp_bytes(&[]),
        rlp_bytes(&[]),
    ]);
    let hash = Keccak256::digest(&unsigned);
    let msg = secp256k1::Message::from_digest_slice(hash.as_ref()).context("hash invalide")?;
    let recoverable = secp.sign_ecdsa_recoverable(&msg, &secret_key);
    let (rec_id, sig_bytes) = recoverable.serialize_compact();
    let v = tx.chain_id * 2 + 35 + rec_id.to_i32() as u64;

    let signed = rlp_list(&[
        rlp_uint(tx.nonce),
        rlp_uint(tx.gas_price_wei),
        rlp_uint(tx.gas_limit),
        rlp_bytes(&to_bytes),
        rlp_uint(tx.value_wei),
        rlp_bytes(&[]),
        rlp_uint(v),
        rlp_bytes(&sig_bytes[..32]),
        rlp_bytes(&sig_bytes[32..]),
    ]);
    Ok(format!("0x{}", hex_encode(&signed)))
}

fn rlp_uint(n: u64) -> Vec<u8> {
    if n == 0 {
        rlp_bytes(&[])
    } else {
        let bytes = n.to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        rlp_bytes(&bytes[start..])
    }
}

fn rlp_bytes(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() == 1 && bytes[0] < 0x80 {
        bytes.to_vec()
    } else if bytes.len() <= 55 {
        let mut out = vec![0x80u8 + bytes.len() as u8];
        out.extend_from_slice(bytes);
        out
    } else {
        let len_bytes = minimal_be_bytes(bytes.len() as u64);
        let mut out = vec![0xb7u8 + len_bytes.len() as u8];
        out.extend_from_slice(&len_bytes);
        out.extend_from_slice(bytes);
        out
    }
}

fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload: Vec<u8> = items.iter().flatten().copied().collect();
    if payload.len() <= 55 {
        let mut out = vec![0xc0u8 + payload.len() as u8];
        out.extend(payload);
        out
    } else {
        let len_bytes = minimal_be_bytes(payload.len() as u64);
        let mut out = vec![0xf7u8 + len_bytes.len() as u8];
        out.extend_from_slice(&len_bytes);
        out.extend(payload);
        out
    }
}

fn minimal_be_bytes(n: u64) -> Vec<u8> {
    let bytes = n.to_be_bytes();
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    bytes[start..].to_vec()
}

// ── USB helpers ───────────────────────────────────────────────────────────────

fn usb_vault_path(usb_root: &Path) -> PathBuf {
    usb_root.join(USB_DATA_DIR).join("vault.json")
}

// ── Platform-specific USB detection ─────────────────────────────────────────

#[cfg(target_os = "macos")]
fn usb_mounts() -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir("/Volumes") else {
        return Vec::new();
    };
    entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n != "Macintosh HD")
                .unwrap_or(false)
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn usb_mounts() -> Vec<PathBuf> {
    let mut mounts = Vec::new();
    let user = std::env::var("USER").unwrap_or_default();
    for base in [
        format!("/media/{user}"),
        format!("/run/media/{user}"),
        "/mnt".to_string(),
    ] {
        if let Ok(entries) = fs::read_dir(&base) {
            mounts.extend(
                entries
                    .filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|p| p.is_dir())
                    .filter(|p| {
                        p.read_dir()
                            .map(|mut d| d.next().is_some())
                            .unwrap_or(false)
                    }),
            );
        }
    }
    mounts
}

#[cfg(target_os = "windows")]
fn usb_mounts() -> Vec<PathBuf> {
    (b'D'..=b'Z')
        .map(|c| PathBuf::from(format!("{}:\\", c as char)))
        .filter(|p| p.exists())
        .collect()
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn usb_mounts() -> Vec<PathBuf> {
    Vec::new()
}

// ── Detect if running from USB ───────────────────────────────────────────────

#[cfg(target_os = "macos")]
fn usb_volume_root_for_current_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let mut c = exe.components();
    let first = c.next()?;
    let second = c.next()?;
    let third = c.next()?;
    if first.as_os_str() == "/" && second.as_os_str() == "Volumes" {
        Some(
            PathBuf::from("/")
                .join(second.as_os_str())
                .join(third.as_os_str()),
        )
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn usb_volume_root_for_current_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let s = exe.to_str()?;
    let user = std::env::var("USER").unwrap_or_default();
    for prefix in [
        format!("/media/{user}/"),
        format!("/run/media/{user}/"),
        "/mnt/".to_string(),
    ] {
        if let Some(rest) = s.strip_prefix(prefix.as_str()) {
            let mount_name = rest.split('/').next()?;
            return Some(PathBuf::from(format!("{prefix}{mount_name}")));
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn usb_volume_root_for_current_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let s = exe.to_str()?;
    if s.len() >= 2 {
        let drive = &s[..2];
        if drive.to_ascii_uppercase() != "C:" {
            return Some(PathBuf::from(format!("{}\\", drive)));
        }
    }
    None
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn usb_volume_root_for_current_exe() -> Option<PathBuf> {
    None
}

// ── Install on USB ───────────────────────────────────────────────────────────

fn install_wallet_app_on_usb(usb_root: &Path) -> Result<()> {
    let current_exe = std::env::current_exe().context("failed to locate current executable")?;

    #[cfg(target_os = "macos")]
    {
        let app_dir = usb_root.join(USB_APP_NAME);
        let macos_dir = app_dir.join("Contents").join("MacOS");
        let resources_dir = app_dir.join("Contents").join("Resources");
        let binary_path = macos_dir.join("usb-crypto-wallet");
        fs::create_dir_all(&macos_dir)
            .with_context(|| format!("failed to create {}", macos_dir.display()))?;
        fs::create_dir_all(&resources_dir)
            .with_context(|| format!("failed to create {}", resources_dir.display()))?;
        fs::copy(&current_exe, &binary_path)
            .with_context(|| format!("failed to copy app to {}", binary_path.display()))?;
        #[cfg(unix)]
        {
            let mut perms = fs::metadata(&binary_path)?.permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&binary_path, perms)?;
        }
        fs::write(app_dir.join("Contents").join("Info.plist"), info_plist())?;
    }

    #[cfg(not(target_os = "macos"))]
    {
        let binary_path = usb_root.join(USB_BIN_NAME);
        fs::copy(&current_exe, &binary_path)
            .with_context(|| format!("failed to copy app to {}", binary_path.display()))?;
        #[cfg(unix)]
        {
            let mut perms = fs::metadata(&binary_path)?.permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&binary_path, perms)?;
        }
    }

    Ok(())
}

#[cfg(target_os = "macos")]
fn info_plist() -> &'static str {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>usb-crypto-wallet</string>
    <key>CFBundleIdentifier</key>
    <string>local.usb-crypto-wallet</string>
    <key>CFBundleName</key>
    <string>USB Crypto Wallet</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleVersion</key>
    <string>0.2.0</string>
</dict>
</plist>
"#
}

// ── CLI vault commands ────────────────────────────────────────────────────────

fn init_vault(path: &Path, name: String) -> Result<()> {
    if path.exists() {
        bail!("vault already exists at {}", path.display());
    }
    let passphrase = read_new_passphrase()?;
    create_vault_with_passphrase(path, name, passphrase)?;
    println!("created encrypted vault at {}", path.display());
    println!("write down the seed using `reveal-seed` only from a trusted offline machine");
    Ok(())
}

fn create_vault_with_passphrase(
    path: &Path,
    name: String,
    passphrase: String,
) -> Result<VaultPlaintext> {
    let mnemonic = Mnemonic::generate_in(Language::English, 24)?;
    create_vault_from_seed(path, name, mnemonic.to_string(), passphrase)
}

fn create_vault_from_seed(
    path: &Path,
    name: String,
    seed_phrase: String,
    passphrase: String,
) -> Result<VaultPlaintext> {
    if path.exists() {
        bail!("vault already exists at {}", path.display());
    }
    Mnemonic::parse(&seed_phrase).map_err(|e| anyhow!("seed invalide : {e}"))?;
    let plaintext = VaultPlaintext {
        name,
        seed_phrase,
        accounts: vec![
            Account {
                asset: Asset::Btc,
                label: "Bitcoin main account".to_string(),
                derivation_path: derive_path(Asset::Btc, 0),
            },
            Account {
                asset: Asset::Eth,
                label: "Ethereum main account".to_string(),
                derivation_path: derive_path(Asset::Eth, 0),
            },
            Account {
                asset: Asset::Sol,
                label: "Solana main account".to_string(),
                derivation_path: derive_path(Asset::Sol, 0),
            },
        ],
        created_at_unix: unix_now()?,
        accounts_locked: false,
    };
    write_vault(path, &plaintext, passphrase)?;
    Ok(plaintext)
}

fn status(path: &Path) -> Result<()> {
    if !path.exists() {
        println!("vault: {}", path.display());
        println!("status: not initialized");
        println!("next: run `usb-crypto-wallet init` to create the encrypted vault");
        return Ok(());
    }
    let vault = read_vault_file(path)?;
    println!("vault: {}", path.display());
    println!("version: {}", vault.version);
    println!("kdf: {}", vault.kdf);
    println!("encrypted: yes");
    Ok(())
}

fn add_account(
    path: &Path,
    asset: Asset,
    label: String,
    derivation_path: Option<String>,
) -> Result<()> {
    ensure_vault_exists(path)?;
    let passphrase = read_passphrase()?;
    let mut plaintext = decrypt_vault(path, &passphrase)?;
    let deriv_path = derivation_path.unwrap_or_else(|| next_account_path(&plaintext, asset));
    plaintext.accounts.push(Account {
        asset,
        label,
        derivation_path: deriv_path,
    });
    write_vault(path, &plaintext, passphrase)?;
    println!("account added");
    Ok(())
}

fn list_accounts(path: &Path) -> Result<()> {
    ensure_vault_exists(path)?;
    let passphrase = read_passphrase()?;
    let plaintext = decrypt_vault(path, &passphrase)?;
    println!("{}", plaintext.name);
    for account in plaintext.accounts {
        println!(
            "- {:?}: {} ({})",
            account.asset, account.label, account.derivation_path
        );
    }
    Ok(())
}

fn reveal_seed(path: &Path) -> Result<()> {
    ensure_vault_exists(path)?;
    let passphrase = read_passphrase()?;
    let plaintext = decrypt_vault(path, &passphrase)?;
    println!("{}", plaintext.seed_phrase);
    Ok(())
}

// ── Vault crypto ──────────────────────────────────────────────────────────────

fn write_vault(path: &Path, plaintext: &VaultPlaintext, mut passphrase: String) -> Result<()> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let mut key_bytes = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), &salt, &mut key_bytes)
        .map_err(|err| anyhow!("failed to derive vault key: {err}"))?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
    let mut plaintext_json = serde_json::to_vec(plaintext)?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext_json.as_ref())
        .map_err(|_| anyhow!("failed to encrypt vault"))?;

    key_bytes.zeroize();
    plaintext_json.zeroize();
    passphrase.zeroize();

    let vault = VaultFile {
        version: VAULT_VERSION,
        kdf: KDF_MEMO.to_string(),
        salt_hex: hex_encode(&salt),
        nonce_hex: hex_encode(&nonce),
        ciphertext_hex: hex_encode(&ciphertext),
    };

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    fs::write(path, serde_json::to_vec_pretty(&vault)?)
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

fn decrypt_vault(path: &Path, passphrase: &str) -> Result<VaultPlaintext> {
    let vault = read_vault_file(path)?;
    if vault.version != VAULT_VERSION {
        bail!("unsupported vault version {}", vault.version);
    }
    let salt = hex_decode(&vault.salt_hex)?;
    let nonce = hex_decode(&vault.nonce_hex)?;
    let ciphertext = hex_decode(&vault.ciphertext_hex)?;
    if nonce.len() != 12 {
        bail!("invalid nonce length");
    }

    let mut key_bytes = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), &salt, &mut key_bytes)
        .map_err(|err| anyhow!("failed to derive vault key: {err}"))?;

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
    let plaintext_json = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
        .map_err(|_| anyhow!("mot de passe incorrect ou coffre corrompu"))?;
    key_bytes.zeroize();

    serde_json::from_slice(&plaintext_json).context("failed to parse decrypted vault")
}

fn read_vault_file(path: &Path) -> Result<VaultFile> {
    let bytes = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    serde_json::from_slice(&bytes).context("failed to parse vault file")
}

fn ensure_vault_exists(path: &Path) -> Result<()> {
    if !path.exists() {
        bail!(
            "vault not found at {}. Run `usb-crypto-wallet init` first.",
            path.display()
        );
    }
    Ok(())
}

// ── Utils ─────────────────────────────────────────────────────────────────────

fn read_new_passphrase() -> Result<String> {
    let passphrase = prompt_password("New passphrase: ")?;
    let confirmation = prompt_password("Confirm passphrase: ")?;
    if passphrase != confirmation {
        bail!("passphrases do not match");
    }
    if passphrase.len() < 12 {
        bail!("passphrase must be at least 12 characters");
    }
    Ok(passphrase)
}

fn read_passphrase() -> Result<String> {
    prompt_password("Passphrase: ").context("failed to read passphrase")
}

fn unix_now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(input: &str) -> Result<Vec<u8>> {
    if !input.len().is_multiple_of(2) {
        bail!("invalid hex length");
    }
    let mut out = Vec::with_capacity(input.len() / 2);
    for chunk in input.as_bytes().chunks_exact(2) {
        let high = hex_value(chunk[0])?;
        let low = hex_value(chunk[1])?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

fn hex_value(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => bail!("invalid hex character"),
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip() {
        let bytes = [0x00, 0x12, 0xab, 0xff];
        let encoded = hex_encode(&bytes);
        assert_eq!(encoded, "0012abff");
        assert_eq!(hex_decode(&encoded).unwrap(), bytes);
    }

    #[test]
    fn vault_encrypt_decrypt_roundtrip() {
        let mut nonce = [0u8; 8];
        OsRng.fill_bytes(&mut nonce);
        let path =
            std::env::temp_dir().join(format!("usb-wallet-test-{}.json", hex_encode(&nonce)));
        let plaintext = VaultPlaintext {
            name: "test vault".to_string(),
            seed_phrase: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".to_string(),
            accounts: vec![Account {
                asset: Asset::Eth,
                label: "eth".to_string(),
                derivation_path: "m/44'/60'/0'/0/0".to_string(),
            }],
            created_at_unix: 1,
            accounts_locked: false,
        };
        write_vault(&path, &plaintext, "test passphrase 123".to_string()).unwrap();
        let decrypted = decrypt_vault(&path, "test passphrase 123").unwrap();
        fs::remove_file(&path).ok();
        assert_eq!(decrypted.name, "test vault");
        assert_eq!(decrypted.accounts.len(), 1);
        assert_eq!(decrypted.accounts[0].label, "eth");
        assert_eq!(decrypted.seed_phrase, plaintext.seed_phrase);
    }

    #[test]
    fn eth_address_from_known_seed() {
        // Known test vector: "abandon" x11 + "about" mnemonic, path m/44'/60'/0'/0/0
        // Expected ETH address: 0x9858EfFD232B4033E47d90003D41EC34EcaedA94
        let seed = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let addr = derive_eth_address(seed, "m/44'/60'/0'/0/0").unwrap();
        assert_eq!(
            addr.to_lowercase(),
            "0x9858effd232b4033e47d90003d41ec34ecaeda94"
        );
    }

    #[test]
    fn slip010_master_key_test_vector() {
        // Official SLIP-0010 test vector 1 for ed25519 (raw seed, not mnemonic)
        // Seed: 000102030405060708090a0b0c0d0e0f
        // Expected master private key: 2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7
        // Source: https://github.com/satoshilabs/slips/blob/master/slip-0010.md
        use hmac::{Hmac, Mac};
        use sha2::Sha512;
        type HmacSha512 = Hmac<Sha512>;

        let seed = hex_decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let mut mac = <HmacSha512 as KeyInit>::new_from_slice(b"ed25519 seed").unwrap();
        mac.update(&seed);
        let result = mac.finalize().into_bytes();
        let master_key = hex_encode(&result[..32]);
        assert_eq!(
            master_key,
            "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7"
        );
    }

    #[test]
    fn sol_address_derivation_runs() {
        // Smoke test: derivation completes without error and produces a valid base58 address
        // To verify the exact address, import the seed into Phantom with path m/44'/501'/0'/0'
        let seed = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let addr = derive_sol_address(seed, "m/44'/501'/0'/0'").unwrap();
        assert!(
            addr.len() >= 32 && addr.len() <= 44,
            "SOL address should be 32-44 chars base58"
        );
    }

    #[test]
    fn eth_checksum_eip55() {
        // EIP-55 test vector
        let checksummed = eth_checksum_address("5aaeb6053f3e94c9b9a09f33669435e7ef1beaed");
        assert_eq!(checksummed, "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
    }

    #[test]
    fn rlp_uint_zero() {
        assert_eq!(rlp_uint(0), vec![0x80]);
    }

    #[test]
    fn rlp_uint_small() {
        assert_eq!(rlp_uint(1), vec![0x01]);
        assert_eq!(rlp_uint(127), vec![0x7f]);
        assert_eq!(rlp_uint(128), vec![0x81, 0x80]);
    }
}
