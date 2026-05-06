#!/usr/bin/env bash
set -euo pipefail

DIST="$(cd "$(dirname "$0")/.." && pwd)/dist"
mkdir -p "$DIST"

# ── Dépendances ──────────────────────────────────────────────────────────────

need() {
    command -v "$1" &>/dev/null || { echo "❌ '$1' manquant — $2"; exit 1; }
}

need cargo  "installez Rust depuis https://rustup.rs"
need zig    "brew install zig"

if ! cargo zigbuild --version &>/dev/null 2>&1; then
    echo "→ Installation de cargo-zigbuild..."
    cargo install cargo-zigbuild
fi

# ── Targets Rust ─────────────────────────────────────────────────────────────

TARGETS=(
    "aarch64-apple-darwin"
    "x86_64-apple-darwin"
    "x86_64-unknown-linux-gnu"
    "x86_64-pc-windows-gnu"
)

for target in "${TARGETS[@]}"; do
    rustup target add "$target" 2>/dev/null || true
done

# ── Build ────────────────────────────────────────────────────────────────────

build() {
    local target="$1"
    local label="$2"
    local out="$3"

    echo ""
    echo "▶ Build $label ($target)..."
    cargo zigbuild --release --target "$target" 2>&1 | tail -3

    local src="target/$target/release/$out"
    local dst="$DIST/$label"
    mkdir -p "$dst"
    cp "$src" "$dst/"
    echo "  ✓ → dist/$label/$out"
}

cd "$(dirname "$0")/.."

build "aarch64-apple-darwin"       "macos-arm64"   "usb-crypto-wallet"
build "x86_64-apple-darwin"        "macos-x64"     "usb-crypto-wallet"
build "x86_64-unknown-linux-gnu"   "linux-x64"     "usb-crypto-wallet"
build "x86_64-pc-windows-gnu"      "windows-x64"   "usb-crypto-wallet.exe"

# ── macOS : créer un .app universel (Universal Binary) ───────────────────────

echo ""
echo "▶ Universal Binary macOS (lipo)..."
APP="$DIST/macos-universal/USB Crypto Wallet.app/Contents/MacOS"
mkdir -p "$APP"
lipo -create \
    "$DIST/macos-arm64/usb-crypto-wallet" \
    "$DIST/macos-x64/usb-crypto-wallet" \
    -output "$APP/usb-crypto-wallet"
chmod +x "$APP/usb-crypto-wallet"

PLIST="$DIST/macos-universal/USB Crypto Wallet.app/Contents"
cat > "$PLIST/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>   <string>usb-crypto-wallet</string>
    <key>CFBundleIdentifier</key>   <string>local.usb-crypto-wallet</string>
    <key>CFBundleName</key>         <string>USB Crypto Wallet</string>
    <key>CFBundlePackageType</key>  <string>APPL</string>
    <key>CFBundleVersion</key>      <string>0.2.0</string>
</dict>
</plist>
PLIST

echo "  ✓ → dist/macos-universal/USB Crypto Wallet.app"

# ── Résumé ───────────────────────────────────────────────────────────────────

echo ""
echo "═══════════════════════════════════════"
echo "  Binaires dans dist/ :"
echo "═══════════════════════════════════════"
find "$DIST" -type f | sort | while read -r f; do
    size=$(du -sh "$f" | cut -f1)
    echo "  $size  ${f#$DIST/}"
done
echo ""
echo "Pour mettre à jour la clé USB :"
echo "  macOS : cp dist/macos-universal/USB\\ Crypto\\ Wallet.app/.../usb-crypto-wallet /Volumes/VOTRE_CLE/..."
echo "  Linux : cp dist/linux-x64/usb-crypto-wallet /media/\$USER/VOTRE_CLE/"
echo "  Win   : xcopy dist\\windows-x64\\usb-crypto-wallet.exe E:\\"
