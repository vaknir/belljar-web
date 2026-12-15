#!/bin/bash
# Runs only in the protected Apple signing job on a disposable macOS runner.
set -euo pipefail
umask 077
dir=$(mktemp -d)
keychain="$dir/belljar.keychain-db"
trap 'security delete-keychain "$keychain" >/dev/null 2>&1 || true; rm -rf "$dir"' EXIT
password=$(openssl rand -hex 32)
printf '%s' "$INSTALLER_P12" | base64 -D > "$dir/installer.p12"
printf '%s' "$APPLE_KEY" | base64 -D > "$dir/auth.p8"
security create-keychain -p "$password" "$keychain"
security unlock-keychain -p "$password" "$keychain"
security import "$dir/installer.p12" -k "$keychain" -P "$P12_PASSWORD" -T /usr/bin/pkgbuild -T /usr/bin/productsign
security set-key-partition-list -S apple-tool:,apple: -s -k "$password" "$keychain" >/dev/null
# Use productsign with the ephemeral keychain rather than changing the user's keychain list.
file=$(basename unsigned/*.pkg)
mkdir signed
productsign --sign "$SIGN_IDENTITY" --keychain "$keychain" "unsigned/$file" "signed/$file"
pkgutil --check-signature "signed/$file"
xcrun notarytool submit "signed/$file" --key "$dir/auth.p8" --key-id "$APPLE_KEY_ID" --issuer "$APPLE_ISSUER" --wait
xcrun stapler staple "signed/$file"
xcrun stapler validate "signed/$file"
spctl --assess --type install --verbose "signed/$file"
