#!/bin/sh
# kube-passkey one-line installer (macOS / Linux):
#   curl -fsSL https://github.com/frane/kube-tools/releases/latest/download/install.sh | sh
# Downloads the right prebuilt binary and runs it. Nothing is installed system-wide.
set -e
REPO="frane/kube-tools"
OS="$(uname -s)"
ARCH="$(uname -m)"
case "$OS" in
  Darwin)
    case "$ARCH" in
      arm64) ASSET="kube-passkey-macos-arm64" ;;
      *)     ASSET="kube-passkey-macos-x64" ;;
    esac ;;
  Linux) ASSET="kube-passkey-linux-x64" ;;
  *) echo "Unsupported OS: $OS — download a binary from https://github.com/$REPO/releases"; exit 1 ;;
esac
URL="https://github.com/$REPO/releases/latest/download/$ASSET"
DEST="${TMPDIR:-/tmp}/kube-passkey"
echo "Downloading $ASSET ..."
curl -fsSL "$URL" -o "$DEST"
chmod +x "$DEST"
echo "Starting kube-passkey — open http://localhost:7337 when it's up."
exec "$DEST" "$@"
