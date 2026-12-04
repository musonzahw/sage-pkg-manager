#!/usr/bin/env sh
set -eu

REPO="${SAGE_REPO:-musonzahw/sage}"
VERSION="${SAGE_VERSION:-latest}"
INSTALL_DIR="${SAGE_INSTALL_DIR:-$HOME/.sage/bin}"
FROM_SOURCE="${SAGE_FROM_SOURCE:-0}"

for arg in "$@"; do
  case "$arg" in
    --from-source) FROM_SOURCE="1" ;;
    -h|--help)
      echo "Usage: install.sh [--from-source]"
      echo "Env: SAGE_REPO, SAGE_VERSION, SAGE_INSTALL_DIR, SAGE_FROM_SOURCE=1"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Linux) OS_PART="linux" ;;
  Darwin) OS_PART="darwin" ;;
  *)
    echo "Unsupported OS: $OS (use install.ps1 on Windows)" >&2
    exit 1
    ;;
esac

case "$ARCH" in
  x86_64|amd64) ARCH_PART="x86_64" ;;
  arm64|aarch64) ARCH_PART="aarch64" ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

ARCHIVE="sage-${OS_PART}-${ARCH_PART}.tar.gz"
if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || pwd)"

install_from_source() {
  if ! command -v cargo >/dev/null 2>&1; then
    echo "Prebuilt binary unavailable and Cargo is not installed." >&2
    echo "Install Rust (https://rustup.rs) or publish a release tag on github.com/${REPO}, then re-run." >&2
    exit 1
  fi

  manifest_path=""
  if [ -f "./backend/sage-rust/Cargo.toml" ]; then
    manifest_path="./backend/sage-rust/Cargo.toml"
  elif [ -f "${SCRIPT_DIR}/../backend/sage-rust/Cargo.toml" ]; then
    manifest_path="${SCRIPT_DIR}/../backend/sage-rust/Cargo.toml"
  else
    if ! command -v git >/dev/null 2>&1; then
      echo "git is required to clone ${REPO} for source installation." >&2
      exit 1
    fi
    echo "Cloning https://github.com/${REPO}.git to build Sage from source..."
    git clone --depth 1 "https://github.com/${REPO}.git" "${TMP_DIR}/src"
    manifest_path="${TMP_DIR}/src/backend/sage-rust/Cargo.toml"
  fi

  manifest_dir="$(dirname "$manifest_path")"
  echo "Building sage from ${manifest_path} with Cargo..."
  if [ -f "${manifest_dir}/Cargo.lock" ]; then
    cargo build --locked --release --manifest-path "$manifest_path"
  else
    cargo build --release --manifest-path "$manifest_path"
  fi
  mkdir -p "$INSTALL_DIR"
  cp "${manifest_dir}/target/release/sage" "${INSTALL_DIR}/sage"
  chmod +x "${INSTALL_DIR}/sage"
}

if [ "$FROM_SOURCE" = "1" ]; then
  install_from_source
else
  echo "Downloading ${ARCHIVE} from ${BASE_URL}..."
  if curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}" 2>/dev/null; then
    if curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt" 2>/dev/null; then
      EXPECTED="$(grep " ${ARCHIVE}\$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}' || true)"
      if [ -n "$EXPECTED" ]; then
        if command -v sha256sum >/dev/null 2>&1; then
          ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
        elif command -v shasum >/dev/null 2>&1; then
          ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
        elif command -v openssl >/dev/null 2>&1; then
          ACTUAL="$(openssl dgst -sha256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $NF}')"
        else
          echo "No SHA-256 utility (sha256sum, shasum, or openssl) found to verify ${ARCHIVE}" >&2
          exit 1
        fi
        if [ "$ACTUAL" != "$EXPECTED" ]; then
          echo "Checksum verification failed for ${ARCHIVE}" >&2
          exit 1
        fi
        echo "Verified SHA-256 checksum."
      fi
    fi

    mkdir -p "$INSTALL_DIR"
    tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$INSTALL_DIR"
    chmod +x "${INSTALL_DIR}/sage"
  else
    echo "Release asset ${BASE_URL}/${ARCHIVE} not found; attempting source build fallback..." >&2
    install_from_source
  fi
fi

echo "Installed sage to ${INSTALL_DIR}/sage"
case ":$PATH:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo ""
    echo "Add Sage to your PATH by adding this line to ~/.zshrc or ~/.bashrc:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
