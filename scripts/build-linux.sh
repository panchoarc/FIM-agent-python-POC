#!/usr/bin/env bash
set -euo pipefail

# Detecta automáticamente la raíz del repositorio sin importar desde dónde se llame
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NFPM_CONFIG="packaging/linux/nfpm.yaml"

DEFAULT_ARCH="$(uname -m)"

[ "$DEFAULT_ARCH" = "x86_64" ] && DEFAULT_ARCH="amd64"
[ "$DEFAULT_ARCH" = "aarch64" ] && DEFAULT_ARCH="arm64"

export VERSION="${1:-0.1.0}"
export ARCH="${2:-$DEFAULT_ARCH}"
JOBS="${3:-$(nproc)}"
LTO_MODE="${4:-no}"
PKG_FORMATS="${PKG_FORMATS:-deb rpm apk archlinux ipk}"

WORK_DIR="$REPO_ROOT"
USING_WSL_MNT=false

# Si se ejecuta en WSL sobre /mnt/c (lento), compila en /tmp nativo y luego devuelve dist/
if [[ "$REPO_ROOT" == /mnt/* ]]; then
    USING_WSL_MNT=true
    WORK_DIR="/tmp/fim-build-$$"
    echo "=== [WSL detected] Copying project to native disk ($WORK_DIR) for faster compilation ==="
    mkdir -p "$WORK_DIR"
    rsync -a --exclude='.venv*' --exclude='build*' --exclude='dist/' --exclude='.git/' \
      "$REPO_ROOT/" "$WORK_DIR/"
    trap 'rm -rf "$WORK_DIR"' EXIT
fi

cd "$WORK_DIR"

echo "=== [1/3] Syncing dependencies with uv ==="
printf '__version__ = "%s"\n' "$VERSION" > version.py

unset UV_PROJECT_ENVIRONMENT
uv sync --frozen

echo "=== [2/3] Building binary with Nuitka (v$VERSION, arch=$ARCH, jobs=$JOBS) ==="
rm -rf build dist
mkdir -p dist


STATIC_LIBPYTHON="no"
if ls /lib/ld-musl-* >/dev/null 2>&1 || (ldd --version 2>&1 || true) | grep -qi musl; then
    STATIC_LIBPYTHON="yes"
fi

uv run python -m nuitka --standalone \
  --static-libpython="$STATIC_LIBPYTHON" \
  --lto="$LTO_MODE" \
  --jobs="$JOBS" \
  --assume-yes-for-downloads \
  --update-check=never \
  --python-flag=no_docstrings \
  --python-flag=no_asserts \
  --nofollow-import-to=pytest,unittest,test,tests \
  --output-dir=build \
  --output-filename=FIMAgent \
  main.py


echo "=== [3/3] Generating native packages with nFPM ==="
for pkg in $PKG_FORMATS; do
    nfpm package --config "$NFPM_CONFIG" --packager "$pkg" --target dist/
done

# Si compilamos en /tmp por estar en WSL, devolvemos los paquetes a la carpeta dist/ del repo
if [ "$USING_WSL_MNT" = true ]; then
    mkdir -p "$REPO_ROOT/dist"
    cp -f "$WORK_DIR/dist/"* "$REPO_ROOT/dist/"
fi

echo "=== Build completed. Artifacts in: $REPO_ROOT/dist ==="
ls -lh "$REPO_ROOT/dist"
