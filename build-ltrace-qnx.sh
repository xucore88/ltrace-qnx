#!/bin/bash
# Build the QNX/Neutrino aarch64le port of ltrace from this source tree.
set -euo pipefail

SRC_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SDP_ROOT=${QNX_SDP_ROOT:-${SDP_ROOT:-}}
BUILD_DIR=${QNX_LTRACE_BUILD_DIR:-"$SRC_DIR/../build-ltrace-qnx"}
OUT_DIR=${QNX_LTRACE_OUT_DIR:-"$SRC_DIR/../ltrace-out"}
PREFIX=${QNX_LTRACE_PREFIX:-/usr}
JOBS=${QNX_LTRACE_JOBS:-$(nproc 2>/dev/null || echo 4)}
CLEAN=0
CONFIGURE_ONLY=0
REFRESH_CONF=0

usage() {
    cat <<'USAGE'
Usage: build-ltrace-qnx.sh [options]

Options:
  --sdp-root DIR       QNX SDP root (default: $QNX_SDP_ROOT, $SDP_ROOT,
                       $HOME/qnx800, /opt/qnx800, /opt/qnx/qnx800)
  --build-dir DIR      build directory (default: ../build-ltrace-qnx)
  --out-dir DIR        install staging directory (default: ../ltrace-out)
  --prefix DIR         target install prefix (default: /usr)
  -j, --jobs N         parallel make jobs (default: QNX_LTRACE_JOBS or nproc)
  --clean              remove the build directory first
  --configure-only     configure only; do not build or install
  --refresh-libc-conf  regenerate etc/ltrace.conf from the QNX libc headers
  -h, --help           show this help
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --sdp-root) SDP_ROOT=$2; shift 2 ;;
        --build-dir) BUILD_DIR=$2; shift 2 ;;
        --out-dir) OUT_DIR=$2; shift 2 ;;
        --prefix) PREFIX=$2; shift 2 ;;
        -j|--jobs) JOBS=$2; shift 2 ;;
        --clean) CLEAN=1; shift ;;
        --configure-only) CONFIGURE_ONLY=1; shift ;;
        --refresh-libc-conf) REFRESH_CONF=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ -z $SDP_ROOT ]]; then
    for cand in "$HOME/qnx800" /opt/qnx800 /opt/qnx/qnx800; do
        if [[ -f "$cand/qnxsdp-env.sh" ]]; then
            SDP_ROOT=$cand
            break
        fi
    done
fi
if [[ -z $SDP_ROOT || ! -f "$SDP_ROOT/qnxsdp-env.sh" ]]; then
    echo "QNX SDP root not found; set QNX_SDP_ROOT or pass --sdp-root" >&2
    exit 1
fi
SDP_ROOT=$(CDPATH= cd -- "$SDP_ROOT" && pwd)
# qnxsdp-env.sh is bash-specific and prints environment assignments.
source "$SDP_ROOT/qnxsdp-env.sh" >/dev/null
CC=${CC:-"$QNX_HOST/usr/bin/aarch64-unknown-nto-qnx8.0.0-gcc"}
if [[ ! -x $CC ]]; then
    echo "QNX cross compiler not found: $CC" >&2
    exit 1
fi

if [[ $REFRESH_CONF -eq 1 || ! -f "$SRC_DIR/etc/ltrace.conf" ]]; then
    echo "Extracting QNX libc prototypes into etc/ltrace.conf ..."
    python3 "$SRC_DIR/etc/qnx/extract-libc-conf.py" \
        --cc "$CC" --output "$SRC_DIR/etc/ltrace.conf"
    cp "$SRC_DIR/etc/ltrace.conf" "$SRC_DIR/etc/qnx/libc.so.conf"
fi

if [[ ! -x "$SRC_DIR/configure" ]]; then
    (cd "$SRC_DIR" && autoreconf -fi)
fi

if [[ $CLEAN -eq 1 ]]; then
    rm -rf "$BUILD_DIR"
fi
mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"
CC="$CC" "$SRC_DIR/configure" \
    --host=aarch64-unknown-nto-qnx8.0.0 \
    --prefix="$PREFIX" \
    --sysconfdir=/etc \
    --disable-werror \
    --with-libunwind \
    --without-elfutils
if [[ $CONFIGURE_ONLY -eq 1 ]]; then
    echo "Configured in $BUILD_DIR"
    exit 0
fi

make -j"$JOBS" all
rm -rf "$OUT_DIR"
make install DESTDIR="$OUT_DIR"

cat <<EOF
Built QNX ltrace successfully.
  Binary:       $OUT_DIR$PREFIX/bin/ltrace
  ltrace.conf:  $OUT_DIR/etc/ltrace.conf
  libc config:  $OUT_DIR$PREFIX/share/ltrace/libc.so.conf
  Version:      $(sed -n 's/^#define PACKAGE_VERSION //p' "$BUILD_DIR/config.h" 2>/dev/null | tr -d '"')
EOF
