#!/bin/bash
set -eo pipefail

source "$(cd "$(dirname "$0")";pwd)/../common/prepare_dir.sh"
source "$(cd "$(dirname "$0")";pwd)/../common/utils_func.sh"
source "$(cd "$(dirname "$0")";pwd)/../common/arch_detect.sh"

# Fully static tmux, cross compiled against musl.
#
# Required environment:
#   TARGET_TRIPLE  musl cross compiler triple (e.g. x86_64-unknown-linux-musl)
#   OUTPUT_ARCH    arch name used in the release tarball (e.g. x86_64)
#
# Examples:
#   TARGET_TRIPLE=x86_64-unknown-linux-musl OUTPUT_ARCH=x86_64 ./build/tmux/build.sh

TARGET_TRIPLE="${TARGET_TRIPLE:?TARGET_TRIPLE is required}"
OUTPUT_ARCH="${OUTPUT_ARCH:-${ARCH}}"

TMUX_VERSION="${TMUX_VERSION:-3.8a}"
LIBEVENT_VERSION="${LIBEVENT_VERSION:-2.1.13-stable}"
NCURSES_VERSION="${NCURSES_VERSION:-6.6}"
MUSL_CROSS_VERSION="${MUSL_CROSS_VERSION:-20261001}"

TMUX_SOURCE_URL="${TMUX_SOURCE_URL:-https://github.com/tmux/tmux/releases/download/${TMUX_VERSION}/tmux-${TMUX_VERSION}.tar.gz}"
LIBEVENT_SOURCE_URL="${LIBEVENT_SOURCE_URL:-https://github.com/libevent/libevent/releases/download/release-${LIBEVENT_VERSION}/libevent-${LIBEVENT_VERSION}.tar.gz}"
NCURSES_SOURCE_URL="${NCURSES_SOURCE_URL:-https://ftp.gnu.org/gnu/ncurses/ncurses-${NCURSES_VERSION}.tar.gz}"
NCURSES_FALLBACK_URL="${NCURSES_FALLBACK_URL:-https://invisible-mirror.net/archives/ncurses/ncurses-${NCURSES_VERSION}.tar.gz}"
TOOLCHAIN_URL="${TOOLCHAIN_URL:-https://github.com/cross-tools/musl-cross/releases/download/${MUSL_CROSS_VERSION}/${TARGET_TRIPLE}.tar.xz}"

# libevent and ncurses are linked statically into tmux; only the final tmux
# binary (plus its man page) is shipped in the release tarball.
DEPS_DIR="${BUILD_DIR}/deps"
TOOLCHAIN_ROOT="${HOME_SPACE}/${TARGET_TRIPLE}"
JOBS="${JOBS:-$(nproc)}"
[ "${JOBS}" -gt 8 ] && JOBS=8

APT=""
if [ "$(id -u)" -ne 0 ]; then
  APT="sudo"
fi

${APT} apt-get update
${APT} env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  autoconf bison build-essential ca-certificates curl file make pkg-config xz-utils

download_and_extract() {
  local name="$1"
  shift
  local archive="${SOURCE_DIR}/${name}.tar.gz"
  local dest="${BUILD_DIR}/${name}"
  local downloaded=0
  local url

  for url in "$@"; do
    if curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 \
      --speed-limit 1024 --speed-time 60 -o "${archive}" "${url}"; then
      downloaded=1
      break
    fi
    echo "warning: failed to download ${url}" >&2
  done
  if [ "${downloaded}" -ne 1 ]; then
    echo "unable to download ${name}"
    return 1
  fi

  rm -rf "${dest}"
  tar -xf "${archive}" -C "${BUILD_DIR}"
  rm -f "${archive}"
  echo "${dest}"
}

fetch_file() {
  local url="$1"
  local target="$2"

  curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 \
    --speed-limit 1024 --speed-time 60 -o "${target}" "${url}"
}

echo "==> Preparing musl cross toolchain ${TARGET_TRIPLE}"
if [ ! -x "${TOOLCHAIN_ROOT}/bin/${TARGET_TRIPLE}-gcc" ]; then
  toolchain_archive="${SOURCE_DIR}/${TARGET_TRIPLE}.tar.xz"
  fetch_file "${TOOLCHAIN_URL}" "${toolchain_archive}"
  tar -xJf "${toolchain_archive}" -C "${BUILD_DIR}"
  rm -f "${toolchain_archive}"
  extracted_dir="${BUILD_DIR}/${TARGET_TRIPLE}"
  if [ ! -d "${extracted_dir}" ]; then
    extracted_dir="$(find "${BUILD_DIR}" -maxdepth 1 -mindepth 1 -type d -name "${TARGET_TRIPLE}*" | head -n 1)"
  fi
  [ -n "${extracted_dir}" ] || { echo "Unable to locate extracted toolchain"; exit 1; }
  # The toolchain tarball contains a read-only top level directory; renaming it
  # as a non-root user requires write permission on the directory itself.
  chmod u+w "${extracted_dir}"
  rm -rf "${TOOLCHAIN_ROOT}"
  mv "${extracted_dir}" "${TOOLCHAIN_ROOT}"
fi
export PATH="${TOOLCHAIN_ROOT}/bin:${PATH}"
export CC="${TARGET_TRIPLE}-gcc"
export AR="${TARGET_TRIPLE}-ar"
export RANLIB="${TARGET_TRIPLE}-ranlib"
export STRIP="${TARGET_TRIPLE}-strip"
BUILD_TRIPLE="$(gcc -dumpmachine)"

echo "==> Cross compiling for ${TARGET_TRIPLE} (build: ${BUILD_TRIPLE})"

echo "==> Building ncurses ${NCURSES_VERSION}"
ncurses_src="$(download_and_extract "ncurses-${NCURSES_VERSION}" "${NCURSES_SOURCE_URL}" "${NCURSES_FALLBACK_URL}")"
cd "${ncurses_src}"
./configure \
  --host="${TARGET_TRIPLE}" \
  --build="${BUILD_TRIPLE}" \
  --prefix="${DEPS_DIR}" \
  --with-build-cc=gcc \
  --disable-shared \
  --enable-static \
  --enable-widec \
  --with-termlib \
  --without-ada \
  --without-cxx-binding \
  --without-debug \
  --without-manpages \
  --without-progs \
  --without-tests \
  --disable-db-install \
  --enable-pc-files \
  --with-pkg-config-libdir="${DEPS_DIR}/lib/pkgconfig" \
  --with-default-terminfo-dir=/usr/share/terminfo \
  --with-terminfo-dirs=/etc/terminfo:/lib/terminfo:/usr/share/terminfo
make -j"${JOBS}"
make install

echo "==> Building libevent ${LIBEVENT_VERSION}"
libevent_src="$(download_and_extract "libevent-${LIBEVENT_VERSION}" "${LIBEVENT_SOURCE_URL}")"
cd "${libevent_src}"
./configure \
  --host="${TARGET_TRIPLE}" \
  --build="${BUILD_TRIPLE}" \
  --prefix="${DEPS_DIR}" \
  --disable-shared \
  --enable-static \
  --disable-openssl \
  --disable-samples \
  --disable-libevent-regress \
  --disable-doxygen-doc
make -j"${JOBS}"
make install

echo "==> Building tmux ${TMUX_VERSION}"
tmux_src="$(download_and_extract "tmux-${TMUX_VERSION}" "${TMUX_SOURCE_URL}")"
cd "${tmux_src}"
export PKG_CONFIG_PATH="${DEPS_DIR}/lib/pkgconfig"
export PKG_CONFIG_LIBDIR="${DEPS_DIR}/lib/pkgconfig"
export CPPFLAGS="-I${DEPS_DIR}/include -I${DEPS_DIR}/include/ncursesw"
export LDFLAGS="-static -L${DEPS_DIR}/lib"
export CFLAGS="${CFLAGS:--O2}"

./configure \
  --host="${TARGET_TRIPLE}" \
  --build="${BUILD_TRIPLE}" \
  --prefix="${INSTALL_DIR}" \
  --enable-static \
  --disable-debug

make -j"${JOBS}"
make install

tmux_bin="${INSTALL_DIR}/bin/tmux"
[ -x "${tmux_bin}" ] || { echo "tmux binary not found at ${tmux_bin}"; exit 1; }
"${STRIP}" -s "${tmux_bin}"

echo "==> Verifying ${tmux_bin}"
file "${tmux_bin}"
if file "${tmux_bin}" | grep -q 'dynamically linked'; then
  echo "tmux is dynamically linked, expected a static binary"
  exit 1
fi
if readelf -l "${tmux_bin}" | grep -q 'Requesting program interpreter'; then
  echo "tmux contains a PT_INTERP entry, expected a static binary"
  exit 1
fi
if readelf -d "${tmux_bin}" 2>/dev/null | grep -q 'NEEDED'; then
  echo "tmux still has shared-library dependencies"
  exit 1
fi

if [ "${OUTPUT_ARCH}" = "$(uname -m)" ]; then
  "${tmux_bin}" -V
fi

package_release_tar "${INSTALL_DIR}" "tmux-v${TMUX_VERSION}-linux-${OUTPUT_ARCH}.tar.gz"
