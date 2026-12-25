#!/usr/bin/env bash
set -euo pipefail

JOBS=$(( $(nproc) - 1 ))
[ "$JOBS" -lt 1 ] && JOBS=1

# CI keeps the installed libraries in this archive between runs.
if [ -f "${DEPS_CACHE:-}" ]; then
  tar -xf "$DEPS_CACHE" -C /
  ldconfig
  exit 0
fi

STARTED=$(mktemp)

# deps
yum install wget gcc make perl-IPC-Cmd perl-Time-Piece gettext gettext-devel -y

# make
wget "https://ftp.gnu.org/gnu/make/make-4.4.tar.gz"
tar -xzvf make-4.4.tar.gz
cd make-4.4

./configure
make -j"$JOBS"
make install
hash -r
ldconfig

# libunistring
wget -O libunistring.tar.gz https://ftp.gnu.org/gnu/libunistring/libunistring-1.4.tar.gz
tar -xzvf libunistring.tar.gz
rm libunistring.tar.gz

cd libunistring-1.4
./configure
make -j"$JOBS"
make install
cd .. && rm -rf libunistring-1.4

# libidn2
wget -O libidn2.tar.gz https://ftp.gnu.org/gnu/libidn/libidn2-2.3.8.tar.gz
tar -xzvf libidn2.tar.gz
rm libidn2.tar.gz

cd libidn2-2.3.8
./configure
make -j"$JOBS"
make install
ldconfig
cd .. && rm -rf libidn2-2.3.8

# libpsl
wget -O libpsl.tar.gz https://github.com/rockdaboot/libpsl/releases/download/$PSL_VERSION/libpsl-$PSL_VERSION.tar.gz
tar -xzvf libpsl.tar.gz
rm libpsl.tar.gz
mv libpsl-$PSL_VERSION libpsl

cd libpsl
./configure
make -j"$JOBS"
make install
ldconfig
cd .. && rm -rf libpsl

# c-ares from source
wget -O c-ares.tar.gz https://github.com/c-ares/c-ares/releases/download/v$CARES_VERSION/c-ares-$CARES_VERSION.tar.gz
tar -xzvf c-ares.tar.gz
rm c-ares.tar.gz
mv c-ares-$CARES_VERSION c-ares

cd c-ares
./configure
make -j"$JOBS"
make install
ldconfig
cd .. && rm -rf c-ares

# Brotili from source
wget -O brotli.tar.gz https://github.com/google/brotli/archive/refs/tags/v$BROTLI_VERSION.tar.gz
tar -xzvf brotli.tar.gz
rm brotli.tar.gz
mv brotli-$BROTLI_VERSION brotli

cd brotli/
mkdir build && cd build
cmake -DCMAKE_BUILD_TYPE=Release ..
make -j"$JOBS"
make install
ldconfig
cd ../.. && rm -rf brotli

# zstd from source
wget -O zstd.tar.gz https://github.com/facebook/zstd/archive/refs/tags/v$ZSTD_VERSION.tar.gz
tar -xzvf zstd.tar.gz
rm zstd.tar.gz
mv zstd-$ZSTD_VERSION zstd

cd zstd/
mkdir build-cmake && cd build-cmake
cmake -S ../build/cmake -B . -DZSTD_BUILD_PROGRAMS=OFF -DZSTD_BUILD_TESTS=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build . --config Release --target install -j"$JOBS"
ldconfig
cd ../.. && rm -rf zstd

# Build zlib-ng in a private prefix so curl can link it without replacing system zlib.
ZLIB_NG_PREFIX=$(mktemp -d)
wget -O zlib-ng.tar.gz "https://github.com/zlib-ng/zlib-ng/archive/refs/tags/$ZLIB_NG_VERSION.tar.gz"
mkdir zlib-ng
tar -xzf zlib-ng.tar.gz --strip-components=1 -C zlib-ng
rm zlib-ng.tar.gz

cmake -S zlib-ng -B zlib-ng/build -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$ZLIB_NG_PREFIX" -DCMAKE_INSTALL_LIBDIR=lib \
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DBUILD_SHARED_LIBS=OFF \
  -DZLIB_COMPAT=ON -DBUILD_TESTING=OFF
cmake --build zlib-ng/build --target install -j"$JOBS"
rm -rf zlib-ng

# Go from source, aws-lc needs it to build
GOARCH=$(uname -m | sed 's/^x86_64$/amd64/;s/^aarch64$/arm64/')
wget -O go.tar.gz "https://go.dev/dl/go1.24.0.linux-$GOARCH.tar.gz"
tar -xzvf go.tar.gz -C /usr/local
rm go.tar.gz
export PATH="/usr/local/go/bin:$PATH"

# aws-lc from source, as shared libraries with versioned names (libssl-awslc.so.1)
wget -O aws-lc.tar.gz "https://github.com/aws/aws-lc/archive/refs/tags/v$AWSLC_VERSION.tar.gz"
tar -xzvf aws-lc.tar.gz
rm aws-lc.tar.gz
mv aws-lc-$AWSLC_VERSION aws-lc
cd aws-lc

mkdir build && cd build
cmake -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON -DENABLE_PRE_SONAME_BUILD=OFF \
      -DBUILD_TESTING=OFF -DBUILD_TOOL=OFF -DDISABLE_CPU_JITTER_ENTROPY=ON \
      -DCMAKE_INSTALL_LIBDIR=lib64 ..
make -j"$JOBS"
make install
ldconfig
cd ../.. && rm -rf aws-lc

export AWSLC_PREFIX=/usr/local
export PKG_CONFIG_PATH="$AWSLC_PREFIX/lib64/pkgconfig:$AWSLC_PREFIX/lib/pkgconfig"
export CPPFLAGS="-I$AWSLC_PREFIX/include"
export LDFLAGS="-Wl,-rpath,$AWSLC_PREFIX/lib64 -L$AWSLC_PREFIX/lib64"

# ngtcp2 from source
wget -O ngtcp2.tar.gz https://github.com/ngtcp2/ngtcp2/releases/download/v$NGTCP2_VERSION/ngtcp2-$NGTCP2_VERSION.tar.gz
tar -xzvf ngtcp2.tar.gz
rm ngtcp2.tar.gz
mv ngtcp2-$NGTCP2_VERSION ngtcp2

cd ngtcp2
autoreconf -fi
# the crypto backend of AWS-LC is BoringSSL's, which ngtcp2 takes through these variables
./configure --enable-lib-only --with-boringssl \
  CFLAGS="${CFLAGS:--g -O2} -fPIC" \
  BORINGSSL_CFLAGS="-I$AWSLC_PREFIX/include" \
  BORINGSSL_LIBS="-L$AWSLC_PREFIX/lib64 -lssl -lcrypto"
make -j"$JOBS"
make install
ldconfig
cd .. && rm -rf ngtcp2

# nghttp3 from source
wget -O nghttp3.tar.gz https://github.com/ngtcp2/nghttp3/releases/download/v$NGHTTP3_VERSION/nghttp3-$NGHTTP3_VERSION.tar.gz
tar -xzvf nghttp3.tar.gz
rm nghttp3.tar.gz
mv nghttp3-$NGHTTP3_VERSION nghttp3

cd nghttp3
autoreconf -fi
./configure --enable-lib-only
make -j"$JOBS"
make install
ldconfig
cd .. && rm -rf nghttp3

# nghttp2 from source
wget -O nghttp2.tar.gz https://github.com/nghttp2/nghttp2/releases/download/v$NGHTTP2_VERSION/nghttp2-$NGHTTP2_VERSION.tar.gz
tar -xzvf nghttp2.tar.gz
rm nghttp2.tar.gz
mv nghttp2-$NGHTTP2_VERSION nghttp2

cd nghttp2
autoreconf -i && automake && autoconf
./configure --enable-lib-only
make -j"$JOBS"
make install
ldconfig
cd .. && rm -rf nghttp2

# curl from source
wget -O curl.tar.gz https://curl.se/download/curl-$CURL_VERSION.tar.gz
tar -xzvf curl.tar.gz
rm curl.tar.gz
mv curl-$CURL_VERSION curl

cd curl
CFLAGS="-O2 -flto -ffat-lto-objects" LDFLAGS="$LDFLAGS -Wl,--exclude-libs,libz.a" ./configure \
  --enable-shared \
  --disable-static \
  --enable-optimize \
  --disable-debug \
  --disable-curldebug \
  --disable-dependency-tracking \
  --enable-silent-rules \
  --enable-symbol-hiding \
  --disable-ca-native \
  --without-ca-bundle \
  --without-ca-path \
  --without-ca-fallback \
  --with-openssl \
  --with-ngtcp2 \
  --with-nghttp2 \
  --with-nghttp3 \
  --with-brotli \
  --with-zstd \
  --with-zlib="$ZLIB_NG_PREFIX" \
  --enable-http \
  --enable-websockets \
  --enable-ares \
  --enable-ipv6 \
  --enable-cookies \
  --enable-mime \
  --enable-dateparse \
  --enable-hsts \
  --enable-alt-svc \
  --disable-headers-api \
  --enable-proxy \
  --enable-file \
  --disable-ftp \
  --disable-ldap \
  --disable-ldaps \
  --disable-rtsp \
  --disable-dict \
  --disable-telnet \
  --disable-tftp \
  --disable-pop3 \
  --disable-imap \
  --disable-smb \
  --disable-smtp \
  --disable-gopher \
  --disable-mqtt \
  --disable-manual \
  --disable-docs

make -j"$JOBS"
make install
ldconfig
/usr/local/bin/curl --version | grep -F '.zlib-ng'
cd ..
rm -rf curl "$ZLIB_NG_PREFIX"

if [ -n "${DEPS_CACHE:-}" ]; then
  mkdir -p "$(dirname "$DEPS_CACHE")"
  find /usr/local -path /usr/local/go -prune -o ! -type d -cnewer "$STARTED" -print0 |
    tar -cf "$DEPS_CACHE" --null -T -
fi
