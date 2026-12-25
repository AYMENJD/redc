#!/usr/bin/env bash
set -euo pipefail

# CI keeps C:/deps between runs.
if [ -f /c/deps/bin/curl.exe ]; then
    exit 0
fi

export PATH="/c/deps/bin:$PATH"
export CMAKE_PREFIX_PATH="C:\deps"
export CMAKE_INSTALL_PREFIX="C:\deps"

echo "Building libpsl..."
psl_source="https://github.com/rockdaboot/libpsl/releases/download/$PSL_VERSION/libpsl-$PSL_VERSION.tar.gz"
curl -fL -o libpsl.tar.gz "$psl_source"
/c/Windows/System32/tar.exe -xf libpsl.tar.gz
rm libpsl.tar.gz

# libpsl can check its built-in suffix list without a separate IDNA library.
meson setup "libpsl-$PSL_VERSION/build" "libpsl-$PSL_VERSION" --vsenv \
    --buildtype=release --prefix=C:/deps --libdir=lib --default-library=shared \
    -Dbuiltin=true -Druntime=no -Dtests=false
meson install -C "libpsl-$PSL_VERSION/build"
mkdir -p /c/deps/share/licenses/libpsl
{
    cat "libpsl-$PSL_VERSION/LICENSE"
    printf '\nThe built-in Public Suffix List is licensed under MPL 2.0 (https://mozilla.org/MPL/2.0/).\n'
    printf 'Its source is list/public_suffix_list.dat in %s\n' "$psl_source"
} > /c/deps/share/licenses/libpsl/LICENSE
rm -rf "libpsl-$PSL_VERSION"

echo "Building c-ares..."
curl -L -o c-ares.tar.gz https://github.com/c-ares/c-ares/releases/download/v$CARES_VERSION/c-ares-$CARES_VERSION.tar.gz
/c/Windows/System32/tar.exe -xf c-ares.tar.gz
rm c-ares.tar.gz
mv c-ares-$CARES_VERSION c-ares

cd c-ares
mkdir build && cd build
cmake -A x64 -DCMAKE_BUILD_TYPE=Release ..
cmake --build . --config Release --target install -j
cd ../.. && rm -rf c-ares

echo "Building brotli..."
curl -L -o brotli.tar.gz https://github.com/google/brotli/archive/refs/tags/v$BROTLI_VERSION.tar.gz
/c/Windows/System32/tar.exe -xf brotli.tar.gz
rm brotli.tar.gz
mv brotli-$BROTLI_VERSION brotli

cd brotli/
mkdir build && cd build
cmake -A x64 -DCMAKE_BUILD_TYPE=Release ..
cmake --build . --config Release --target install -j
cd ../.. && rm -rf brotli

echo "Building zstd..."
curl -L -o zstd.tar.gz https://github.com/facebook/zstd/archive/refs/tags/v$ZSTD_VERSION.tar.gz
/c/Windows/System32/tar.exe -xf zstd.tar.gz
rm zstd.tar.gz
mv zstd-$ZSTD_VERSION zstd

cd zstd/
mkdir build-cmake && cd build-cmake
cmake -S ../build/cmake -B . -A x64 -DZSTD_BUILD_PROGRAMS=OFF -DZSTD_BUILD_TESTS=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build . --config Release --target install -j
cd ../.. && rm -rf zstd

echo "Building zlib-ng..."
curl -fL -o zlib-ng.tar.gz "https://github.com/zlib-ng/zlib-ng/archive/refs/tags/$ZLIB_NG_VERSION.tar.gz"
mkdir zlib-ng
/c/Windows/System32/tar.exe -xf zlib-ng.tar.gz --strip-components=1 -C zlib-ng
rm zlib-ng.tar.gz

cmake -S zlib-ng -B zlib-ng/build -A x64 -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=C:/deps -DCMAKE_INSTALL_LIBDIR=lib \
    -DBUILD_SHARED_LIBS=OFF -DZLIB_COMPAT=ON -DBUILD_TESTING=OFF
cmake --build zlib-ng/build --config Release --target install -j
rm -rf zlib-ng

echo "Building aws-lc..."
curl -fL -o aws-lc.tar.gz "https://github.com/aws/aws-lc/archive/refs/tags/v$AWSLC_VERSION.tar.gz"
/c/Windows/System32/tar.exe -xf aws-lc.tar.gz
rm aws-lc.tar.gz
mv aws-lc-$AWSLC_VERSION aws-lc

cd aws-lc
mkdir build && cd build
cmake -A x64 -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON -DBUILD_TESTING=OFF -DBUILD_TOOL=OFF \
    -DDISABLE_CPU_JITTER_ENTROPY=ON ..
cmake --build . --config Release --target install -j
cd ../.. && rm -rf aws-lc

echo "Building ngtcp2..."
curl -L -o ngtcp2.tar.gz https://github.com/ngtcp2/ngtcp2/releases/download/v$NGTCP2_VERSION/ngtcp2-$NGTCP2_VERSION.tar.gz
/c/Windows/System32/tar.exe -xf ngtcp2.tar.gz
rm ngtcp2.tar.gz
mv ngtcp2-$NGTCP2_VERSION ngtcp2

cd ngtcp2
mkdir build && cd build
# ngtcp2 uses its BoringSSL backend with AWS-LC.
cmake -A x64 -DCMAKE_BUILD_TYPE=Release -DENABLE_LIB_ONLY=ON \
    -DENABLE_OPENSSL=OFF -DENABLE_BORINGSSL=ON -DBORINGSSL_INCLUDE_DIR=C:/deps/include \
    "-DBORINGSSL_LIBRARIES=C:/deps/lib/ssl.lib;C:/deps/lib/crypto.lib" ..
cmake --build . --config Release --target install -j
cd ../.. && rm -rf ngtcp2

echo "Building nghttp3..."
curl -L -o nghttp3.tar.gz https://github.com/ngtcp2/nghttp3/releases/download/v$NGHTTP3_VERSION/nghttp3-$NGHTTP3_VERSION.tar.gz
/c/Windows/System32/tar.exe -xf nghttp3.tar.gz
rm nghttp3.tar.gz
mv nghttp3-$NGHTTP3_VERSION nghttp3

cd nghttp3
mkdir build && cd build
cmake -A x64 -DENABLE_LIB_ONLY=ON -DCMAKE_BUILD_TYPE=Release ..
cmake --build . --config Release --target install -j
cd ../.. && rm -rf nghttp3

echo "Building nghttp2..."
curl -L -o nghttp2.tar.gz https://github.com/nghttp2/nghttp2/releases/download/v$NGHTTP2_VERSION/nghttp2-$NGHTTP2_VERSION.tar.gz
/c/Windows/System32/tar.exe -xf nghttp2.tar.gz
rm nghttp2.tar.gz
mv nghttp2-$NGHTTP2_VERSION nghttp2

cd nghttp2
mkdir build && cd build
cmake -A x64 -DENABLE_LIB_ONLY=ON -DCMAKE_BUILD_TYPE=Release ..
cmake --build . --config Release --target install -j
cd ../.. && rm -rf nghttp2

echo "Building curl..."
curl -L -o curl.tar.gz https://curl.se/download/curl-$CURL_VERSION.tar.gz
/c/Windows/System32/tar.exe -xf curl.tar.gz
rm curl.tar.gz
mv curl-$CURL_VERSION curl

cd curl
mkdir build
cd build
cmake .. \
    -A x64 \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=ON \
    -DCURL_USE_OPENSSL=ON \
    -DOPENSSL_ROOT_DIR=C:/deps \
    -DUSE_LIBIDN2=OFF \
    -DUSE_WIN32_IDN=ON \
    -DUSE_NGHTTP2=ON \
    -DUSE_NGHTTP3=ON \
    -DUSE_NGTCP2=ON \
    -DNGTCP2_USE_STATIC_LIBS=ON \
    -DCURL_BROTLI=ON \
    -DCURL_ZSTD=ON \
    -DCURL_ZLIB=ON \
    -DZLIB_INCLUDE_DIR=C:/deps/include \
    -DZLIB_LIBRARY=C:/deps/lib/zlibstatic.lib \
    -DCURL_USE_LIBPSL=ON \
    -DENABLE_WEBSOCKETS=ON \
    -DENABLE_ARES=ON \
    -DENABLE_IPV6=ON \
    -DCURL_CA_BUNDLE=none \
    -DCURL_CA_PATH=none \
    -DCURL_CA_FALLBACK=OFF \
    -DCURL_CA_NATIVE=OFF \
    -DCURL_DISABLE_CA_SEARCH=ON \
    -DCURL_LTO=ON \
    -DCURL_DISABLE_HEADERS_API=ON \
    -DCURL_DISABLE_FTP=ON \
    -DCURL_DISABLE_LDAP=ON \
    -DCURL_DISABLE_RTSP=ON \
    -DCURL_DISABLE_DICT=ON \
    -DCURL_DISABLE_TELNET=ON \
    -DCURL_DISABLE_TFTP=ON \
    -DCURL_DISABLE_POP3=ON \
    -DCURL_DISABLE_IMAP=ON \
    -DCURL_DISABLE_SMTP=ON \
    -DCURL_DISABLE_GOPHER=ON \
    -DCURL_DISABLE_MQTT=ON
cmake --build . --target install --config Release -j
/c/deps/bin/curl.exe --version | grep -F '.zlib-ng'
cd ../.. && rm -rf curl

ls /c/deps/bin/
