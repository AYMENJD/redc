#!/usr/bin/env bash
# Print the release notes for a tag: the changes in the library, the bundled libraries
# and a link to every commit.
# Usage: release-notes.sh TAG. Needs the full git history and the *_VERSION variables.
set -euo pipefail

tag="$1"
repository="https://github.com/${GITHUB_REPOSITORY:?}"

row() {
    printf '| [%s](https://github.com/%s) | [%s](https://github.com/%s/releases/tag/%s) |\n' \
        "$1" "$2" "$3" "$2" "$4"
}

# A stable release is compared with the last stable one, not with its own betas.
skip=()
if [[ ! "${tag#v}" =~ [a-z] ]]; then
    skip=(--exclude 'v*[a-z]*')
fi
previous=$(git describe --tags --abbrev=0 --match 'v*' "${skip[@]}" "$tag^" 2>/dev/null || true)

if [[ -n "$previous" ]]; then
    # Only commits that change the package. Markdown in subjects is escaped, as in __repr__.
    changes=$(git log --no-merges --format='%h %s' "$previous..$tag" -- redc ':!redc/_version.py' |
        sed -E -e 's/[][_*`<>@]/\\&/g' -e "s|^([0-9a-f]+) (.*)|- \2 ([\1]($repository/commit/\1))|")
    if [[ -n "$changes" ]]; then
        printf '## Changes\n\n%s\n\n' "$changes"
    fi
fi

printf '## Bundled libraries\n\n| Library | Version |\n| --- | --- |\n'
row curl curl/curl "$CURL_VERSION" "curl-${CURL_VERSION//./_}"
row AWS-LC aws/aws-lc "$AWSLC_VERSION" "v$AWSLC_VERSION"
row nghttp2 nghttp2/nghttp2 "$NGHTTP2_VERSION" "v$NGHTTP2_VERSION"
row nghttp3 ngtcp2/nghttp3 "$NGHTTP3_VERSION" "v$NGHTTP3_VERSION"
row ngtcp2 ngtcp2/ngtcp2 "$NGTCP2_VERSION" "v$NGTCP2_VERSION"
row c-ares c-ares/c-ares "$CARES_VERSION" "v$CARES_VERSION"
row Brotli google/brotli "$BROTLI_VERSION" "v$BROTLI_VERSION"
row Zstandard facebook/zstd "$ZSTD_VERSION" "v$ZSTD_VERSION"
row zlib-ng zlib-ng/zlib-ng "$ZLIB_NG_VERSION" "$ZLIB_NG_VERSION"
row libpsl rockdaboot/libpsl "$PSL_VERSION" "$PSL_VERSION"

if [[ -n "$previous" ]]; then
    printf '\n**All commits**: [%s...%s](%s/compare/%s...%s)\n' \
        "$previous" "$tag" "$repository" "$previous" "$tag"
fi
