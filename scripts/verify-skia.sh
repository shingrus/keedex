#!/usr/bin/env bash
# Pins and verifies the prebuilt Skia archive that the `skia-bindings` crate would otherwise
# download, unchecked, from GitHub at build time (it only puts a key in the file name and never
# hashes the archive). This script holds the expected SHA-256 of the archive per Mac target, fetches
# the archive into a local cache (or reuses the cached one), checks it, and hands the build the
# VERIFIED local file through SKIA_BINARIES_URL=file://... . See docs/packaging.md.
#
#   scripts/verify-skia.sh [--target T] [--cache DIR]               verify, print the file's path
#   scripts/verify-skia.sh [--target T] [--cache DIR] --env         print `export SKIA_BINARIES_URL=...`
#   scripts/verify-skia.sh [--target T] [--cache DIR] -- cargo ...  verify, then run the command with
#                                                                   SKIA_BINARIES_URL set
#   scripts/verify-skia.sh --target T [--cache DIR] --check-build [--profile P] [--target-dir D]
#                                                                   after a build: did it use the
#                                                                   verified archive?
#   eval "$(scripts/verify-skia.sh --env)"                          same as --env, for your shell
#
#   --target T   aarch64-apple-darwin | x86_64-apple-darwin | all (default: the target of the
#                wrapped command if it has `--target`, else this Mac's architecture; `all` only
#                verifies, and cannot be combined with --env, --check-build or a command)
#   --cache DIR  where the archives live (default: $KEEDEX_SKIA_CACHE, else dist/skia-binaries,
#                which is git-ignored)
#   --profile P, --target-dir D   for --check-build: the cargo profile directory (default `dist`)
#                and the target directory (default $CARGO_TARGET_DIR, else target/)
#
# Fails, and runs nothing, when: Cargo.lock no longer has the pinned skia-bindings (version and
# crates.io checksum), the archive's SHA-256 differs from the pin, the download fails, a variable
# that would make the build skip the archive is SET (even to an empty value; also in a cargo
# config file), or the wrapped command builds for another target than the archive is for.
# Nothing is deleted: a downloaded file that does not match is kept as <name>.rejected, a cached
# one is left untouched.
#
# --check-build looks at what the skia-bindings build script printed for that target and profile,
# and fails unless it used exactly the verified file: "DOWNLOAD AND INSTALL SUCCEEDED" from
# "file://<the verified archive>", and no line that says Skia was built from source or that the
# download failed. (The crate builds Skia from source, silently, when the archive cannot be
# unpacked; package-macos.sh also builds with the `pinned-skia` feature, which turns that into a
# build error. See docs/packaging.md.)
#
# Needs only bash (3.2 is enough), curl and shasum (what macOS ships); no network when the cache
# holds the file.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

die() { echo "verify-skia: $*" >&2; exit 1; }
log() { echo "verify-skia: $*" >&2; }

# The temporary file of a download in progress: removed on every way out of the script (an error,
# Ctrl-C, a signal). Once it is moved into place the variable is empty again.
part=""
curl_pid=""
cleanup() {
    if [[ -n "$curl_pid" ]]; then
        kill "$curl_pid" 2>/dev/null || true
    fi
    if [[ -n "$part" && -e "$part" ]]; then
        rm -f "$part"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# --- the pin -----------------------------------------------------------------------------------
# skia-bindings downloads  <release>/skia-binaries-<key>.tar.gz  where <key> is
#   <first 20 hex of the rust-skia commit>-<target>-<sorted skia features>
# The commit comes from the crate's .cargo_vcs_info.json; the features are the ones cargo enables
# for keedex-desktop (see docs/packaging.md for the command that lists them).
pinned_version="0.157.0"
pinned_crate_checksum="3930c7f5e8d813364d74c3b17b227f3bb3a84504f93bb1f8c222d8fd5a7d9c6f"
release_url="https://github.com/rust-skia/skia-binaries/releases/download/$pinned_version"
key_commit="30669978c3f39a73e8a7"
key_features="ganesh-gl-jpegd-jpege-metal-pdf"

archive_name() { echo "skia-binaries-$key_commit-$1-$key_features.tar.gz"; }

pinned_sha256() {
    case "$1" in
        aarch64-apple-darwin) echo "808235933b0d522b1e6cc9c2a1899d040c276bda6a7c1d9d9e5ba2c6b79d1c44" ;;
        x86_64-apple-darwin) echo "ba2ce54f1b7db0a17f5f8f1c77fe6665287e7585d549974c84e98776d5d3058f" ;;
        *) return 1 ;;
    esac
}

# --- arguments ---------------------------------------------------------------------------------
target=""
cache="${KEEDEX_SKIA_CACHE:-$root/dist/skia-binaries}"
mode="verify"
profile="dist"
target_dir="${CARGO_TARGET_DIR:-$root/target}"
while (($#)); do
    case "$1" in
        --target) (($# >= 2)) || die "--target needs a value"; target="$2"; shift 2 ;;
        --cache) (($# >= 2)) || die "--cache needs a value"; cache="$2"; shift 2 ;;
        --profile) (($# >= 2)) || die "--profile needs a value"; profile="$2"; shift 2 ;;
        --target-dir) (($# >= 2)) || die "--target-dir needs a value"; target_dir="$2"; shift 2 ;;
        --env) mode="env"; shift ;;
        --check-build) mode="check"; shift ;;
        --) shift; (($#)) || die "-- needs a command after it"; mode="exec"; break ;;
        -h|--help) sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown argument '$1' (try --help)" ;;
    esac
done

# The Mac's own target: what cargo builds for when nothing says otherwise.
host_target() {
    case "$(uname -m)" in
        arm64) echo "aarch64-apple-darwin" ;;
        x86_64) echo "x86_64-apple-darwin" ;;
        *) die "unknown architecture $(uname -m); pass --target" ;;
    esac
}

# The wrapped command's own `--target` (cargo takes it as `--target X` or `--target=X`; the words
# after a second `--` are not cargo's). Several, all alike, are one. The value is empty if there
# is none.
command_target=""
if [[ "$mode" == "exec" ]]; then
    words=("$@")
    n=${#words[@]}
    i=0
    while ((i < n)); do
        word="${words[$i]}"
        found=""
        case "$word" in
            --) break ;;
            --target)
                ((i + 1 < n)) || die "the command ends with --target and no value"
                found="${words[$((i + 1))]}"
                i=$((i + 1))
                ;;
            --target=*) found="${word#--target=}" ;;
        esac
        if [[ -n "$found" ]]; then
            if [[ -n "$command_target" && "$command_target" != "$found" ]]; then
                die "the command builds for two targets ('$command_target' and '$found'); one archive is verified at a time"
            fi
            command_target="$found"
        fi
        i=$((i + 1))
    done
    # What cargo would build for: its own --target, else CARGO_BUILD_TARGET, else the host.
    effective="${command_target:-${CARGO_BUILD_TARGET:-$(host_target)}}"
    if [[ -z "$target" ]]; then
        target="$effective"
    elif [[ "$target" != "$effective" ]]; then
        die "the command builds for '$effective' (its --target, \$CARGO_BUILD_TARGET, or this Mac), but the archive being verified is for '$target'. Pass the same target to both"
    fi
fi

if [[ -z "$target" ]]; then
    target="$(host_target)"
fi
if [[ "$target" == "all" ]]; then
    [[ "$mode" == "verify" ]] || die "--target all only verifies; pick one target for --env, --check-build or a command"
    targets=(aarch64-apple-darwin x86_64-apple-darwin)
else
    pinned_sha256 "$target" >/dev/null || die "no pin for target '$target' (aarch64-apple-darwin, x86_64-apple-darwin or all)"
    targets=("$target")
fi

command -v shasum >/dev/null || die "shasum not found"
command -v awk >/dev/null || die "awk not found"

# --- Cargo.lock must still say what we pinned --------------------------------------------------
lock="$root/Cargo.lock"
[[ -f "$lock" ]] || die "$lock not found"
lock_field() {
    awk -v want="$1" '
        /^name = / { inpkg = ($0 == "name = \"skia-bindings\""); next }
        inpkg && $1 == want { gsub(/"/, "", $3); print $3 }' "$lock"
}
lock_version="$(lock_field version)" || die "cannot read $lock"
lock_checksum="$(lock_field checksum)" || die "cannot read $lock"
if [[ "$lock_version" != "$pinned_version" || "$lock_checksum" != "$pinned_crate_checksum" ]]; then
    die "Cargo.lock has skia-bindings '${lock_version:-none}' (checksum '${lock_checksum:-none}'), the pin is $pinned_version ($pinned_crate_checksum). skia-bindings moved: update the archive names and hashes in this script deliberately (docs/packaging.md, \"Skia binary verification\")"
fi

# --- things that would make the build ignore the archive ---------------------------------------
# What the crate's build script reads (skia-bindings 0.157.0: build.rs and build_support/). It
# looks only whether the variable is SET, not what it holds, so an empty value counts: `${!var+x}`
# says "set" for an empty variable too. (SKIA_DEBUG and DOCS_RS are read as "set and not 0".)
# SKIA_BINARIES_URL is the one this script sets itself; one set to something else is refused below.
for var in FORCE_SKIA_BUILD FORCE_SKIA_BINARIES_DOWNLOAD SKIA_SOURCE_DIR SKIA_LIBRARY_SEARCH_PATH \
    SKIA_USE_SYSTEM_LIBRARIES SKIA_GN_ARGS SKIA_GN_COMMAND SKIA_NINJA_COMMAND SKIA_BUILD_DEFINES; do
    if [[ -n "${!var+x}" ]]; then
        die "$var is set (even an empty value counts); it makes skia-bindings build Skia itself or pick another archive, not the pinned one. Unset it"
    fi
done
for var in SKIA_DEBUG DOCS_RS; do
    if [[ -n "${!var+x}" && "${!var}" != "0" ]]; then
        die "$var is set; the pin covers the release archive only. Unset it"
    fi
done
# The same variables can come from cargo's own configuration (`[env]` in .cargo/config.toml, here,
# in a parent folder, or in $CARGO_HOME): look for the names in those files.
config_files=("${CARGO_HOME:-$HOME/.cargo}/config.toml" "${CARGO_HOME:-$HOME/.cargo}/config")
config_dir="$root"
while :; do
    config_files+=("$config_dir/.cargo/config.toml" "$config_dir/.cargo/config")
    [[ "$config_dir" == "/" ]] && break
    config_dir="$(dirname "$config_dir")"
done
for config in "${config_files[@]}"; do
    [[ -f "$config" ]] || continue
    if grep -Eq 'SKIA_(SOURCE_DIR|LIBRARY_SEARCH_PATH|USE_SYSTEM_LIBRARIES|GN_ARGS|GN_COMMAND|NINJA_COMMAND|BUILD_DEFINES|DEBUG|BINARIES_URL)|FORCE_SKIA_(BUILD|BINARIES_DOWNLOAD)' "$config"; then
        die "$config names a variable that changes where skia-bindings gets Skia; the pin would not be what is built. Remove it from there"
    fi
done

# --- fetch / verify ----------------------------------------------------------------------------
sha256_of() {
    local sum
    sum="$(shasum -a 256 "$1")" || die "cannot hash $1"
    echo "${sum%% *}"
}

mkdir -p "$cache" || die "cannot create the cache folder $cache"
cache="$(cd "$cache" && pwd)" || die "cannot enter the cache folder $cache"

# Verifies (fetching if needed) the archive of target $1; sets `fetched` to its path. Not run in
# a command substitution: a failure here ends the script (in a subshell `set -e` would not).
fetched=""
fetch_verified() {
    local t="$1" name want file got
    name="$(archive_name "$t")" || die "cannot name the archive of $t"
    want="$(pinned_sha256 "$t")" || die "no pin for $t"
    file="$cache/$name"
    fetched=""

    if [[ -e "$file" ]]; then
        got="$(sha256_of "$file")" || die "cannot hash $file"
        [[ "$got" == "$want" ]] || die "$file does not match the pin: expected $want, got $got. Not deleting it: move it away and run again to fetch a fresh copy, and find out why it changed"
        log "$t: cached archive matches the pin ($file)"
    else
        command -v curl >/dev/null || die "curl not found"
        part="$(mktemp "$cache/$name.part.XXXXXX")" || die "cannot make a temporary file in $cache"
        log "$t: downloading $release_url/$name"
        # In the background and waited for, so that a signal reaches this script at once (the
        # trap above stops curl and removes the temporary file) and not after the download.
        curl -fL -sS --proto '=https' --tlsv1.2 -o "$part" "$release_url/$name" &
        curl_pid=$!
        if ! wait "$curl_pid"; then
            curl_pid=""
            die "$t: download failed (offline, or the release no longer has the file)"
        fi
        curl_pid=""
        got="$(sha256_of "$part")" || die "cannot hash the download"
        if [[ "$got" != "$want" ]]; then
            mv -f "$part" "$file.rejected" || die "$t: cannot keep the rejected download"
            part=""
            die "$t: the download does not match the pin: expected $want, got $got. Kept as $file.rejected for inspection; nothing was installed"
        fi
        chmod 644 "$part" || die "$t: cannot set the mode of the download"
        mv "$part" "$file" || die "$t: cannot move the download into place at $file"
        part=""
        log "$t: downloaded, matches the pin ($file)"
    fi
    [[ -f "$file" ]] || die "$t: $file is not a file after verifying it"
    fetched="$file"
}

files=()
for t in "${targets[@]}"; do
    fetch_verified "$t"
    files+=("$fetched")
done

# --- what the build script said ----------------------------------------------------------------
# The text the skia-bindings build script printed in the newest build of $1 (target) in profile
# $2 under target directory $3. Older cargo keeps it in build/skia-bindings-<hash>/output, newer
# in build/skia-bindings/<hash>/run/stdout. Empty (and failure) if there is none.
build_script_output() {
    local t="$1" p="$2" dir="$3" build newest="" candidate
    build="$dir/$t/$p/build"
    for candidate in "$build"/skia-bindings-*/output "$build"/skia-bindings/*/run/stdout; do
        [[ -f "$candidate" ]] || continue
        if [[ -z "$newest" || "$candidate" -nt "$newest" ]]; then
            newest="$candidate"
        fi
    done
    [[ -n "$newest" ]] || return 1
    echo "$newest"
}

check_build() {
    local archive="$1" output
    output="$(build_script_output "$target" "$profile" "$target_dir")" ||
        die "no skia-bindings build output under $target_dir/$target/$profile/build: nothing was built there, or by a cargo that keeps it elsewhere. Cannot say which Skia was linked"
    log "$target: build script output: $output"
    grep -qx "DOWNLOAD AND INSTALL SUCCEEDED" "$output" ||
        die "the skia-bindings build ($output) did not install a downloaded Skia archive: it may have built Skia from source. Do not ship this build"
    grep -qxF "  FROM: file://$archive" "$output" ||
        die "the skia-bindings build ($output) did not take the verified archive ($archive): its source line is '$(grep -F '  FROM: ' "$output" | head -n 1)'. Do not ship this build"
    if grep -Eq '^(STARTING A FULL BUILD|STARTING OFFLINE BUILD|STARTING BIND AGAINST SYSTEM SKIA|DOWNLOAD AND INSTALL FAILED|DOWNLOAD OR UNPACK FAILED|DELETING THE CACHED DOWNLOAD)' "$output"; then
        die "the skia-bindings build ($output) reports a failed download or a build from source. Do not ship this build"
    fi
    log "$target: the build linked the verified archive"
}

case "$mode" in
    verify)
        printf '%s\n' "${files[@]}"
        ;;
    check)
        check_build "${files[0]}"
        ;;
    env | exec)
        file="${files[0]}"
        [[ "$file" != *"'"* ]] || die "the cache path contains a quote: $file"
        url="file://$file"
        if [[ -n "${SKIA_BINARIES_URL:-}" && "$SKIA_BINARIES_URL" != "$url" ]]; then
            die "SKIA_BINARIES_URL is already set to '$SKIA_BINARIES_URL'; unset it so the verified archive is used"
        fi
        if [[ "$mode" == "env" ]]; then
            echo "export SKIA_BINARIES_URL='$url'"
        else
            export SKIA_BINARIES_URL="$url"
            exec "$@"
        fi
        ;;
esac
