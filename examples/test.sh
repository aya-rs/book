#!/usr/bin/env bash

# Lints and builds every example workspace.
#
# Usage: ./test.sh [lint|build]...
#
# With no arguments, runs `lint` and then `build`. CI runs the two in parallel.
#
# The examples are independent cargo workspaces, but they resolve to the same
# dependencies (aya and friends from git, plus mostly the same crates.io
# crates), so they share one target directory per mode and compile those
# dependencies once rather than once per example. `lint` and `build` use
# separate target directories so they don't wait on each other's build lock.
#
# aya-build always builds the eBPF crate with `--release`, whatever the
# profile of the userspace crate, so both modes share one eBPF target directory
# and each example's eBPF object is built only once.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

target="${PWD}/target"
export AYA_BUILD_TARGET_DIR="${AYA_BUILD_TARGET_DIR:-${target}/aya-build}"

# Fail on warnings from rustc, clippy and cargo itself.
cargo_args=(--config 'build.warnings="deny"')

workspaces=()
for dir in */; do
  dir="${dir%/}"
  if [ -f "${dir}/Cargo.toml" ]; then
    workspaces+=("${dir}")
  fi
done

lint() {
  export CARGO_TARGET_DIR="${target}/lint"
  for dir in "${workspaces[@]}"; do
    (
      set -x
      cd "${dir}"
      cargo +nightly fmt --check
      # `-C panic=abort` because "unwinding panics are not supported without
      # std"; ebpf programs are `#[no_std]` binaries.
      cargo clippy "${cargo_args[@]}" -- -C panic=abort
      # The eBPF crates aren't default members: clippy has to check them for a
      # BPF target.
      cargo +nightly clippy "${cargo_args[@]}" --package '*-ebpf' \
        --target bpfel-unknown-none -Z build-std=core
    )
  done
}

# Only the dev profile, which the book's `cargo run` instructions use. The
# eBPF object embedded in the userspace binary is a release build either way,
# so a release build would only re-optimize the userspace code.
#
# Goes through the examples in reverse so that, when run alongside `lint`, the
# two build different examples' eBPF objects at the same time rather than one
# waiting on the other's.
build() {
  export CARGO_TARGET_DIR="${target}/build"
  for ((i = ${#workspaces[@]} - 1; i >= 0; i--)); do
    dir="${workspaces[i]}"
    (
      set -x
      cd "${dir}"
      cargo build "${cargo_args[@]}"
    )
  done
}

if [ $# -eq 0 ]; then
  set -- lint build
fi

for mode in "$@"; do
  case "${mode}" in
    lint | build) "${mode}" ;;
    *)
      echo "unknown mode: ${mode}" >&2
      exit 1
      ;;
  esac
done
