#!/usr/bin/env bash
# Builds and tests fdcx-pool inside rust:1.96-bookworm. Mounts: /q = coins/fdcx/quarantine (read-only: the pinned
# fdcx-hash tarball, ab0d3b0 = what fdcx-core 7c60184 pins), /work = coins/fdcx (read-only), /out = output folder,
# /usr/local/cargo/registry = crate cache volume (btf-cargo: serde_json, same lock as aura-pool), /target = cargo target.
#   1. libfdcxhash.a: fdcx-hash's own sources (fdcxhash.cpp, 3rdParty/blake3.c, keccak.c) with the flags of its
#      CMakeLists (C++11, defaults) + our csrc/shim.cpp, so the pool hashes exactly as the node does.
#   2. cargo build + test, binaries to /out/dist.
# Run with --network none (crates come from the btf-cargo volume).
set -euo pipefail
TAR=${TAR:-fdcx-hash-ab0d3b0.tar.gz}
SHA=${SHA:-29db4b02716bb9826e10b703b65c8c38912307041feb3b9dd9c339ff8a0ee59f}
echo "$SHA  /q/$TAR" | sha256sum -c -
rm -rf /tmp/fh && mkdir -p /tmp/fh/obj /tmp/fh/lib
tar -xzf /q/$TAR -C /tmp/fh
cd /tmp/fh/fdcx-hash
F="-O3 -fPIC -DNDEBUG"
g++ -std=c++11 $F -c fdcxhash.cpp -o /tmp/fh/obj/fdcxhash.o
gcc $F -c 3rdParty/blake3.c -o /tmp/fh/obj/blake3.o
gcc $F -c 3rdParty/keccak.c -o /tmp/fh/obj/keccak.o
g++ -std=c++11 $F -I/tmp/fh/fdcx-hash -c /work/fdcx-pool/csrc/shim.cpp -o /tmp/fh/obj/shim.o
ar rcs /tmp/fh/lib/libfdcxhash.a /tmp/fh/obj/*.o
echo "libfdcxhash.a: $(ls /tmp/fh/obj | wc -l) objects"
export CARGO_TARGET_DIR=/target FDCXHASH_LIB_DIR=/tmp/fh/lib
rm -rf /tmp/pool && mkdir -p /tmp/pool && cp -r /work/fdcx-pool /tmp/pool/fdcx-pool && cd /tmp/pool/fdcx-pool
cargo build --release --offline
cargo test --release --offline -- --nocapture
mkdir -p /out/dist && cp /target/release/fdcx-pool /out/dist/
sha256sum /out/dist/fdcx-pool
