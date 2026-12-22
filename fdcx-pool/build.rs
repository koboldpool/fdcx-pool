// Links libfdcxhash.a: FDCXHash (fdcx-hash ab0d3b0, MPL-2.0: FishHash with the FDCX seed) + csrc/shim.cpp, built by
// scripts/build-pool.sh from the pinned source. FDCXHASH_LIB_DIR points at the directory holding libfdcxhash.a.
fn main() {
    let dir = std::env::var("FDCXHASH_LIB_DIR").unwrap_or_else(|_| "/out".into());
    println!("cargo:rerun-if-env-changed=FDCXHASH_LIB_DIR");
    println!("cargo:rustc-link-search=native={dir}");
    println!("cargo:rustc-link-lib=static=fdcxhash");
    println!("cargo:rustc-link-lib=dylib=stdc++");
}
