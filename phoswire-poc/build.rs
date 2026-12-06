//! Compiles `phoswire-ebpf` for the BPF target (with the nightly toolchain
//! and `bpf-linker`) and leaves the object in OUT_DIR for `include_bytes!`.
//!
//! With `AYA_BUILD_SKIP=1` the eBPF build is skipped and an empty object is
//! written instead, so the userspace code can be checked on a machine
//! without `bpf-linker`. Such a binary refuses to run.

use anyhow::{Context as _, anyhow};
use aya_build::Toolchain;
// Declared so cargo rebuilds when the eBPF crate changes; see Cargo.toml.
use phoswire_ebpf as _;

fn main() -> anyhow::Result<()> {
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").context("OUT_DIR")?);
    let skip = std::env::var("AYA_BUILD_SKIP").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    if skip {
        std::fs::write(out.join("phoswire-ebpf"), [])?;
    }

    let cargo_metadata::Metadata { packages, .. } = cargo_metadata::MetadataCommand::new()
        .no_deps()
        .exec()
        .context("MetadataCommand::exec")?;
    let ebpf = packages
        .into_iter()
        .find(|p| p.name.as_str() == "phoswire-ebpf")
        .ok_or_else(|| anyhow!("phoswire-ebpf package not found"))?;
    let root = ebpf
        .manifest_path
        .parent()
        .ok_or_else(|| anyhow!("no parent for {}", ebpf.manifest_path))?;
    aya_build::build_ebpf(
        [aya_build::Package { name: ebpf.name.as_str(), root_dir: root.as_str(), ..Default::default() }],
        Toolchain::default(),
    )
}
