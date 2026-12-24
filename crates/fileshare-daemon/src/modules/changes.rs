use crate::{
    config::DaemonConfig,
    module::{Module, Setup},
};
use async_trait::async_trait;
use fileshare_core::{
    engine::change::{Zstd, ZSTD},
    Result,
};
use fileshare_ipc::module::{Capability, Kind, Manifest};
use std::sync::Arc;

/// Compresses chunks on their way (`node.compress`). Other devices are told
/// when it's turned on or off.
pub struct Compression;

#[async_trait]
impl Module for Compression {
    fn about(&self) -> Manifest {
        Manifest::built_in(
            ZSTD,
            Kind::Change,
            "Compression",
            "Sends less of files that get smaller by it, with zstd.",
            &[Capability::Pack],
        )
    }
    fn on(&self, cfg: &DaemonConfig) -> bool {
        cfg.node.compress
    }
    async fn register(&self, setup: &mut Setup) -> Result<()> {
        setup.changers.add(Arc::new(Zstd));
        Ok(())
    }
}

/// Doesn't have sent what's here already (`node.dedup`). The engine does this
/// itself, as it knows of all the files.
pub struct Dedup;

#[async_trait]
impl Module for Dedup {
    fn about(&self) -> Manifest {
        Manifest::built_in(
            "dedup",
            Kind::Change,
            "Parts you have",
            "Copies parts of files that are on this device already, instead of having them sent.",
            &[Capability::Keep],
        )
    }
    fn on(&self, cfg: &DaemonConfig) -> bool {
        cfg.node.dedup
    }
    async fn register(&self, _: &mut Setup) -> Result<()> {
        Ok(())
    }
}
