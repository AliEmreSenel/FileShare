//! What the user chose for a module, kept next to its package.

use fileshare_core::store::write_atomic;
use fileshare_ipc::module::{Manifest, Need};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Choice {
    /// It may do whatever a module can.
    pub trusted: bool,
    /// The folders it may use, if it asks for any.
    pub folders: Vec<PathBuf>,
    /// One that changes files does so with all of them, not only with what
    /// it's picked for.
    pub always: bool,
    /// The link it came from, to look for newer versions,
    pub from: Option<String>,
    /// what that said of the version it had (its `ETag`),
    pub tag: Option<String>,
    /// and when it was last asked, in seconds since 1970.
    pub checked: u64,
    /// There's this version, which wants more than the one that's here.
    pub newer: Option<String>,
}

impl Default for Choice {
    fn default() -> Self {
        Self {
            trusted: false,
            folders: Vec::new(),
            always: true,
            from: None,
            tag: None,
            checked: 0,
            newer: None,
        }
    }
}

pub type Chosen = Arc<RwLock<Choice>>;

fn at(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.json"))
}

impl Choice {
    pub fn load(dir: &Path, id: &str) -> Self {
        let kept = std::fs::read(at(dir, id)).ok();
        let kept = kept.map(|text| serde_json::from_slice(&text));
        kept.and_then(Result::ok).unwrap_or_default()
    }

    pub fn save(&self, dir: &Path, id: &str) -> fileshare_ipc::Result<()> {
        std::fs::create_dir_all(dir)?;
        write_atomic(&at(dir, id), &serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }

    pub fn forget(dir: &Path, id: &str) {
        let _ = std::fs::remove_file(at(dir, id));
    }

    /// The module, with what it's really allowed.
    pub fn allows(&self, about: &Manifest) -> Manifest {
        let mut about = about.clone();
        if self.trusted {
            about.needs = Need::ALL.into();
            if about.service.is_none() {
                about.needs.retain(|n| *n != Need::Administrator);
            }
        }
        about
    }
}
