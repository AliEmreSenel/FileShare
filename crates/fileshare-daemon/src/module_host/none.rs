//! In a browser there's nothing yet to run modules with. FileShare's own parts
//! are listed as elsewhere.

use crate::module::{BuiltIn, Main, Setup};
use async_trait::async_trait;
use fileshare_ipc::{
    codes,
    module::{self, Guest, View},
    IpcError, MethodHandler, Result,
};
use serde_json::{json, Value};
use std::{path::PathBuf, sync::Arc};

/// None of these can be run here.
#[derive(Clone)]
#[allow(dead_code)]
pub(crate) enum Runs {
    Here(Arc<dyn Guest>),
    Compiled(fn() -> Main),
}

struct Parts {
    cfg: Arc<std::sync::RwLock<crate::config::DaemonConfig>>,
    built_in: Vec<BuiltIn>,
}

pub(crate) fn host(setup: &mut Setup, _: Option<PathBuf>, _: Arc<crate::people::People>) {
    let parts = Parts {
        cfg: setup.config.clone(),
        built_in: std::mem::take(&mut setup.modules),
    };
    setup.methods("module.", Arc::new(parts));
}

#[async_trait]
impl MethodHandler for Parts {
    async fn call(&self, method: &str, _: Value) -> Result<Value> {
        match method {
            "module.list" => {
                let cfg = self.cfg.read().unwrap();
                let listed = self.built_in.iter().map(|b| {
                    let mut about = serde_json::to_value(b.module.about())?;
                    about["built_in"] = true.into();
                    about["on"] = b.module.on(&cfg).into();
                    about["helper"] = Value::Null;
                    about["view"] = json!(View::default());
                    Ok(about)
                });
                listed.collect()
            }
            "module.interface" => Ok(module::interface()),
            "module.can_add" => Ok(false.into()),
            other => Err(IpcError::Rpc {
                code: codes::METHOD_NOT_FOUND,
                message: format!("unknown method {other:?}"),
            }),
        }
    }
}
