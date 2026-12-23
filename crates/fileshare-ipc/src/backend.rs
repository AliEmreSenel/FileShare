//! The async [`Backend`] trait shared by `IpcBackend` and `EmbeddedBackend`.

use crate::{
    error::{codes, IpcError, Result},
    protocol::{
        methods, AcceptParams, AllowMeteredParams, BlipAcceptParams, BlipDeviceInfo,
        BlipInteropLevel, BlipLoginCompleteParams, BlipLoginRequestCodeParams, BlipLoginResult,
        BlipRequestCodeResult, BlipSearchParams, BlipSendParams, BlipSetLevelParams, BlipStatus,
        BlipTransferSummary, CancelParams, CodeCreateParams, CodeCreateResult, CodePairParams,
        CodeRevokeParams, ConfigGetParams, ConfigSetParams, PeerParams, PeerResult, PeersAddParams,
        PeersBlockParams, PeersUpdateParams, QrImportParams, QrMineResult, RejectParams,
        RpcRequest, SendParams, SendResult, SetLimitParams, SetPriorityParams, StatusResult,
        TransferIdParams,
    },
};
use async_trait::async_trait;
use fileshare_core::{
    discovery::PeerRecord,
    engine::{Event, TransferMap, TransferSummary},
    id::PeerId,
    manifest::TransferId,
    store::{FilePriority, PeerEntry},
    transport::Address,
};
use std::path::PathBuf;
use tokio::sync::broadcast;

/// UI-facing backend interface mirroring the IPC method table in `docs/IPC.md`.
///
/// Implemented by [`crate::IpcBackend`] (talking to `fileshared` over local IPC)
/// and [`crate::EmbeddedBackend`] (wrapping an in-process [`fileshare_core::engine::Node`]).
#[async_trait]
pub trait Backend: Send + Sync + 'static {
    async fn status(&self) -> Result<StatusResult>;
    async fn subscribe(&self) -> Result<broadcast::Receiver<Event>>;
    /// For a backend in another process: `true` while connected to it.
    /// `None` when the connection can't drop (in-process) or isn't watched.
    fn connection_state(&self) -> Option<tokio::sync::watch::Receiver<bool>> {
        None
    }
    async fn transfers_list(&self) -> Result<Vec<TransferSummary>>;
    async fn transfers_get(&self, id: TransferId) -> Result<TransferSummary>;
    /// The transfer as one bar of chunk states (empty if unknown, e.g. Blip).
    async fn transfers_map(&self, _id: TransferId) -> Result<TransferMap> {
        Ok(TransferMap::default())
    }
    async fn send(
        &self,
        to: String,
        paths: Vec<PathBuf>,
        message: Option<String>,
    ) -> Result<TransferId>;
    async fn send_as(
        &self,
        to: String,
        paths: Vec<PathBuf>,
        message: Option<String>,
        _from_identity: Option<String>,
    ) -> Result<TransferId> {
        self.send(to, paths, message).await
    }
    async fn accept(
        &self,
        id: TransferId,
        files: Option<Vec<u32>>,
        dest_dir: Option<PathBuf>,
    ) -> Result<()>;
    async fn reject(&self, id: TransferId, reason: Option<String>) -> Result<()>;
    async fn pause(&self, id: TransferId) -> Result<()>;
    async fn resume(&self, id: TransferId) -> Result<()>;
    async fn retry(&self, id: TransferId) -> Result<()>;
    /// This transfer's own speed limit (bytes per second; `None` = none).
    async fn transfers_set_limit(&self, _id: TransferId, _limit: Option<u64>) -> Result<()> {
        Err(IpcError::Protocol(
            "speed limits aren't available here".into(),
        ))
    }
    /// Download priority of some files of an incoming transfer.
    async fn transfers_set_priority(
        &self,
        _id: TransferId,
        _files: Vec<u32>,
        _priority: FilePriority,
    ) -> Result<()> {
        Err(IpcError::Protocol(
            "file priorities aren't available here".into(),
        ))
    }
    /// Let a transfer use a metered network (or stop letting it).
    async fn transfers_allow_metered(&self, _id: TransferId, _allow: bool) -> Result<()> {
        Err(IpcError::Protocol(
            "metered network settings aren't available here".into(),
        ))
    }
    /// Network and disk activity of the process doing the transfers,
    /// one sample per second, the last `seconds` of them.
    async fn activity(
        &self,
        seconds: usize,
    ) -> Result<fileshare_core::engine::activity::ActivitySnapshot> {
        Ok(fileshare_core::engine::activity::meter().snapshot(seconds))
    }
    async fn cancel(&self, id: TransferId, reason: Option<String>) -> Result<()>;
    async fn remove(&self, id: TransferId) -> Result<()>;
    async fn peers_list(&self) -> Result<Vec<PeerEntry>>;
    async fn peers_update(&self, params: PeersUpdateParams) -> Result<()>;
    async fn peers_add(
        &self,
        peer: PeerId,
        addresses: Vec<Address>,
        name: Option<String>,
    ) -> Result<()>;
    async fn peers_nearby(&self) -> Result<Vec<PeerRecord>>;
    /// Forget a contact (see [`fileshare_core::engine::Node::remove_peer`]).
    async fn peers_remove(&self, _peer: PeerId) -> Result<()> {
        Err(IpcError::Protocol(
            "removing contacts isn't available here".into(),
        ))
    }
    /// Block or unblock a device.
    async fn peers_block(&self, _peer: PeerId, _blocked: bool) -> Result<()> {
        Err(IpcError::Protocol("blocking isn't available here".into()))
    }
    async fn code_create(&self, ttl_secs: Option<u64>) -> Result<CodeCreateResult>;
    async fn code_pair(&self, code: String) -> Result<PeerId>;
    /// Withdraw a code from `code_create` that is no longer wanted.
    async fn code_revoke(&self, _code: String) -> Result<()> {
        Ok(())
    }
    async fn qr_mine(&self) -> Result<String>;
    async fn qr_import(&self, uri: String) -> Result<PeerId>;
    async fn config_get(&self, key: Option<String>) -> Result<serde_json::Value>;
    async fn config_set(&self, key: String, value: serde_json::Value) -> Result<serde_json::Value>;
    async fn shutdown(&self) -> Result<()>;

    /// Non-RPC metadata hook used by IPC framing to mark Blip transfers/events.
    fn blip_transfer_meta(&self, _id: TransferId) -> Option<(String, String)> {
        None
    }

    async fn blip_status(&self) -> Result<BlipStatus>;
    async fn blip_login_request_code(
        &self,
        email: String,
        device_name: Option<String>,
    ) -> Result<BlipRequestCodeResult>;
    async fn blip_login_complete(&self, code: String) -> Result<BlipLoginResult>;
    async fn blip_logout(&self) -> Result<()>;
    async fn blip_contacts(&self) -> Result<Vec<BlipDeviceInfo>>;
    /// Add or remove a Blip account as a contact on the Blip server. Blip
    /// only exposes our devices and online presence to accounts we have added
    /// as contacts.
    async fn blip_set_contact(&self, _user_id: String, _add: bool) -> Result<()> {
        Err(IpcError::Protocol(
            "Blip contacts are not supported here".into(),
        ))
    }
    async fn blip_search(&self, query: String, limit: Option<u32>) -> Result<Vec<BlipDeviceInfo>>;
    async fn blip_send(&self, to: String, paths: Vec<PathBuf>) -> Result<TransferId>;
    async fn blip_accept(&self, id: TransferId, dest: Option<PathBuf>) -> Result<()>;
    async fn blip_reject(&self, id: TransferId) -> Result<()>;
    async fn blip_pause(&self, id: TransferId) -> Result<()>;
    async fn blip_resume(&self, id: TransferId) -> Result<()>;
    async fn blip_cancel(&self, id: TransferId) -> Result<()>;
    async fn blip_transfers(&self) -> Result<Vec<BlipTransferSummary>>;
    async fn blip_set_level(&self, level: BlipInteropLevel) -> Result<BlipStatus>;

    /// Methods outside the core set, served by an extension handler
    /// (`relay.*`, ...). Unknown methods end up here.
    async fn call_ext(
        &self,
        method: &str,
        _params: serde_json::Value,
    ) -> Result<serde_json::Value> {
        Err(IpcError::Rpc {
            code: codes::METHOD_NOT_FOUND,
            message: format!("unknown method {method:?}"),
        })
    }
}

pub(crate) fn annotate_transfer_json(
    val: &mut serde_json::Value,
    id: TransferId,
    backend: &dyn Backend,
) {
    if let Some((user_id, device_id)) = backend.blip_transfer_meta(id) {
        if let Some(obj) = val.as_object_mut() {
            obj.insert("protocol".into(), serde_json::Value::String("blip".into()));
            obj.insert("blip_user_id".into(), serde_json::Value::String(user_id));
            obj.insert(
                "blip_device_id".into(),
                serde_json::Value::String(device_id),
            );
        }
    }
}

pub(crate) fn parse_params<T: serde::de::DeserializeOwned>(val: &serde_json::Value) -> Result<T> {
    let normalized = if val.is_null() {
        serde_json::Value::Object(serde_json::Map::new())
    } else {
        val.clone()
    };
    serde_json::from_value(normalized).map_err(|e| IpcError::InvalidParams(e.to_string()))
}

/// Dispatch a parsed JSON-RPC request against a [`Backend`].
pub async fn dispatch_rpc(
    backend: &dyn Backend,
    req: &RpcRequest,
) -> std::result::Result<serde_json::Value, (i64, String)> {
    let res = dispatch_inner(backend, req).await;
    res.map_err(|e| e.to_rpc_code_and_message())
}

pub(crate) async fn dispatch_inner(
    backend: &dyn Backend,
    req: &RpcRequest,
) -> Result<serde_json::Value> {
    match req.method.as_str() {
        methods::STATUS => {
            let r = backend.status().await?;
            Ok(serde_json::to_value(r)?)
        }
        methods::SUBSCRIBE => {
            // Connection loop handles attaching the event stream; verify backend supports it.
            let _ = backend.subscribe().await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::TRANSFERS_LIST => {
            let r = backend.transfers_list().await?;
            let mut items = Vec::with_capacity(r.len());
            for t in r {
                let mut v = serde_json::to_value(&t)?;
                annotate_transfer_json(&mut v, t.id, backend);
                items.push(v);
            }
            Ok(serde_json::Value::Array(items))
        }
        methods::TRANSFERS_MAP => {
            let p: TransferIdParams = parse_params(&req.params)?;
            Ok(serde_json::to_value(backend.transfers_map(p.id).await?)?)
        }
        methods::TRANSFERS_GET => {
            let p: TransferIdParams = parse_params(&req.params)?;
            let r = backend.transfers_get(p.id).await?;
            let mut v = serde_json::to_value(&r)?;
            annotate_transfer_json(&mut v, r.id, backend);
            Ok(v)
        }
        methods::SEND => {
            let p: SendParams = parse_params(&req.params)?;
            let id = backend
                .send_as(p.to, p.paths, p.message, p.from_identity)
                .await?;
            Ok(serde_json::to_value(SendResult { id })?)
        }
        methods::ACCEPT => {
            let p: AcceptParams = parse_params(&req.params)?;
            backend.accept(p.id, p.files, p.dest_dir).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::REJECT => {
            let p: RejectParams = parse_params(&req.params)?;
            backend.reject(p.id, p.reason).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::PAUSE => {
            let p: TransferIdParams = parse_params(&req.params)?;
            backend.pause(p.id).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::RESUME => {
            let p: TransferIdParams = parse_params(&req.params)?;
            backend.resume(p.id).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::RETRY => {
            let p: TransferIdParams = parse_params(&req.params)?;
            backend.retry(p.id).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::TRANSFERS_SET_LIMIT => {
            let p: SetLimitParams = parse_params(&req.params)?;
            backend
                .transfers_set_limit(p.id, p.limit.filter(|&l| l > 0))
                .await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::TRANSFERS_SET_PRIORITY => {
            let p: SetPriorityParams = parse_params(&req.params)?;
            backend
                .transfers_set_priority(p.id, p.files, p.priority)
                .await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::TRANSFERS_ALLOW_METERED => {
            let p: AllowMeteredParams = parse_params(&req.params)?;
            backend.transfers_allow_metered(p.id, p.allow).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::ACTIVITY_GET => {
            let p: crate::protocol::ActivityParams = parse_params(&req.params)?;
            let snap = backend.activity(p.seconds.unwrap_or(60)).await?;
            Ok(serde_json::to_value(snap)?)
        }
        methods::CANCEL => {
            let p: CancelParams = parse_params(&req.params)?;
            backend.cancel(p.id, p.reason).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::REMOVE => {
            let p: TransferIdParams = parse_params(&req.params)?;
            backend.remove(p.id).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::PEERS_LIST => {
            let r = backend.peers_list().await?;
            Ok(serde_json::to_value(r)?)
        }
        methods::PEERS_UPDATE => {
            let p: PeersUpdateParams = parse_params(&req.params)?;
            backend.peers_update(p).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::PEERS_ADD => {
            let p: PeersAddParams = parse_params(&req.params)?;
            backend.peers_add(p.peer, p.addresses, p.name).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::PEERS_NEARBY => {
            let r = backend.peers_nearby().await?;
            Ok(serde_json::to_value(r)?)
        }
        methods::PEERS_REMOVE => {
            let p: PeerParams = parse_params(&req.params)?;
            backend.peers_remove(p.peer).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::PEERS_BLOCK => {
            let p: PeersBlockParams = parse_params(&req.params)?;
            backend.peers_block(p.peer, p.blocked).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::CODE_REVOKE => {
            let p: CodeRevokeParams = parse_params(&req.params)?;
            backend.code_revoke(p.code).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::CODE_CREATE => {
            let p: CodeCreateParams = parse_params(&req.params)?;
            let r = backend.code_create(p.ttl_secs).await?;
            Ok(serde_json::to_value(r)?)
        }
        methods::CODE_PAIR => {
            let p: CodePairParams = parse_params(&req.params)?;
            let peer = backend.code_pair(p.code).await?;
            Ok(serde_json::to_value(PeerResult { peer })?)
        }
        methods::QR_MINE => {
            let uri = backend.qr_mine().await?;
            Ok(serde_json::to_value(QrMineResult { uri })?)
        }
        methods::QR_IMPORT => {
            let p: QrImportParams = parse_params(&req.params)?;
            let peer = backend.qr_import(p.uri).await?;
            Ok(serde_json::to_value(PeerResult { peer })?)
        }
        methods::CONFIG_GET => {
            let p: ConfigGetParams = parse_params(&req.params)?;
            backend.config_get(p.key).await
        }
        methods::CONFIG_SET => {
            let p: ConfigSetParams = parse_params(&req.params)?;
            backend.config_set(p.key, p.value).await
        }
        methods::SHUTDOWN => {
            backend.shutdown().await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::BLIP_STATUS => {
            let r = backend.blip_status().await?;
            Ok(serde_json::to_value(r)?)
        }
        methods::BLIP_LOGIN_REQUEST_CODE => {
            let p: BlipLoginRequestCodeParams = parse_params(&req.params)?;
            let r = backend
                .blip_login_request_code(p.email, p.device_name)
                .await?;
            Ok(serde_json::to_value(r)?)
        }
        methods::BLIP_LOGIN_COMPLETE => {
            let p: BlipLoginCompleteParams = parse_params(&req.params)?;
            let r = backend.blip_login_complete(p.code).await?;
            Ok(serde_json::to_value(r)?)
        }
        methods::BLIP_LOGOUT => {
            backend.blip_logout().await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::BLIP_CONTACTS => {
            let r = backend.blip_contacts().await?;
            Ok(serde_json::to_value(r)?)
        }
        methods::BLIP_SET_CONTACT => {
            #[derive(serde::Deserialize)]
            struct P {
                user_id: String,
                add: bool,
            }
            let p: P = parse_params(&req.params)?;
            backend.blip_set_contact(p.user_id, p.add).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::BLIP_SEARCH => {
            let p: BlipSearchParams = parse_params(&req.params)?;
            let r = backend.blip_search(p.query, p.limit).await?;
            Ok(serde_json::to_value(r)?)
        }
        methods::BLIP_SEND => {
            let p: BlipSendParams = parse_params(&req.params)?;
            let id = backend.blip_send(p.to, p.paths).await?;
            Ok(serde_json::to_value(SendResult { id })?)
        }
        methods::BLIP_ACCEPT => {
            let p: BlipAcceptParams = parse_params(&req.params)?;
            backend.blip_accept(p.id, p.dest).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::BLIP_REJECT => {
            let p: TransferIdParams = parse_params(&req.params)?;
            backend.blip_reject(p.id).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::BLIP_PAUSE => {
            let p: TransferIdParams = parse_params(&req.params)?;
            backend.blip_pause(p.id).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::BLIP_RESUME => {
            let p: TransferIdParams = parse_params(&req.params)?;
            backend.blip_resume(p.id).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::BLIP_CANCEL => {
            let p: TransferIdParams = parse_params(&req.params)?;
            backend.blip_cancel(p.id).await?;
            Ok(serde_json::Value::Bool(true))
        }
        methods::BLIP_TRANSFERS => {
            let r = backend.blip_transfers().await?;
            Ok(serde_json::to_value(r)?)
        }
        methods::BLIP_SET_LEVEL => {
            let p: BlipSetLevelParams = parse_params(&req.params)?;
            let r = backend.blip_set_level(p.level).await?;
            Ok(serde_json::to_value(r)?)
        }
        other => backend.call_ext(other, req.params.clone()).await,
    }
}
