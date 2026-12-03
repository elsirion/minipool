use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;

use anyhow::Result;
use axum::middleware;
use axum::routing::MethodRouter;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{Html, IntoResponse, Redirect},
    routing::{get, post},
    Json, Router,
};
use bitcoincore_rpc::bitcoin::{
    consensus::encode::deserialize_hex, consensus::serialize, Amount, BlockHash, Transaction,
    TxOut, Txid,
};
use bitcoincore_rpc::{Auth, Client, RpcApi};
use clap::Parser;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use tower_http::trace::TraceLayer;
use tracing::{info, warn};

use self::metrics::track_metrics;

#[cfg(test)]
mod fixtures;
mod metrics;

/// Confirmation targets for fee estimation offered by mempool.space and blockstream.info
const CONFIRMATION_TARGETS: &[u16] = &[
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 144,
    504, 1008,
];

/// Maximum transaction hex size (~400KB transaction = 800KB hex)
/// Bitcoin consensus limit is 400KB for standard transactions
const MAX_TX_HEX_SIZE: usize = 800_000;

/// Check if an RPC error indicates a "not found" condition
fn is_not_found_error(e: &bitcoincore_rpc::Error) -> bool {
    let msg = e.to_string().to_lowercase();
    msg.contains("not found")
        || msg.contains("no such")
        || msg.contains("block height out of range")
        || msg.contains("not yet in block")
}

/// Handle RPC errors consistently, distinguishing "not found" from other errors
fn handle_rpc_error(
    e: bitcoincore_rpc::Error,
    resource_type: &str,
    resource_id: &str,
) -> (StatusCode, &'static str) {
    if is_not_found_error(&e) {
        warn!("{} not found {}: {}", resource_type, resource_id, e);
        match resource_type {
            "Block" => (StatusCode::NOT_FOUND, "Block not found"),
            "Transaction" => (StatusCode::NOT_FOUND, "Transaction not found"),
            _ => (StatusCode::NOT_FOUND, "Resource not found"),
        }
    } else {
        warn!("RPC error getting {} {}: {}", resource_type, resource_id, e);
        (StatusCode::INTERNAL_SERVER_ERROR, "RPC error")
    }
}

/// Handle task join errors (panics/cancellations)
fn handle_task_error<E: std::fmt::Display>(e: E, operation: &str) -> (StatusCode, &'static str) {
    warn!("Task failed during {}: {}", operation, e);
    (StatusCode::INTERNAL_SERVER_ERROR, "Internal error")
}

/// Esplora-compatible transaction status
#[derive(Serialize)]
struct TxStatus {
    confirmed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_height: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_time: Option<u64>,
}

impl TxStatus {
    /// Build TxStatus from transaction info and block height
    fn from_tx_info(
        tx_info: &bitcoincore_rpc::json::GetRawTransactionResult,
        block_height: Option<u64>,
    ) -> Self {
        Self::new(
            tx_info.blockhash.as_ref(),
            block_height,
            tx_info.blocktime.map(|t| t as u64),
        )
    }

    /// Build TxStatus from the block the transaction was confirmed in, if any
    fn new(
        block_hash: Option<&BlockHash>,
        block_height: Option<u64>,
        block_time: Option<u64>,
    ) -> Self {
        if let Some(block_hash) = block_hash {
            TxStatus {
                confirmed: true,
                block_height,
                block_hash: Some(block_hash.to_string()),
                block_time,
            }
        } else {
            TxStatus {
                confirmed: false,
                block_height: None,
                block_hash: None,
                block_time: None,
            }
        }
    }
}

/// Esplora-compatible transaction input
#[derive(Serialize)]
struct TxVin {
    txid: String,
    vout: u32,
    scriptsig: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    scriptsig_asm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    witness: Option<Vec<String>>,
    sequence: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    prevout: Option<TxPrevout>,
    is_coinbase: bool,
}

/// Previous output information
#[derive(Serialize)]
struct TxPrevout {
    scriptpubkey: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    scriptpubkey_asm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scriptpubkey_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scriptpubkey_address: Option<String>,
    value: u64,
}

/// Esplora-compatible transaction output
#[derive(Serialize)]
struct TxVout {
    scriptpubkey: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    scriptpubkey_asm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scriptpubkey_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scriptpubkey_address: Option<String>,
    value: u64,
}

/// Esplora-compatible transaction response
#[derive(Serialize)]
struct TxResponse {
    txid: String,
    version: i32,
    locktime: u32,
    size: usize,
    weight: usize,
    /// Fee in satoshis. Esplora clients require this field, so it is 0 when
    /// the prevout data needed to calculate it is unavailable.
    fee: u64,
    vin: Vec<TxVin>,
    vout: Vec<TxVout>,
    status: TxStatus,
}

/// The parts of bitcoind's `getrawtransaction <txid> 2` result that we use.
///
/// Everything consensus-relevant is taken from `hex`, the remaining fields
/// only supply what the serialized transaction does not contain.
#[derive(Deserialize)]
struct RpcTx {
    hex: String,
    #[serde(default)]
    vin: Vec<RpcVin>,
    #[serde(default)]
    vout: Vec<RpcVout>,
    /// Only present if bitcoind has the block's undo data
    #[serde(default, with = "bitcoincore_rpc::bitcoin::amount::serde::as_btc::opt")]
    fee: Option<Amount>,
    blockhash: Option<BlockHash>,
    blocktime: Option<u64>,
}

#[derive(Deserialize)]
struct RpcVin {
    #[serde(rename = "scriptSig")]
    script_sig: Option<RpcScriptSig>,
    /// Only present if bitcoind has the block's undo data
    prevout: Option<RpcPrevout>,
}

#[derive(Deserialize)]
struct RpcScriptSig {
    asm: String,
}

#[derive(Deserialize)]
struct RpcPrevout {
    #[serde(with = "bitcoincore_rpc::bitcoin::amount::serde::as_btc")]
    value: Amount,
    #[serde(rename = "scriptPubKey")]
    script_pub_key: RpcScriptPubKey,
}

#[derive(Deserialize)]
struct RpcVout {
    #[serde(rename = "scriptPubKey")]
    script_pub_key: RpcScriptPubKey,
}

#[derive(Deserialize)]
struct RpcScriptPubKey {
    hex: String,
    asm: Option<String>,
    address: Option<String>,
    #[serde(rename = "type")]
    type_: Option<String>,
}

/// Translate bitcoind's script type names to the ones used by esplora
fn esplora_script_type(bitcoind_type: &str) -> &str {
    match bitcoind_type {
        "pubkey" => "p2pk",
        "pubkeyhash" => "p2pkh",
        "scripthash" => "p2sh",
        "witness_v0_keyhash" => "v0_p2wpkh",
        "witness_v0_scripthash" => "v0_p2wsh",
        "witness_v1_taproot" => "v1_p2tr",
        "nulldata" => "op_return",
        "nonstandard" => "unknown",
        other => other,
    }
}

impl TxPrevout {
    fn from_rpc(prevout: &RpcPrevout) -> Self {
        let script = &prevout.script_pub_key;
        TxPrevout {
            scriptpubkey: script.hex.clone(),
            scriptpubkey_asm: script.asm.clone(),
            scriptpubkey_type: script
                .type_
                .as_deref()
                .map(|t| esplora_script_type(t).to_owned()),
            scriptpubkey_address: script.address.clone(),
            value: prevout.value.to_sat(),
        }
    }

    /// Fallback for when bitcoind did not supply the prevout: only the fields
    /// that can be read off the spent output itself are filled in.
    fn from_tx_out(tx_out: &TxOut) -> Self {
        TxPrevout {
            scriptpubkey: hex::encode(tx_out.script_pubkey.as_bytes()),
            scriptpubkey_asm: None,
            scriptpubkey_type: None,
            scriptpubkey_address: None,
            value: tx_out.value.to_sat(),
        }
    }
}

impl TxResponse {
    /// Build the esplora transaction object.
    ///
    /// `parents` holds the transactions spent by `tx` and is consulted for
    /// inputs bitcoind did not supply a prevout for. If a prevout cannot be
    /// found either way it is omitted and the fee is reported as 0.
    fn new(
        rpc_tx: &RpcTx,
        tx: &Transaction,
        block_height: Option<u64>,
        parents: &HashMap<Txid, Transaction>,
    ) -> Self {
        let vin: Vec<TxVin> = tx
            .input
            .iter()
            .enumerate()
            .map(|(idx, input)| {
                let rpc_vin = rpc_tx.vin.get(idx);
                let is_coinbase = input.previous_output.is_null();
                let prevout = rpc_vin
                    .and_then(|vin| vin.prevout.as_ref())
                    .map(TxPrevout::from_rpc)
                    .or_else(|| {
                        parents
                            .get(&input.previous_output.txid)?
                            .output
                            .get(input.previous_output.vout as usize)
                            .map(TxPrevout::from_tx_out)
                    });
                TxVin {
                    txid: input.previous_output.txid.to_string(),
                    vout: input.previous_output.vout,
                    scriptsig: hex::encode(input.script_sig.as_bytes()),
                    scriptsig_asm: rpc_vin
                        .and_then(|vin| vin.script_sig.as_ref())
                        .map(|script_sig| script_sig.asm.clone()),
                    witness: (!input.witness.is_empty())
                        .then(|| input.witness.iter().map(hex::encode).collect()),
                    sequence: input.sequence.0,
                    prevout,
                    is_coinbase,
                }
            })
            .collect();

        let vout: Vec<TxVout> = tx
            .output
            .iter()
            .enumerate()
            .map(|(idx, output)| {
                let script = rpc_tx.vout.get(idx).map(|vout| &vout.script_pub_key);
                TxVout {
                    scriptpubkey: hex::encode(output.script_pubkey.as_bytes()),
                    scriptpubkey_asm: script.and_then(|s| s.asm.clone()),
                    scriptpubkey_type: script
                        .and_then(|s| s.type_.as_deref())
                        .map(|t| esplora_script_type(t).to_owned()),
                    scriptpubkey_address: script.and_then(|s| s.address.clone()),
                    value: output.value.to_sat(),
                }
            })
            .collect();

        let fee = match rpc_tx.fee {
            Some(fee) => fee.to_sat(),
            None if tx.is_coinbase() => 0,
            None => {
                let input_value = vin
                    .iter()
                    .map(|input| input.prevout.as_ref().map(|prevout| prevout.value))
                    .sum::<Option<u64>>();
                let output_value = vout.iter().map(|output| output.value).sum::<u64>();
                match input_value.and_then(|value| value.checked_sub(output_value)) {
                    Some(fee) => fee,
                    None => {
                        warn!(
                            "Could not determine fee of tx {}, reporting 0",
                            tx.compute_txid()
                        );
                        0
                    }
                }
            }
        };

        TxResponse {
            txid: tx.compute_txid().to_string(),
            version: tx.version.0,
            locktime: tx.lock_time.to_consensus_u32(),
            size: tx.total_size(),
            weight: tx.weight().to_wu() as usize,
            fee,
            vin,
            vout,
            status: TxStatus::new(rpc_tx.blockhash.as_ref(), block_height, rpc_tx.blocktime),
        }
    }
}

/// Fetch a transaction from bitcoind and convert it to esplora's format
fn get_tx_response_blocking(
    rpc: &Client,
    txid: &Txid,
) -> Result<TxResponse, bitcoincore_rpc::Error> {
    // Verbosity 2 includes the fee and the spent outputs for confirmed
    // transactions (Bitcoin Core 25+, older versions treat it like 1)
    let rpc_tx: RpcTx = rpc.call(
        "getrawtransaction",
        &[serde_json::json!(txid), serde_json::json!(2)],
    )?;
    let tx: Transaction = deserialize_hex(&rpc_tx.hex).map_err(|e| {
        bitcoincore_rpc::Error::ReturnedError(format!("invalid transaction hex: {e}"))
    })?;

    let block_height = rpc_tx.blockhash.as_ref().and_then(|block_hash| {
        rpc.get_block_header_info(block_hash)
            .ok()
            .map(|info| info.height as u64)
    });

    // bitcoind leaves out the prevouts of unconfirmed transactions (and of
    // confirmed ones if it lacks the undo data), look the spent transactions
    // up ourselves in that case
    let mut parents = HashMap::new();
    let mut unavailable_parents = Vec::new();
    for (idx, input) in tx.input.iter().enumerate() {
        let parent_txid = input.previous_output.txid;
        if input.previous_output.is_null()
            || rpc_tx.vin.get(idx).is_some_and(|vin| vin.prevout.is_some())
            || parents.contains_key(&parent_txid)
            || unavailable_parents.contains(&parent_txid)
        {
            continue;
        }
        match rpc.get_raw_transaction(&parent_txid, None) {
            Ok(parent) => {
                parents.insert(parent_txid, parent);
            }
            Err(e) => {
                warn!("Could not fetch {parent_txid} spent by {txid}: {e}");
                unavailable_parents.push(parent_txid);
            }
        }
    }

    Ok(TxResponse::new(&rpc_tx, &tx, block_height, &parents))
}

/// Esplora-compatible merkle proof response
#[derive(Serialize)]
struct MerkleProofResponse {
    block_height: u64,
    merkle: Vec<String>,
    pos: usize,
}

/// Esplora-compatible block response
#[derive(Serialize)]
struct BlockResponse {
    id: String,
    height: u64,
    version: i32,
    timestamp: u64,
    bits: u32,
    nonce: u32,
    merkle_root: String,
    tx_count: usize,
    size: usize,
    weight: usize,
    previousblockhash: Option<String>,
}

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Config {
    /// Bitcoin RPC URL
    #[arg(long, env = "BITCOIN_RPC_URL")]
    bitcoin_rpc_url: String,

    /// Bitcoin RPC username
    #[arg(long, env = "BITCOIN_RPC_USER")]
    bitcoin_rpc_user: String,

    /// Bitcoin RPC password
    #[arg(long, env = "BITCOIN_RPC_PASS")]
    bitcoin_rpc_pass: String,

    /// Bind address for the HTTP server
    #[arg(long, env = "BIND_ADDR", default_value = "127.0.0.1:3000")]
    bind_addr: SocketAddr,

    #[arg(
        long,
        env = "PROMETHEUS_BIND_ADDR",
        default_value = "[::]:3001",
        help = "Prometheus address to bind/listen to"
    )]
    prometheus_bind_addr: SocketAddr,
}

#[derive(Clone)]
struct AppState {
    rpc: Arc<Client>,
    routes: Arc<Vec<RouteInfo>>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let config = Config::parse();
    info!(
        "Starting minipool with config: bitcoin-rpc-user={:?}, bitcoin-rpc-url={:?}",
        config.bitcoin_rpc_user, config.bitcoin_rpc_url
    );

    let metrics_server = metrics::start_metrics_server(config.prometheus_bind_addr);
    let main_server = start_main_server(config);

    tokio::try_join!(metrics_server, main_server)?;
    Ok(())
}

async fn start_main_server(config: Config) -> Result<()> {
    let rpc = Client::new(
        &config.bitcoin_rpc_url,
        Auth::UserPass(config.bitcoin_rpc_user, config.bitcoin_rpc_pass),
    )?;

    let routes = vec![
        RouteInfo::new("/health", "Useful for health check", get(get_tip_height)),
        RouteInfo::new(
            "/api/blocks/tip/height",
            "Get the current blockchain tip height.",
            get(get_tip_height),
        ),
        RouteInfo::new(
            "/api/blocks/tip/hash",
            "Get the best block hash.",
            get(get_tip_hash),
        ),
        RouteInfo::new(
            "/api/block-height/{height}",
            "Get the block hash for a specific height.",
            get(get_block_by_height),
        ),
        RouteInfo::new(
            "/api/fee-estimates",
            "Get fee estimates for different confirmation targets.",
            get(get_fee_estimates),
        ),
        RouteInfo::new(
            "/api/block/{hash}/raw",
            "Get the raw block data for a specific block hash.",
            get(get_block_raw),
        ),
        RouteInfo::new(
            "/api/block/{hash}/header",
            "Get the block header as hex for a specific block hash.",
            get(get_block_header),
        ),
        RouteInfo::new(
            "/api/block/{hash}",
            "Get block information for a specific block hash.",
            get(get_block_info),
        ),
        RouteInfo::new(
            "/api/tx/{txid}",
            "Get transaction information for a specific txid.",
            get(get_transaction),
        ),
        RouteInfo::new(
            "/api/tx/{txid}/raw",
            "Get the raw transaction as binary data for a specific txid.",
            get(get_tx_raw),
        ),
        RouteInfo::new(
            "/api/tx/{txid}/status",
            "Get transaction confirmation status.",
            get(get_tx_status),
        ),
        RouteInfo::new(
            "/api/tx/{txid}/merkle-proof",
            "Get merkle proof for a transaction (JSON format).",
            get(get_tx_merkle_proof),
        ),
        RouteInfo::new(
            "/api/tx/{txid}/merkleblock-proof",
            "Get merkle inclusion proof for a transaction (binary format).",
            get(get_tx_merkleblock_proof),
        ),
        RouteInfo::new_post(
            "/api/tx",
            "Broadcast a raw transaction (hex-encoded in body).",
            post(broadcast_transaction),
        ),
    ];

    let state = AppState {
        rpc: Arc::new(rpc),
        routes: Arc::new(routes.clone()),
    };

    let mut app = Router::new().route("/", get(index));

    // Add all routes from the routes vec
    for route in routes {
        app = app.route(route.path, route.handler);
    }

    let app = app
        .fallback(fallback)
        .layer(TraceLayer::new_for_http())
        .route_layer(middleware::from_fn(track_metrics))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(config.bind_addr).await?;
    info!("Listening on {}", config.bind_addr);
    axum::serve(listener, app).await?;

    Ok(())
}

async fn get_tip_height(State(state): State<AppState>) -> impl IntoResponse {
    let rpc = state.rpc.clone();
    match tokio::task::spawn_blocking(move || rpc.get_block_count()).await {
        Ok(Ok(height)) => (StatusCode::OK, height.to_string()).into_response(),
        Ok(Err(e)) => {
            warn!("RPC error getting tip height: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "RPC error").into_response()
        }
        Err(e) => handle_task_error(e, "get tip height").into_response(),
    }
}

/// GET /api/blocks/tip/hash - Get the best block hash
async fn get_tip_hash(State(state): State<AppState>) -> impl IntoResponse {
    let rpc = state.rpc.clone();
    match tokio::task::spawn_blocking(move || rpc.get_best_block_hash()).await {
        Ok(Ok(hash)) => (StatusCode::OK, hash.to_string()).into_response(),
        Ok(Err(e)) => {
            warn!("RPC error getting tip hash: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "RPC error").into_response()
        }
        Err(e) => handle_task_error(e, "get tip hash").into_response(),
    }
}

async fn get_block_by_height(
    State(state): State<AppState>,
    Path(height): Path<u64>,
) -> impl IntoResponse {
    let rpc = state.rpc.clone();
    match tokio::task::spawn_blocking(move || rpc.get_block_hash(height)).await {
        Ok(Ok(hash)) => (StatusCode::OK, hash.to_string()).into_response(),
        Ok(Err(e)) => handle_rpc_error(e, "Block", &height.to_string()).into_response(),
        Err(e) => handle_task_error(e, "get block by height").into_response(),
    }
}

/// Convert fee rate from Bitcoin Core format (BTC/kB) to esplora format (sat/vB)
fn btc_per_kb_to_sat_per_vb(fee_rate: bitcoincore_rpc::bitcoin::Amount) -> f64 {
    // BTC/kB to sat/vB: multiply by 100_000_000 (sats/BTC), divide by 1000 (bytes/kB)
    // Simplified: sat/kB / 1000 = sat/vB
    fee_rate.to_sat() as f64 / 1000.0
}

fn get_fee_rate_blocking(rpc: &Client, blocks: u16) -> Result<Option<f64>, bitcoincore_rpc::Error> {
    let estimate = rpc.estimate_smart_fee(blocks, None)?;
    Ok(estimate.fee_rate.map(btc_per_kb_to_sat_per_vb))
}

async fn get_fee_estimates(State(state): State<AppState>) -> impl IntoResponse {
    let rpc = state.rpc.clone();
    match tokio::task::spawn_blocking(move || {
        let estimates: BTreeMap<String, f64> = CONFIRMATION_TARGETS
            .iter()
            .filter_map(|&blocks| {
                match get_fee_rate_blocking(&rpc, blocks) {
                    Ok(Some(fee)) => Some((blocks.to_string(), fee)),
                    Ok(None) => None, // No estimate available, skip this target
                    Err(e) => {
                        warn!("Error getting fee estimate for {} blocks: {}", blocks, e);
                        None
                    }
                }
            })
            .collect();
        Ok::<_, bitcoincore_rpc::Error>(estimates)
    })
    .await
    {
        Ok(Ok(estimates)) => Json(estimates).into_response(),
        Ok(Err(e)) => {
            warn!("RPC error getting fee estimates: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "RPC error").into_response()
        }
        Err(e) => handle_task_error(e, "get fee estimates").into_response(),
    }
}

async fn get_block_raw(
    State(state): State<AppState>,
    Path(hash): Path<String>,
) -> impl IntoResponse {
    match BlockHash::from_str(&hash) {
        Ok(block_hash) => {
            let rpc = state.rpc.clone();
            match tokio::task::spawn_blocking(move || rpc.get_block(&block_hash)).await {
                Ok(Ok(block)) => {
                    let bytes = serialize(&block);
                    (
                        StatusCode::OK,
                        [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
                        bytes,
                    )
                        .into_response()
                }
                Ok(Err(e)) => handle_rpc_error(e, "Block", &hash).into_response(),
                Err(e) => handle_task_error(e, "get raw block").into_response(),
            }
        }
        Err(e) => {
            warn!("Invalid block hash: {}: {}", hash, e);
            (StatusCode::BAD_REQUEST, "Invalid block hash").into_response()
        }
    }
}

/// GET /api/block/{hash}/header - Get block header as hex
async fn get_block_header(
    State(state): State<AppState>,
    Path(hash): Path<String>,
) -> impl IntoResponse {
    match BlockHash::from_str(&hash) {
        Ok(block_hash) => {
            let rpc = state.rpc.clone();
            match tokio::task::spawn_blocking(move || rpc.get_block_header(&block_hash)).await {
                Ok(Ok(header)) => {
                    let header_bytes = serialize(&header);
                    (StatusCode::OK, hex::encode(header_bytes)).into_response()
                }
                Ok(Err(e)) => handle_rpc_error(e, "Block", &hash).into_response(),
                Err(e) => handle_task_error(e, "get block header").into_response(),
            }
        }
        Err(e) => {
            warn!("Invalid block hash: {}: {}", hash, e);
            (StatusCode::BAD_REQUEST, "Invalid block hash").into_response()
        }
    }
}

/// GET /api/block/{hash} - Get block information in esplora format
async fn get_block_info(
    State(state): State<AppState>,
    Path(hash): Path<String>,
) -> impl IntoResponse {
    match BlockHash::from_str(&hash) {
        Ok(block_hash) => {
            let rpc = state.rpc.clone();
            match tokio::task::spawn_blocking(move || {
                let block_info = rpc.get_block_info(&block_hash)?;
                let block_header = rpc.get_block_header(&block_hash)?;
                Ok::<_, bitcoincore_rpc::Error>((block_info, block_header))
            })
            .await
            {
                Ok(Ok((info, header))) => {
                    let response = BlockResponse {
                        id: info.hash.to_string(),
                        height: info.height as u64,
                        version: header.version.to_consensus(),
                        timestamp: header.time as u64,
                        bits: header.bits.to_consensus(),
                        nonce: header.nonce,
                        merkle_root: header.merkle_root.to_string(),
                        tx_count: info.n_tx,
                        size: info.size,
                        weight: info.weight,
                        previousblockhash: info.previousblockhash.map(|h| h.to_string()),
                    };
                    Json(response).into_response()
                }
                Ok(Err(e)) => handle_rpc_error(e, "Block", &hash).into_response(),
                Err(e) => handle_task_error(e, "get block info").into_response(),
            }
        }
        Err(e) => {
            warn!("Invalid block hash: {}: {}", hash, e);
            (StatusCode::BAD_REQUEST, "Invalid block hash").into_response()
        }
    }
}

/// GET /api/tx/{txid} - Get transaction information in esplora format
async fn get_transaction(
    State(state): State<AppState>,
    Path(txid): Path<String>,
) -> impl IntoResponse {
    match Txid::from_str(&txid) {
        Ok(tx_id) => {
            let rpc = state.rpc.clone();
            match tokio::task::spawn_blocking(move || get_tx_response_blocking(&rpc, &tx_id)).await
            {
                Ok(Ok(response)) => Json(response).into_response(),
                Ok(Err(e)) => handle_rpc_error(e, "Transaction", &txid).into_response(),
                Err(e) => handle_task_error(e, "get transaction").into_response(),
            }
        }
        Err(e) => {
            warn!("Invalid txid: {}: {}", txid, e);
            (StatusCode::BAD_REQUEST, "Invalid txid").into_response()
        }
    }
}

/// GET /api/tx/{txid}/raw - Get the raw transaction as binary data
async fn get_tx_raw(State(state): State<AppState>, Path(txid): Path<String>) -> impl IntoResponse {
    match Txid::from_str(&txid) {
        Ok(tx_id) => {
            let rpc = state.rpc.clone();
            match tokio::task::spawn_blocking(move || {
                let tx_hex = rpc.get_raw_transaction_hex(&tx_id, None)?;
                hex::decode(tx_hex).map_err(|e| {
                    bitcoincore_rpc::Error::ReturnedError(format!("invalid transaction hex: {e}"))
                })
            })
            .await
            {
                Ok(Ok(bytes)) => (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
                    bytes,
                )
                    .into_response(),
                Ok(Err(e)) => handle_rpc_error(e, "Transaction", &txid).into_response(),
                Err(e) => handle_task_error(e, "get raw transaction").into_response(),
            }
        }
        Err(e) => {
            warn!("Invalid txid: {}: {}", txid, e);
            (StatusCode::BAD_REQUEST, "Invalid txid").into_response()
        }
    }
}

/// GET /api/tx/{txid}/status - Get transaction confirmation status
async fn get_tx_status(
    State(state): State<AppState>,
    Path(txid): Path<String>,
) -> impl IntoResponse {
    match Txid::from_str(&txid) {
        Ok(tx_id) => {
            let rpc = state.rpc.clone();
            match tokio::task::spawn_blocking(move || {
                let tx_info = rpc.get_raw_transaction_info(&tx_id, None)?;
                let block_height = if let Some(ref block_hash) = tx_info.blockhash {
                    rpc.get_block_header_info(block_hash)
                        .ok()
                        .map(|info| info.height as u64)
                } else {
                    None
                };
                Ok::<_, bitcoincore_rpc::Error>((tx_info, block_height))
            })
            .await
            {
                Ok(Ok((tx_info, block_height))) => {
                    let status = TxStatus::from_tx_info(&tx_info, block_height);
                    Json(status).into_response()
                }
                Ok(Err(e)) => handle_rpc_error(e, "Transaction", &txid).into_response(),
                Err(e) => handle_task_error(e, "get transaction status").into_response(),
            }
        }
        Err(e) => {
            warn!("Invalid txid: {}: {}", txid, e);
            (StatusCode::BAD_REQUEST, "Invalid txid").into_response()
        }
    }
}

/// Compute merkle proof for a transaction at given position in a list of txids
fn compute_merkle_proof(txids: &[Txid], pos: usize) -> Vec<String> {
    use bitcoincore_rpc::bitcoin::hashes::{sha256d, Hash, HashEngine};

    if txids.is_empty() || pos >= txids.len() {
        return vec![];
    }

    // Txid::to_byte_array() returns bytes in internal/consensus order
    // For merkle tree computation in Bitcoin, we use these directly
    let mut hashes: Vec<[u8; 32]> = txids.iter().map(|txid| txid.to_byte_array()).collect();

    let mut proof = Vec::new();
    let mut idx = pos;

    // Build merkle tree level by level
    while hashes.len() > 1 {
        // Get sibling hash for proof
        let sibling_idx = if idx.is_multiple_of(2) {
            idx + 1
        } else {
            idx - 1
        };
        let sibling = if sibling_idx < hashes.len() {
            hashes[sibling_idx]
        } else {
            // Odd number of elements, duplicate last one
            hashes[idx]
        };

        // Reverse bytes from internal to display order for JSON output
        let mut display_hash = sibling;
        display_hash.reverse();
        proof.push(hex::encode(display_hash));

        // Compute next level - hash pairs together
        let mut next_level = Vec::new();
        for chunk in hashes.chunks(2) {
            let left = &chunk[0];
            let right = if chunk.len() > 1 {
                &chunk[1]
            } else {
                &chunk[0]
            };

            let mut engine = sha256d::Hash::engine();
            engine.input(left);
            engine.input(right);
            let hash = sha256d::Hash::from_engine(engine);
            next_level.push(hash.to_byte_array());
        }
        hashes = next_level;
        idx /= 2;
    }

    proof
}

/// GET /api/tx/{txid}/merkle-proof - Get merkle proof in JSON format
async fn get_tx_merkle_proof(
    State(state): State<AppState>,
    Path(txid): Path<String>,
) -> impl IntoResponse {
    match Txid::from_str(&txid) {
        Ok(tx_id) => {
            let rpc = state.rpc.clone();
            match tokio::task::spawn_blocking(move || {
                // Get transaction info to find block hash
                let tx_info = rpc.get_raw_transaction_info(&tx_id, None)?;

                let block_hash = match tx_info.blockhash {
                    Some(hash) => hash,
                    None => {
                        return Err(bitcoincore_rpc::Error::JsonRpc(
                            bitcoincore_rpc::jsonrpc::Error::Rpc(
                                bitcoincore_rpc::jsonrpc::error::RpcError {
                                    code: -5,
                                    message: "Transaction not yet in block".to_string(),
                                    data: None,
                                },
                            ),
                        ))
                    }
                };

                // Get block info for height and txids
                let block_info = rpc.get_block_info(&block_hash)?;

                // Find position of tx in block
                let pos = block_info
                    .tx
                    .iter()
                    .position(|t| *t == tx_id)
                    .ok_or_else(|| {
                        bitcoincore_rpc::Error::JsonRpc(bitcoincore_rpc::jsonrpc::Error::Rpc(
                            bitcoincore_rpc::jsonrpc::error::RpcError {
                                code: -5,
                                message: "Transaction not found in block".to_string(),
                                data: None,
                            },
                        ))
                    })?;

                // Compute merkle proof
                let merkle = compute_merkle_proof(&block_info.tx, pos);

                Ok::<_, bitcoincore_rpc::Error>(MerkleProofResponse {
                    block_height: block_info.height as u64,
                    merkle,
                    pos,
                })
            })
            .await
            {
                Ok(Ok(response)) => Json(response).into_response(),
                Ok(Err(e)) => handle_rpc_error(e, "Transaction", &txid).into_response(),
                Err(e) => handle_task_error(e, "get merkle proof").into_response(),
            }
        }
        Err(e) => {
            warn!("Invalid txid: {}: {}", txid, e);
            (StatusCode::BAD_REQUEST, "Invalid txid").into_response()
        }
    }
}

/// GET /api/tx/{txid}/merkleblock-proof - Get merkle inclusion proof
async fn get_tx_merkleblock_proof(
    State(state): State<AppState>,
    Path(txid): Path<String>,
) -> impl IntoResponse {
    match Txid::from_str(&txid) {
        Ok(tx_id) => {
            let rpc = state.rpc.clone();
            match tokio::task::spawn_blocking(move || rpc.get_tx_out_proof(&[tx_id], None)).await {
                Ok(Ok(proof)) => {
                    // Return hex-encoded merkle block proof
                    (StatusCode::OK, hex::encode(proof)).into_response()
                }
                Ok(Err(e)) => {
                    // Special case: tx might exist but not be confirmed yet
                    if is_not_found_error(&e) {
                        warn!("Merkle proof unavailable for {}: {}", txid, e);
                        (
                            StatusCode::NOT_FOUND,
                            "Transaction not found or not in a block",
                        )
                            .into_response()
                    } else {
                        warn!("RPC error getting merkle proof for {}: {}", txid, e);
                        (StatusCode::INTERNAL_SERVER_ERROR, "RPC error").into_response()
                    }
                }
                Err(e) => handle_task_error(e, "get merkle proof").into_response(),
            }
        }
        Err(e) => {
            warn!("Invalid txid: {}: {}", txid, e);
            (StatusCode::BAD_REQUEST, "Invalid txid").into_response()
        }
    }
}

/// POST /api/tx - Broadcast a raw transaction
async fn broadcast_transaction(State(state): State<AppState>, body: String) -> impl IntoResponse {
    // The body should contain the raw transaction in hex format
    let tx_hex = body.trim();

    if tx_hex.is_empty() {
        return (StatusCode::BAD_REQUEST, "Empty transaction").into_response();
    }

    // Validate size to prevent DoS
    if tx_hex.len() > MAX_TX_HEX_SIZE {
        return (StatusCode::BAD_REQUEST, "Transaction too large").into_response();
    }

    // Validate it's valid hex
    if hex::decode(tx_hex).is_err() {
        return (StatusCode::BAD_REQUEST, "Invalid hex encoding").into_response();
    }

    let rpc = state.rpc.clone();
    let tx_hex_owned = tx_hex.to_string();

    match tokio::task::spawn_blocking(move || rpc.send_raw_transaction(tx_hex_owned)).await {
        Ok(Ok(txid)) => {
            // Return the txid as plain text (esplora format)
            (StatusCode::OK, txid.to_string()).into_response()
        }
        Ok(Err(e)) => {
            // Log detailed error but return generic message to avoid information leakage
            warn!("Failed to broadcast transaction: {}", e);
            (StatusCode::BAD_REQUEST, "Transaction rejected").into_response()
        }
        Err(e) => handle_task_error(e, "broadcast transaction").into_response(),
    }
}

#[derive(Clone)]
struct RouteInfo {
    path: &'static str,
    description: &'static str,
    method: &'static str,
    handler: MethodRouter<AppState, Infallible>,
}

impl RouteInfo {
    fn new(
        path: &'static str,
        description: &'static str,
        handler: MethodRouter<AppState, Infallible>,
    ) -> Self {
        Self {
            path,
            description,
            method: "GET",
            handler,
        }
    }

    fn new_post(
        path: &'static str,
        description: &'static str,
        handler: MethodRouter<AppState, Infallible>,
    ) -> Self {
        Self {
            path,
            description,
            method: "POST",
            handler,
        }
    }
}

async fn index(State(state): State<AppState>) -> impl IntoResponse {
    let mut routes_html = String::with_capacity(1024);
    for route in state.routes.iter() {
        write!(
            routes_html,
            r#"
            <div class="endpoint">
                <div class="path">{} {}</div>
                <p>{}</p>
            </div>
            "#,
            route.method, route.path, route.description
        )
        .expect("writing to string cannot fail");
    }

    Html(format!(
        r#"
        <!DOCTYPE html>
        <html>
        <head>
            <title>Minipool API Documentation</title>
            <style>
                body {{
                    font-family: system-ui, -apple-system, sans-serif;
                    max-width: 800px;
                    margin: 0 auto;
                    padding: 2rem;
                    line-height: 1.6;
                }}
                h1 {{ color: #2563eb; }}
                .endpoint {{
                    background: #f1f5f9;
                    padding: 1rem;
                    border-radius: 0.5rem;
                    margin: 1rem 0;
                }}
                .path {{ font-family: monospace; }}
            </style>
        </head>
        <body>
            <h1>Minipool API Endpoints</h1>
            {}
        </body>
        </html>
        "#,
        routes_html
    ))
}

async fn fallback() -> impl IntoResponse {
    Redirect::temporary("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoincore_rpc::bitcoin::consensus::deserialize;
    use std::str::FromStr;

    /// Block 100000
    const BLOCK_HASH: &str = "000000000003ba27aa200b1cecaad478d2b00432346c3f1f3986da1afd33e506";
    const BLOCK_HEADER_HEX: &str = "0100000050120119172a610421a6c3011dd330d9df07b63616c2cc1f1cd00200000000006657a9252aacd5c0b2940996ecff952228c3067cc38d4885efb5a4ac4247e9f337221b4d4c86041b0f2b5710";
    /// Coinbase transaction of block 100000
    const TXID: &str = "8c14f0db3df150123e6f3dbbf30f8b955a8249b62ac1d1ff16284aefa3d06d87";
    const TX_HEX: &str = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff08044c86041b020602ffffffff0100f2052a010000004341041b0e8c2567c12536aa13357b79a073dc4444acb83c4ec7a0e2f99dd7457516c5817242da796924ca4e99947d087fedf9ce467cb9f7c6287078f801df276fdf84ac00000000";
    const UNKNOWN_HASH: &str = "00000000000000000000000000000000000000000000000000000000deadbeef";

    /// Minimal stand-in for bitcoind's JSON-RPC interface: knows one block and
    /// one transaction and answers everything else like bitcoind does.
    async fn mock_bitcoind(Json(req): Json<serde_json::Value>) -> impl IntoResponse {
        let error = |code: i32, message: &str| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "result": null,
                    "error": { "code": code, "message": message },
                    "id": req["id"],
                })),
            )
        };

        // Both calls must ask for the non-verbose (hex) form
        let hex_requested = req["params"][1] == false;
        let result = match (req["method"].as_str(), req["params"][0].as_str()) {
            (Some("getblockheader"), Some(BLOCK_HASH)) if hex_requested => BLOCK_HEADER_HEX,
            (Some("getblockheader"), Some(_)) => return error(-5, "Block not found"),
            (Some("getrawtransaction"), Some(TXID)) if hex_requested => TX_HEX,
            (Some("getrawtransaction"), Some(TXID)) if req["params"][1] == 2 => {
                return (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "result": coinbase_rpc_tx(),
                        "error": null,
                        "id": req["id"],
                    })),
                )
            }
            (Some("getrawtransaction"), Some(_)) => {
                return error(
                    -5,
                    "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.",
                )
            }
            _ => return error(-32601, "Method not found"),
        };

        (
            StatusCode::OK,
            Json(serde_json::json!({ "result": result, "error": null, "id": req["id"] })),
        )
    }

    /// `getrawtransaction 2` result for the coinbase transaction of block
    /// 100000, without the block it is in to keep the mock small
    fn coinbase_rpc_tx() -> serde_json::Value {
        serde_json::json!({
            "txid": TXID,
            "hex": TX_HEX,
            "vin": [{ "coinbase": "044c86041b020602", "sequence": 4294967295u32 }],
            "vout": [{
                "value": 50.0,
                "n": 0,
                "scriptPubKey": {
                    "asm": "041b0e8c2567c12536aa13357b79a073dc4444acb83c4ec7a0e2f99dd7457516c5817242da796924ca4e99947d087fedf9ce467cb9f7c6287078f801df276fdf84 OP_CHECKSIG",
                    "hex": "41041b0e8c2567c12536aa13357b79a073dc4444acb83c4ec7a0e2f99dd7457516c5817242da796924ca4e99947d087fedf9ce467cb9f7c6287078f801df276fdf84ac",
                    "type": "pubkey"
                }
            }]
        })
    }

    /// Round trip a response through esplora-client's deserialization, like a
    /// client calling `get_tx_info` does
    fn to_esplora_tx(response: &TxResponse) -> esplora_client::Tx {
        serde_json::from_str(&serde_json::to_string(response).unwrap()).unwrap()
    }

    fn fixture_rpc_tx() -> (RpcTx, Transaction) {
        let rpc_tx: RpcTx = serde_json::from_str(fixtures::GETRAWTRANSACTION_VERBOSITY_2).unwrap();
        let tx = deserialize_hex(&rpc_tx.hex).unwrap();
        (rpc_tx, tx)
    }

    #[test]
    fn test_tx_response_matches_esplora_client() {
        let (rpc_tx, tx) = fixture_rpc_tx();
        let response = TxResponse::new(&rpc_tx, &tx, Some(900_000), &HashMap::new());
        let esplora_tx = to_esplora_tx(&response);

        assert_eq!(esplora_tx.to_tx(), tx);
        assert_eq!(esplora_tx.txid, tx.compute_txid());
        assert_eq!(esplora_tx.size, 473);
        assert_eq!(esplora_tx.weight, 980);
        assert_eq!(esplora_tx.fee, 2559);
        assert_eq!(
            esplora_tx.status,
            esplora_client::TxStatus {
                confirmed: true,
                block_height: Some(900_000),
                block_hash: Some(
                    "000000000000000000010538edbfd2d5b809a33dd83f284aeea41c6d0d96968a"
                        .parse()
                        .unwrap()
                ),
                block_time: Some(1749188499),
            }
        );
        let prevouts: Vec<_> = esplora_tx
            .vin
            .iter()
            .map(|vin| vin.prevout.as_ref().unwrap().value)
            .collect();
        assert_eq!(prevouts, [546, 2_200_692]);
        assert!(esplora_tx.vin.iter().all(|vin| !vin.is_coinbase));

        // Fields esplora-client does not look at
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["vin"][0]["prevout"]["scriptpubkey_type"], "v1_p2tr");
        assert_eq!(json["vout"][0]["scriptpubkey_type"], "p2pkh");
        assert_eq!(
            json["vout"][0]["scriptpubkey_address"],
            "16G1xYBbiNG78LSuZdMqp6tux5xvVp9Wxh"
        );
    }

    /// bitcoind supplies neither prevouts nor the fee for unconfirmed
    /// transactions
    fn without_prevouts(mut rpc_tx: RpcTx) -> RpcTx {
        rpc_tx.fee = None;
        rpc_tx.blockhash = None;
        rpc_tx.blocktime = None;
        for vin in &mut rpc_tx.vin {
            vin.prevout = None;
        }
        rpc_tx
    }

    #[test]
    fn test_tx_response_prevouts_from_parent_transactions() {
        let (rpc_tx, tx) = fixture_rpc_tx();
        // Stand-ins for the spent transactions, with the spent outputs in place
        let parents = tx
            .input
            .iter()
            .zip(&rpc_tx.vin)
            .map(|(input, rpc_vin)| {
                let prevout = rpc_vin.prevout.as_ref().unwrap();
                let spent = TxOut {
                    value: prevout.value,
                    script_pubkey: tx.output[1].script_pubkey.clone(),
                };
                let mut parent = tx.clone();
                parent.output = vec![spent; input.previous_output.vout as usize + 1];
                (input.previous_output.txid, parent)
            })
            .collect();

        let response = TxResponse::new(&without_prevouts(rpc_tx), &tx, None, &parents);
        let esplora_tx = to_esplora_tx(&response);

        assert_eq!(esplora_tx.to_tx(), tx);
        assert_eq!(esplora_tx.fee, 2559);
        assert!(!esplora_tx.status.confirmed);
        assert_eq!(esplora_tx.status.block_height, None);
        assert_eq!(
            esplora_tx.vin[1].prevout.as_ref().unwrap().scriptpubkey,
            tx.output[1].script_pubkey
        );
    }

    #[test]
    fn test_tx_response_without_any_prevout_data() {
        let (rpc_tx, tx) = fixture_rpc_tx();
        let response = TxResponse::new(&without_prevouts(rpc_tx), &tx, None, &HashMap::new());
        let esplora_tx = to_esplora_tx(&response);

        assert_eq!(esplora_tx.to_tx(), tx);
        assert_eq!(esplora_tx.fee, 0);
        assert!(esplora_tx.vin.iter().all(|vin| vin.prevout.is_none()));
    }

    #[tokio::test]
    async fn test_get_transaction_coinbase() {
        let state = mock_state().await;
        let (status, content_type, body) =
            into_parts(get_transaction(State(state), Path(TXID.to_string())).await).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type.as_deref(), Some("application/json"));
        let esplora_tx: esplora_client::Tx = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            esplora_tx.to_tx(),
            deserialize_hex::<Transaction>(TX_HEX).unwrap()
        );
        assert_eq!(esplora_tx.fee, 0);
        assert!(esplora_tx.vin[0].is_coinbase);
        assert_eq!(esplora_tx.vin[0].prevout, None);
        assert!(!esplora_tx.status.confirmed);
    }

    #[tokio::test]
    async fn test_get_transaction_error_statuses() {
        let state = mock_state().await;
        let (status, _, _) =
            into_parts(get_transaction(State(state.clone()), Path(UNKNOWN_HASH.to_string())).await)
                .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, _, _) =
            into_parts(get_transaction(State(state), Path("abc".to_string())).await).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    async fn mock_state() -> AppState {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, Router::new().route("/", post(mock_bitcoind)))
                .await
                .unwrap();
        });

        AppState {
            rpc: Arc::new(Client::new(&url, Auth::None).unwrap()),
            routes: Arc::new(vec![]),
        }
    }

    async fn into_parts(response: impl IntoResponse) -> (StatusCode, Option<String>, Vec<u8>) {
        let response = response.into_response();
        let status = response.status();
        let content_type = response
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap().to_owned());
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, content_type, body.to_vec())
    }

    #[tokio::test]
    async fn test_get_tx_raw_returns_binary_transaction() {
        let state = mock_state().await;
        let (status, content_type, body) =
            into_parts(get_tx_raw(State(state), Path(TXID.to_string())).await).await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_type.as_deref(), Some("application/octet-stream"));
        assert_eq!(body, hex::decode(TX_HEX).unwrap());
        // This is what esplora-client does with the response body
        let tx: Transaction = deserialize(&body).unwrap();
        assert_eq!(tx.compute_txid().to_string(), TXID);
    }

    #[tokio::test]
    async fn test_get_tx_raw_unknown_txid_is_not_found() {
        let state = mock_state().await;
        let (status, _, _) =
            into_parts(get_tx_raw(State(state), Path(UNKNOWN_HASH.to_string())).await).await;

        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_get_tx_raw_invalid_txid_is_bad_request() {
        let state = mock_state().await;
        for txid in ["abc", "zz", &TXID[..63], &format!("{TXID}00")] {
            let (status, _, _) =
                into_parts(get_tx_raw(State(state.clone()), Path(txid.to_string())).await).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "txid {txid:?}");
        }
    }

    #[tokio::test]
    async fn test_get_block_header_returns_hex_header() {
        let state = mock_state().await;
        let (status, content_type, body) =
            into_parts(get_block_header(State(state), Path(BLOCK_HASH.to_string())).await).await;

        assert_eq!(status, StatusCode::OK);
        assert!(content_type.unwrap().starts_with("text/plain"));
        assert_eq!(body, BLOCK_HEADER_HEX.as_bytes());
    }

    #[tokio::test]
    async fn test_get_block_header_error_statuses() {
        let state = mock_state().await;
        let (status, _, _) = into_parts(
            get_block_header(State(state.clone()), Path(UNKNOWN_HASH.to_string())).await,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, _, _) =
            into_parts(get_block_header(State(state), Path("abc".to_string())).await).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_compute_merkle_proof_block_100000() {
        // Block 100000 has 4 transactions
        // We test the merkle proof for the coinbase tx (position 0)
        // Expected proof from blockstream.info:
        // {"block_height":100000,"merkle":["fff2525b8931402dd09222c50775608f75787bd2b87e56995a7bdd30f79702c4","8e30899078ca1813be036a073bbf80b86cdddde1c96e9e9c99e9e3782df4ae49"],"pos":0}

        let txids: Vec<Txid> = vec![
            Txid::from_str("8c14f0db3df150123e6f3dbbf30f8b955a8249b62ac1d1ff16284aefa3d06d87")
                .unwrap(),
            Txid::from_str("fff2525b8931402dd09222c50775608f75787bd2b87e56995a7bdd30f79702c4")
                .unwrap(),
            Txid::from_str("6359f0868171b1d194cbee1af2f16ea598ae8fad666d9b012c8ed2b79a236ec4")
                .unwrap(),
            Txid::from_str("e9a66845e05d5abc0ad04ec80f774a7e585c6e8db975962d069a522137b80c1d")
                .unwrap(),
        ];

        // Test position 0 (coinbase tx)
        let proof = compute_merkle_proof(&txids, 0);
        assert_eq!(proof.len(), 2);
        assert_eq!(
            proof[0],
            "fff2525b8931402dd09222c50775608f75787bd2b87e56995a7bdd30f79702c4"
        );
        assert_eq!(
            proof[1],
            "8e30899078ca1813be036a073bbf80b86cdddde1c96e9e9c99e9e3782df4ae49"
        );
    }

    #[test]
    fn test_compute_merkle_proof_position_1() {
        // Test merkle proof for position 1 (second tx in block 100000)
        let txids: Vec<Txid> = vec![
            Txid::from_str("8c14f0db3df150123e6f3dbbf30f8b955a8249b62ac1d1ff16284aefa3d06d87")
                .unwrap(),
            Txid::from_str("fff2525b8931402dd09222c50775608f75787bd2b87e56995a7bdd30f79702c4")
                .unwrap(),
            Txid::from_str("6359f0868171b1d194cbee1af2f16ea598ae8fad666d9b012c8ed2b79a236ec4")
                .unwrap(),
            Txid::from_str("e9a66845e05d5abc0ad04ec80f774a7e585c6e8db975962d069a522137b80c1d")
                .unwrap(),
        ];

        let proof = compute_merkle_proof(&txids, 1);
        assert_eq!(proof.len(), 2);
        // At position 1, sibling is position 0 (the coinbase)
        assert_eq!(
            proof[0],
            "8c14f0db3df150123e6f3dbbf30f8b955a8249b62ac1d1ff16284aefa3d06d87"
        );
    }

    #[test]
    fn test_compute_merkle_proof_single_tx() {
        // Block with single transaction should have empty proof
        let txids: Vec<Txid> = vec![Txid::from_str(
            "8c14f0db3df150123e6f3dbbf30f8b955a8249b62ac1d1ff16284aefa3d06d87",
        )
        .unwrap()];

        let proof = compute_merkle_proof(&txids, 0);
        assert!(proof.is_empty());
    }

    #[test]
    fn test_compute_merkle_proof_two_txs() {
        // Block with two transactions
        let txids: Vec<Txid> = vec![
            Txid::from_str("8c14f0db3df150123e6f3dbbf30f8b955a8249b62ac1d1ff16284aefa3d06d87")
                .unwrap(),
            Txid::from_str("fff2525b8931402dd09222c50775608f75787bd2b87e56995a7bdd30f79702c4")
                .unwrap(),
        ];

        // Position 0 should have tx1 as sibling
        let proof = compute_merkle_proof(&txids, 0);
        assert_eq!(proof.len(), 1);
        assert_eq!(
            proof[0],
            "fff2525b8931402dd09222c50775608f75787bd2b87e56995a7bdd30f79702c4"
        );

        // Position 1 should have tx0 as sibling
        let proof = compute_merkle_proof(&txids, 1);
        assert_eq!(proof.len(), 1);
        assert_eq!(
            proof[0],
            "8c14f0db3df150123e6f3dbbf30f8b955a8249b62ac1d1ff16284aefa3d06d87"
        );
    }

    #[test]
    fn test_compute_merkle_proof_empty() {
        let txids: Vec<Txid> = vec![];
        let proof = compute_merkle_proof(&txids, 0);
        assert!(proof.is_empty());
    }

    #[test]
    fn test_compute_merkle_proof_out_of_bounds() {
        let txids: Vec<Txid> = vec![Txid::from_str(
            "8c14f0db3df150123e6f3dbbf30f8b955a8249b62ac1d1ff16284aefa3d06d87",
        )
        .unwrap()];

        // Position out of bounds should return empty
        let proof = compute_merkle_proof(&txids, 5);
        assert!(proof.is_empty());
    }

    #[test]
    fn test_btc_per_kb_to_sat_per_vb() {
        use bitcoincore_rpc::bitcoin::Amount;

        // 0.00001 BTC/kB = 1000 sat/kB = 1 sat/vB
        assert!(
            (btc_per_kb_to_sat_per_vb(Amount::from_btc(0.00001).unwrap()) - 1.0).abs() < 0.0001
        );

        // 0.0001 BTC/kB = 10000 sat/kB = 10 sat/vB
        assert!(
            (btc_per_kb_to_sat_per_vb(Amount::from_btc(0.0001).unwrap()) - 10.0).abs() < 0.0001
        );

        // 0.00001198 BTC/kB = 1198 sat/kB = 1.198 sat/vB (real example from blockstream)
        assert!(
            (btc_per_kb_to_sat_per_vb(Amount::from_btc(0.00001198).unwrap()) - 1.198).abs()
                < 0.0001
        );

        // 0.0005 BTC/kB = 50000 sat/kB = 50 sat/vB (high fee scenario)
        assert!(
            (btc_per_kb_to_sat_per_vb(Amount::from_btc(0.0005).unwrap()) - 50.0).abs() < 0.0001
        );

        // 0 BTC/kB = 0 sat/vB
        assert_eq!(
            btc_per_kb_to_sat_per_vb(Amount::from_btc(0.0).unwrap()),
            0.0
        );
    }
}
