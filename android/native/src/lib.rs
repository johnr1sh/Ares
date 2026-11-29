#![deny(unsafe_code)]

use ares_core::{run_peer_with_shutdown, PeerConfig, PeerRuntimeStatus, ReceiptPolicy};
use jni::{
    objects::{JByteArray, JObject, JString},
    sys::jstring,
    JNIEnv,
};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use tokio::sync::oneshot;

type SharedStatus = Arc<Mutex<PeerRuntimeStatus>>;

fn status_slot() -> &'static Mutex<Option<SharedStatus>> {
    static SLOT: OnceLock<Mutex<Option<SharedStatus>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

fn stop_slot() -> &'static Mutex<Option<oneshot::Sender<()>>> {
    static SLOT: OnceLock<Mutex<Option<oneshot::Sender<()>>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

fn read_string(env: &mut JNIEnv<'_>, value: &JString<'_>) -> Result<String, String> {
    env.get_string(value)
        .map(|text| text.into())
        .map_err(|error| format!("invalid text argument: {error}"))
}

fn read_bytes(env: &JNIEnv<'_>, value: &JByteArray<'_>) -> Result<Vec<u8>, String> {
    env.convert_byte_array(value)
        .map_err(|error| format!("invalid byte-array argument: {error}"))
}

fn decode_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N], String> {
    let decoded = hex::decode(value).map_err(|error| format!("{label}: {error}"))?;
    decoded.try_into().map_err(|decoded: Vec<u8>| {
        format!("{label} must be exactly {N} bytes, got {}", decoded.len())
    })
}

fn java_string(env: &mut JNIEnv<'_>, value: impl AsRef<str>) -> jstring {
    env.new_string(value.as_ref())
        .map(|text| text.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn set_error(status: &SharedStatus, error: impl ToString) {
    if let Ok(mut snapshot) = status.lock() {
        snapshot.phase = "error".to_owned();
        snapshot.error = error.to_string().replace('\r', " ").replace('\n', " ");
    }
}

fn start_peer(
    env: &mut JNIEnv<'_>,
    bundle_path: &JString<'_>,
    role: &JString<'_>,
    bind_address: &JString<'_>,
    peer_address: &JString<'_>,
    ca_der: &JByteArray<'_>,
    local_certificate_der: &JByteArray<'_>,
    local_private_key_der: &JByteArray<'_>,
    peer_sha256: &JString<'_>,
    session_id_hex: &JString<'_>,
    session_key: &JByteArray<'_>,
) -> Result<(), String> {
    let bundle_path = read_string(env, bundle_path)?;
    let role = read_string(env, role)?;
    let local_is_a = match role.as_str() {
        "a" => true,
        "b" => false,
        _ => return Err("peer role must be a or b".to_owned()),
    };
    let bind_addr: SocketAddr = read_string(env, bind_address)?
        .parse()
        .map_err(|error| format!("invalid local bind address: {error}"))?;
    let peer_addr: SocketAddr = read_string(env, peer_address)?
        .parse()
        .map_err(|error| format!("invalid peer address: {error}"))?;
    let peer_id = if local_is_a { "b" } else { "a" };
    let expected_peer_sha256 =
        decode_hex::<32>(&read_string(env, peer_sha256)?, "peer SHA-256 pin")?;
    let session_id = decode_hex::<16>(&read_string(env, session_id_hex)?, "session id")?;
    let shared_session_key: [u8; 32] =
        read_bytes(env, session_key)?
            .try_into()
            .map_err(|bytes: Vec<u8>| {
                format!("session key must be exactly 32 bytes, got {}", bytes.len())
            })?;

    let config = PeerConfig {
        local_is_a,
        bind_addr,
        peer_addr,
        peer_id: peer_id.to_owned(),
        ca_certificate_der: read_bytes(env, ca_der)?,
        local_certificate_der: read_bytes(env, local_certificate_der)?,
        local_private_key_der: read_bytes(env, local_private_key_der)?,
        expected_peer_sha256,
        session_id,
        shared_session_key,
        probe_interval: Duration::from_millis(200),
        observation_timeout: Duration::from_millis(900),
        receipt_policy: ReceiptPolicy::default(),
        nonce_state_path: PathBuf::from(bundle_path).join("nonce.state"),
    };

    let mut stop_guard = stop_slot()
        .lock()
        .map_err(|_| "native runtime state is unavailable".to_owned())?;
    if stop_guard.is_some() {
        return Err("an ARES peer session is already active".to_owned());
    }

    let status = Arc::new(Mutex::new(PeerRuntimeStatus {
        phase: "starting".to_owned(),
        ..PeerRuntimeStatus::default()
    }));
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    *stop_guard = Some(shutdown_tx);
    if let Ok(mut slot) = status_slot().lock() {
        *slot = Some(Arc::clone(&status));
    } else {
        *stop_guard = None;
        return Err("native status storage is unavailable".to_owned());
    }
    drop(stop_guard);

    let thread_status = Arc::clone(&status);
    let worker = std::thread::Builder::new()
        .name("ares-peer-runtime".to_owned())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build();
            match runtime {
                Ok(runtime) => {
                    if let Err(error) = runtime.block_on(run_peer_with_shutdown(
                        config,
                        thread_status.clone(),
                        shutdown_rx,
                    )) {
                        set_error(&thread_status, error);
                    }
                }
                Err(error) => set_error(&thread_status, error),
            }
            if let Ok(mut guard) = stop_slot().lock() {
                *guard = None;
            }
        });
    if let Err(error) = worker {
        set_error(&status, &error);
        if let Ok(mut guard) = stop_slot().lock() {
            *guard = None;
        }
        return Err(format!("could not start native runtime: {error}"));
    }

    Ok(())
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_ares_app_NativeAres_startPeer(
    mut env: JNIEnv<'_>,
    _this: JObject<'_>,
    bundle_path: JString<'_>,
    role: JString<'_>,
    bind_address: JString<'_>,
    peer_address: JString<'_>,
    ca_der: JByteArray<'_>,
    local_certificate_der: JByteArray<'_>,
    local_private_key_der: JByteArray<'_>,
    peer_sha256: JString<'_>,
    session_id_hex: JString<'_>,
    session_key: JByteArray<'_>,
) -> jstring {
    let result = match start_peer(
        &mut env,
        &bundle_path,
        &role,
        &bind_address,
        &peer_address,
        &ca_der,
        &local_certificate_der,
        &local_private_key_der,
        &peer_sha256,
        &session_id_hex,
        &session_key,
    ) {
        Ok(()) => "OK: native ARES runtime starting".to_owned(),
        Err(error) => format!("ERROR: {error}"),
    };
    java_string(&mut env, result)
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_ares_app_NativeAres_currentStatus(
    mut env: JNIEnv<'_>,
    _this: JObject<'_>,
) -> jstring {
    let status = status_slot()
        .lock()
        .ok()
        .and_then(|slot| slot.as_ref().cloned())
        .and_then(|shared| shared.lock().ok().map(|snapshot| snapshot.wire_format()))
        .unwrap_or_else(|| PeerRuntimeStatus::default().wire_format());
    java_string(&mut env, status)
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_ares_app_NativeAres_stopPeer(
    mut env: JNIEnv<'_>,
    _this: JObject<'_>,
) -> jstring {
    let sender = stop_slot().lock().ok().and_then(|mut slot| slot.take());
    let result = match sender {
        Some(sender) => {
            if let Some(shared) = status_slot()
                .lock()
                .ok()
                .and_then(|slot| slot.as_ref().cloned())
            {
                if let Ok(mut snapshot) = shared.lock() {
                    snapshot.phase = "stopping".to_owned();
                }
            }
            match sender.send(()) {
                Ok(()) => "OK: stopping ARES session".to_owned(),
                Err(()) => "ERROR: ARES runtime already exited".to_owned(),
            }
        }
        None => "ERROR: no active ARES session".to_owned(),
    };
    java_string(&mut env, result)
}
