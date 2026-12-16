use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::error::NetError;
use crate::identity::{Fingerprint, Identity, KeyAlgorithm};
use crate::tls::{client_config, peer_info};
use crate::transport::{TransportTuning, UDP_BUFFER_BYTES};
use crate::verify::{HostTrust, Tofu};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpBufferInfo {
    pub local_port: u16,
    pub requested_receive_bytes: usize,
    pub granted_receive_bytes: usize,
    pub requested_send_bytes: usize,
    pub granted_send_bytes: usize,
}

static LAST_UDP_BUFFER_INFO: OnceLock<Mutex<Option<UdpBufferInfo>>> = OnceLock::new();
static LAST_UDP_DROPS: OnceLock<Mutex<Option<u64>>> = OnceLock::new();
static UDP_BUFFER_WARNING_EMITTED: AtomicBool = AtomicBool::new(false);

pub fn last_udp_buffer_info() -> Option<UdpBufferInfo> {
    LAST_UDP_BUFFER_INFO
        .get()?
        .lock()
        .ok()
        .and_then(|info| *info)
}

/// Returns the UDP socket's kernel drop count when the platform exposes it.
pub fn udp_kernel_drops() -> Option<u64> {
    if let Some(drops) = LAST_UDP_DROPS
        .get()
        .and_then(|last| last.lock().ok().and_then(|value| *value))
    {
        return Some(drops);
    }
    current_udp_kernel_drops()
}

/// Reads and retains the current socket's kernel drop counter before the endpoint closes.
pub fn snapshot_udp_kernel_drops() -> Option<u64> {
    let drops = current_udp_kernel_drops()?;
    if let Some(last) = LAST_UDP_DROPS.get() {
        if let Ok(mut value) = last.lock() {
            *value = Some(drops);
        }
    } else {
        let _ = LAST_UDP_DROPS.set(Mutex::new(Some(drops)));
    }
    Some(drops)
}

fn current_udp_kernel_drops() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let port = last_udp_buffer_info()?.local_port;
        let mut total = 0u64;
        let mut read_any = false;
        for path in ["/proc/net/udp", "/proc/net/udp6"] {
            if let Ok(contents) = std::fs::read_to_string(path) {
                read_any = true;
                total = total.saturating_add(parse_proc_udp_drops(&contents, port));
            }
        }
        read_any.then_some(total)
    }
    #[cfg(not(target_os = "linux"))]
    None
}

#[cfg(target_os = "linux")]
fn parse_proc_udp_drops(contents: &str, port: u16) -> u64 {
    contents
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 13 {
                return None;
            }
            let local_port = fields[1]
                .rsplit_once(':')
                .and_then(|(_, port)| u16::from_str_radix(port, 16).ok())?;
            (local_port == port)
                .then(|| fields[12].parse::<u64>().ok())
                .flatten()
        })
        .fold(0u64, u64::saturating_add)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum AddressFamily {
    #[default]
    Any,
    V4Only,
    V6Only,
}

/// Bind a QUIC UDP endpoint (dual-stack for IPv6, 8 MiB socket buffers, §6.2).
pub fn bind(
    addr: SocketAddr,
    server: Option<quinn::ServerConfig>,
) -> Result<quinn::Endpoint, NetError> {
    let sock = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        None,
    )?;
    if addr.is_ipv6() {
        let _ = sock.set_only_v6(false);
    }
    let _ = sock.set_recv_buffer_size(UDP_BUFFER_BYTES);
    let _ = sock.set_send_buffer_size(UDP_BUFFER_BYTES);
    sock.bind(&addr.into())?;
    let local_port = sock
        .local_addr()?
        .as_socket()
        .map(|local| local.port())
        .unwrap_or_default();
    let info = UdpBufferInfo {
        local_port,
        requested_receive_bytes: UDP_BUFFER_BYTES,
        granted_receive_bytes: sock.recv_buffer_size().unwrap_or_default(),
        requested_send_bytes: UDP_BUFFER_BYTES,
        granted_send_bytes: sock.send_buffer_size().unwrap_or_default(),
    };
    if let Some(lock) = LAST_UDP_BUFFER_INFO.get() {
        if let Ok(mut last) = lock.lock() {
            *last = Some(info);
        }
    } else {
        let _ = LAST_UDP_BUFFER_INFO.set(Mutex::new(Some(info)));
    }
    if let Some(last) = LAST_UDP_DROPS.get() {
        if let Ok(mut value) = last.lock() {
            *value = None;
        }
    } else {
        let _ = LAST_UDP_DROPS.set(Mutex::new(None));
    }
    if (info.granted_receive_bytes < UDP_BUFFER_BYTES / 2
        || info.granted_send_bytes < UDP_BUFFER_BYTES / 2)
        && !UDP_BUFFER_WARNING_EMITTED.swap(true, Ordering::Relaxed)
    {
        tracing::warn!(
            target: "srsync::net",
            granted_receive_bytes = info.granted_receive_bytes,
            granted_send_bytes = info.granted_send_bytes,
            requested_bytes = UDP_BUFFER_BYTES,
            "UDP socket buffers are smaller than requested; see README 'Kernel tuning'"
        );
    }
    Ok(quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        server,
        sock.into(),
        Arc::new(quinn::TokioRuntime),
    )?)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::parse_proc_udp_drops;

    #[test]
    fn proc_udp_drop_parser_selects_local_port_and_sums_matches() {
        let proc = "sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode ref pointer drops\n  0: 0100007F:221A 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 42 2 0000000000000000 7\n  1: 00000000:221A 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 43 2 0000000000000000 3\n  2: 00000000:221B 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 44 2 0000000000000000 99";
        assert_eq!(parse_proc_udp_drops(proc, 0x221A), 10);
        assert_eq!(parse_proc_udp_drops(proc, 0x221C), 0);
    }
}

pub async fn resolve_addresses(
    host: &str,
    port: u16,
    family: AddressFamily,
) -> Result<Vec<SocketAddr>, NetError> {
    let mut addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| NetError::Connect(format!("cannot resolve {host}:{port}: {e}")))?
            .collect()
    };
    addrs.retain(|a| match family {
        AddressFamily::Any => true,
        AddressFamily::V4Only => a.is_ipv4(),
        AddressFamily::V6Only => a.is_ipv6(),
    });
    // Try IPv6 first (§6.2).
    addrs.sort_by_key(|a| if a.is_ipv6() { 0u8 } else { 1u8 });
    addrs.dedup();
    if addrs.is_empty() {
        return Err(NetError::Connect(format!(
            "no matching addresses found for {host}:{port}"
        )));
    }
    Ok(addrs)
}

pub struct ConnectedPeer {
    pub endpoint: quinn::Endpoint,
    pub connection: quinn::Connection,
    pub remote_addr: SocketAddr,
    pub peer_fingerprint: Fingerprint,
    pub peer_algorithm: KeyAlgorithm,
    pub handshake_us: u64,
}

/// Resolve `host:port`, try each address in order (IPv6 first) with `connect_timeout` per address.
pub async fn resolve_and_connect(
    host: &str,
    port: u16,
    family: AddressFamily,
    id: &Identity,
    trust: Arc<HostTrust>,
    tuning: &TransportTuning,
    connect_timeout: Duration,
) -> Result<ConnectedPeer, NetError> {
    let addrs = resolve_addresses(host, port, family).await?;
    let cfg = client_config(id, trust.clone(), tuning)?;

    let mut last_err: Option<NetError> = None;
    for addr in addrs {
        tracing::debug!(target: "srsync::net", %addr, "attempting QUIC connection");
        let bind_addr = if addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let mut endpoint = bind(bind_addr, None)?;
        endpoint.set_default_client_config(cfg.clone());

        let t0 = Instant::now();
        let connecting = match endpoint.connect(addr, "srsync") {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(target: "srsync::net", %addr, error = %e, "connect init failed");
                last_err = Some(NetError::Connect(e.to_string()));
                continue;
            }
        };

        match tokio::time::timeout(connect_timeout, connecting).await {
            Ok(Ok(conn)) => {
                let handshake_us = t0.elapsed().as_micros() as u64;
                let (peer_fp, peer_alg) = peer_info(&conn)?;
                return Ok(ConnectedPeer {
                    endpoint,
                    connection: conn,
                    remote_addr: addr,
                    peer_fingerprint: peer_fp,
                    peer_algorithm: peer_alg,
                    handshake_us,
                });
            }
            Ok(Err(e)) => {
                // Distinguish host key mismatch from generic connection errors.
                if trust.is_pinned()
                    && let Some((seen_fp, _)) = trust.recorded()
                {
                    return Err(NetError::HostKeyMismatch {
                        host: format!("{host}:{port}"),
                        expected: trust.expected_display(),
                        received: seen_fp.to_string(),
                    });
                }
                tracing::debug!(target: "srsync::net", %addr, error = %e, "handshake failed");
                last_err = Some(NetError::Connect(e.to_string()));
            }
            Err(_) => {
                tracing::debug!(target: "srsync::net", %addr, "connect timed out");
                last_err = Some(NetError::ConnectTimeout(format!("{host}:{port}")));
            }
        }
    }

    Err(last_err
        .unwrap_or_else(|| NetError::Connect(format!("failed to connect to {host}:{port}"))))
}

/// Connect with a throw-away identity and TOFU policy to discover a daemon's public key (§5.6).
pub async fn scan_host(
    host: &str,
    port: u16,
    family: AddressFamily,
    connect_timeout: Duration,
) -> Result<(KeyAlgorithm, Fingerprint), NetError> {
    let addrs = resolve_addresses(host, port, family).await?;
    let ephemeral = Identity::generate(KeyAlgorithm::Ed25519)?;
    let tofu = Arc::new(Tofu::default());
    let tuning = TransportTuning::default();
    let cfg = client_config(&ephemeral, tofu.clone(), &tuning)?;

    let mut last_err: Option<NetError> = None;
    for addr in addrs {
        let bind_addr = if addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let mut endpoint = bind(bind_addr, None)?;
        endpoint.set_default_client_config(cfg.clone());
        let connecting = match endpoint.connect(addr, "srsync") {
            Ok(c) => c,
            Err(e) => {
                last_err = Some(NetError::Connect(e.to_string()));
                continue;
            }
        };
        match tokio::time::timeout(connect_timeout, connecting).await {
            Ok(Ok(conn)) => {
                let (fp, alg) = peer_info(&conn)?;
                conn.close(0u32.into(), b"scan");
                return Ok((alg, fp));
            }
            Ok(Err(e)) => {
                if let Some((fp, alg)) = tofu.recorded() {
                    return Ok((alg, fp));
                }
                last_err = Some(NetError::Connect(e.to_string()));
            }
            Err(_) => {
                if let Some((fp, alg)) = tofu.recorded() {
                    return Ok((alg, fp));
                }
                last_err = Some(NetError::ConnectTimeout(format!("{host}:{port}")));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| NetError::Connect(format!("failed to scan {host}:{port}"))))
}
