use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::error::NetError;
use crate::identity::{Fingerprint, Identity, KeyAlgorithm};
use crate::tls::{client_config, peer_info};
use crate::transport::{TransportTuning, UDP_BUFFER_BYTES};
use crate::verify::{HostTrust, Tofu};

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
    if let Ok(actual) = sock.recv_buffer_size()
        && actual < UDP_BUFFER_BYTES / 2
    {
        tracing::debug!(
            target: "srsync::net",
            actual_bytes = actual,
            requested_bytes = UDP_BUFFER_BYTES,
            "UDP receive buffer is smaller than requested; see README 'Kernel tuning'"
        );
    }
    sock.bind(&addr.into())?;
    Ok(quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        server,
        sock.into(),
        Arc::new(quinn::TokioRuntime),
    )?)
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
