use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::task::{Context, Poll};

use srsync_proto::{BoxFuture, BoxRead, BoxWrite, Link, NetStats, StreamRead, StreamWrite};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::transport::Congestion;

/// TLS alert 49 (`access_denied`) carried as QUIC `CRYPTO_ERROR` (`0x100 + 49 = 0x131`, §5.7).
pub const QUIC_CRYPTO_ACCESS_DENIED: u64 = 0x131;

/// Returns true if a `quinn::ConnectionError` (or boxed error) represents TLS alert 49.
pub fn is_unauthorized_connection_error(err: &quinn::ConnectionError) -> bool {
    match err {
        quinn::ConnectionError::ConnectionClosed(close) => {
            u64::from(close.error_code) == QUIC_CRYPTO_ACCESS_DENIED
        }
        _ => false,
    }
}

/// Returns true if an `io::Error` wraps a `quinn::ConnectionError` indicating TLS alert 49.
pub fn is_unauthorized_io_error(err: &io::Error) -> bool {
    if let Some(inner) = err.get_ref() {
        if let Some(ce) = inner.downcast_ref::<quinn::ConnectionError>() {
            return is_unauthorized_connection_error(ce);
        }
        if let Some(re) = inner.downcast_ref::<quinn::ReadError>()
            && let quinn::ReadError::ConnectionLost(ce) = re
        {
            return is_unauthorized_connection_error(ce);
        }
        if let Some(we) = inner.downcast_ref::<quinn::WriteError>()
            && let quinn::WriteError::ConnectionLost(ce) = we
        {
            return is_unauthorized_connection_error(ce);
        }
    }
    let msg = err.to_string();
    msg.contains("0x131") || msg.contains("invalid peer certificate")
}

pub struct QuicWrite(quinn::SendStream);

impl AsyncWrite for QuicWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        <quinn::SendStream as AsyncWrite>::poll_write(Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl StreamWrite for QuicWrite {
    fn reset(&mut self, code: u32) {
        let _ = self.0.reset(code.into());
    }
}

pub struct QuicRead(quinn::RecvStream);

impl AsyncRead for QuicRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl StreamRead for QuicRead {
    fn stop(&mut self, code: u32) {
        let _ = self.0.stop(code.into());
    }
}

pub struct QuicLink {
    conn: quinn::Connection,
    handshake_us: u64,
    congestion: Congestion,
    identity_local: String,
    identity_peer: String,
    streams_opened: AtomicU64,
    max_concurrent: AtomicU32,
}

impl QuicLink {
    pub fn new(
        conn: quinn::Connection,
        handshake_us: u64,
        congestion: Congestion,
        identity_local: String,
        identity_peer: String,
    ) -> Self {
        Self {
            conn,
            handshake_us,
            congestion,
            identity_local,
            identity_peer,
            streams_opened: AtomicU64::new(0),
            max_concurrent: AtomicU32::new(0),
        }
    }

    pub fn connection(&self) -> &quinn::Connection {
        &self.conn
    }

    pub fn record_concurrent(&self, n: u32) {
        self.max_concurrent.fetch_max(n, Ordering::Relaxed);
    }
}

fn map_conn_err(e: quinn::ConnectionError) -> io::Error {
    match e {
        quinn::ConnectionError::TimedOut => io::Error::new(io::ErrorKind::TimedOut, e),
        other => io::Error::new(io::ErrorKind::ConnectionAborted, other),
    }
}

impl Link for QuicLink {
    fn open_bi(&self) -> BoxFuture<'_, io::Result<(BoxWrite, BoxRead)>> {
        Box::pin(async move {
            let (s, r) = self.conn.open_bi().await.map_err(map_conn_err)?;
            self.streams_opened.fetch_add(1, Ordering::Relaxed);
            Ok((
                Box::new(QuicWrite(s)) as BoxWrite,
                Box::new(QuicRead(r)) as BoxRead,
            ))
        })
    }

    fn accept_bi(&self) -> BoxFuture<'_, io::Result<(BoxWrite, BoxRead)>> {
        Box::pin(async move {
            let (s, r) = self.conn.accept_bi().await.map_err(map_conn_err)?;
            Ok((
                Box::new(QuicWrite(s)) as BoxWrite,
                Box::new(QuicRead(r)) as BoxRead,
            ))
        })
    }

    fn open_uni(&self) -> BoxFuture<'_, io::Result<BoxWrite>> {
        Box::pin(async move {
            let s = self.conn.open_uni().await.map_err(map_conn_err)?;
            self.streams_opened.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(QuicWrite(s)) as BoxWrite)
        })
    }

    fn accept_uni(&self) -> BoxFuture<'_, io::Result<BoxRead>> {
        Box::pin(async move {
            let r = self.conn.accept_uni().await.map_err(map_conn_err)?;
            Ok(Box::new(QuicRead(r)) as BoxRead)
        })
    }

    fn net_stats(&self) -> Option<NetStats> {
        let st = self.conn.stats();
        let rtt_us = self.conn.rtt().as_micros() as u64;
        Some(NetStats {
            handshake_us: self.handshake_us,
            rtt_us,
            min_rtt_us: st.path.min_rtt.as_micros() as u64,
            cwnd: st.path.cwnd,
            mtu: st.path.current_mtu,
            udp_tx_datagrams: st.udp_tx.datagrams,
            udp_tx_bytes: st.udp_tx.bytes,
            udp_rx_datagrams: st.udp_rx.datagrams,
            udp_rx_bytes: st.udp_rx.bytes,
            udp_tx_ios: st.udp_tx.ios,
            udp_rx_ios: st.udp_rx.ios,
            sent_packets: st.path.sent_packets,
            lost_packets: st.path.lost_packets,
            lost_bytes: st.path.lost_bytes,
            congestion_events: st.path.congestion_events,
            black_holes_detected: st.path.black_holes_detected,
            flow_blocked_frames: st.frame_tx.data_blocked + st.frame_tx.stream_data_blocked,
            streams_opened: self.streams_opened.load(Ordering::Relaxed),
            max_concurrent_streams: self.max_concurrent.load(Ordering::Relaxed),
            congestion: self.congestion.as_str().to_string(),
            identity_local: self.identity_local.clone(),
            identity_peer: self.identity_peer.clone(),
        })
    }

    fn close(&self, code: u32, reason: &str) {
        self.conn.close(code.into(), reason.as_bytes());
    }
}
