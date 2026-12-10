use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use srsync_proto::{BoxFuture, BoxRead, BoxWrite, Link, NetStats, StreamRead, StreamWrite};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::{Mutex, mpsc};

const DUPLEX_BUF: usize = 256 << 10;

struct ResetState {
    reset_code: AtomicBool,
    stop_code: AtomicBool,
}

pub struct MemWrite {
    inner: WriteHalf<DuplexStream>,
    state: Arc<ResetState>,
}

impl AsyncWrite for MemWrite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.state.stop_code.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream stopped by peer",
            )));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl StreamWrite for MemWrite {
    fn reset(&mut self, _code: u32) {
        self.state.reset_code.store(true, Ordering::SeqCst);
    }
}

pub struct MemRead {
    inner: ReadHalf<DuplexStream>,
    state: Arc<ResetState>,
}

impl AsyncRead for MemRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.state.reset_code.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "stream reset by peer",
            )));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl StreamRead for MemRead {
    fn stop(&mut self, _code: u32) {
        self.state.stop_code.store(true, Ordering::SeqCst);
    }
}

/// In-memory `Link` used for local copies (`srsync a/ b/`) and integration tests (§6.1).
/// Mimics quinn's drop-equals-clean-EOF semantics so self-delimiting framing is exercised.
pub struct MemLink {
    bi_tx: mpsc::Sender<(BoxWrite, BoxRead)>,
    bi_rx: Mutex<mpsc::Receiver<(BoxWrite, BoxRead)>>,
    uni_tx: mpsc::Sender<BoxRead>,
    uni_rx: Mutex<mpsc::Receiver<BoxRead>>,
    closed: Arc<AtomicBool>,
}

impl MemLink {
    pub fn pair() -> (Arc<Self>, Arc<Self>) {
        let (a_bi_tx, b_bi_rx) = mpsc::channel(128);
        let (b_bi_tx, a_bi_rx) = mpsc::channel(128);
        let (a_uni_tx, b_uni_rx) = mpsc::channel(32);
        let (b_uni_tx, a_uni_rx) = mpsc::channel(32);
        let closed = Arc::new(AtomicBool::new(false));
        let a = Arc::new(Self {
            bi_tx: a_bi_tx,
            bi_rx: Mutex::new(a_bi_rx),
            uni_tx: a_uni_tx,
            uni_rx: Mutex::new(a_uni_rx),
            closed: closed.clone(),
        });
        let b = Arc::new(Self {
            bi_tx: b_bi_tx,
            bi_rx: Mutex::new(b_bi_rx),
            uni_tx: b_uni_tx,
            uni_rx: Mutex::new(b_uni_rx),
            closed,
        });
        (a, b)
    }
}

fn make_pipe() -> (BoxWrite, BoxRead) {
    let (s1, s2) = tokio::io::duplex(DUPLEX_BUF);
    let (_r1, w1) = tokio::io::split(s1);
    let (r2, _w2) = tokio::io::split(s2);
    let state = Arc::new(ResetState {
        reset_code: AtomicBool::new(false),
        stop_code: AtomicBool::new(false),
    });
    (
        Box::new(MemWrite {
            inner: w1,
            state: state.clone(),
        }),
        Box::new(MemRead { inner: r2, state }),
    )
}

impl Link for MemLink {
    fn open_bi(&self) -> BoxFuture<'_, io::Result<(BoxWrite, BoxRead)>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "link closed",
                ));
            }
            let (w_ab, r_ab) = make_pipe();
            let (w_ba, r_ba) = make_pipe();
            self.bi_tx
                .send((w_ba, r_ab))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::ConnectionAborted, "peer closed"))?;
            Ok((w_ab, r_ba))
        })
    }

    fn accept_bi(&self) -> BoxFuture<'_, io::Result<(BoxWrite, BoxRead)>> {
        Box::pin(async move {
            let mut rx = self.bi_rx.lock().await;
            rx.recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionAborted, "peer closed"))
        })
    }

    fn open_uni(&self) -> BoxFuture<'_, io::Result<BoxWrite>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Relaxed) {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "link closed",
                ));
            }
            let (w, r) = make_pipe();
            self.uni_tx
                .send(r)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::ConnectionAborted, "peer closed"))?;
            Ok(w)
        })
    }

    fn accept_uni(&self) -> BoxFuture<'_, io::Result<BoxRead>> {
        Box::pin(async move {
            let mut rx = self.uni_rx.lock().await;
            rx.recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionAborted, "peer closed"))
        })
    }

    fn net_stats(&self) -> Option<NetStats> {
        None
    }

    fn close(&self, _code: u32, _reason: &str) {
        self.closed.store(true, Ordering::SeqCst);
    }
}
