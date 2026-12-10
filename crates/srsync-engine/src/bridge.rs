use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc};

use crate::metered::StageMeter;

pub const PUMP_SLAB: usize = 256 << 10;
pub const PUMP_QUEUE: usize = 4;

/// Token bucket for `--bwlimit` (§6.6). Burst = max(64 KiB, rate * 100 ms).
pub struct RateLimiter {
    rate_bps: f64,
    burst: f64,
    state: Mutex<(f64, Instant)>,
}

impl RateLimiter {
    pub fn new(rate_bps: u64) -> Self {
        let rate = rate_bps.max(1) as f64;
        let burst = (rate * 0.1).max((64 << 10) as f64);
        Self {
            rate_bps: rate,
            burst,
            state: Mutex::new((burst, Instant::now())),
        }
    }

    pub async fn acquire(&self, bytes: usize) {
        let need = bytes as f64;
        let wait = {
            let mut st = self.state.lock().await;
            let now = Instant::now();
            let elapsed = now.duration_since(st.1).as_secs_f64();
            st.0 = (st.0 + elapsed * self.rate_bps).min(self.burst);
            st.1 = now;
            if st.0 >= need {
                st.0 -= need;
                Duration::ZERO
            } else {
                let deficit = need - st.0;
                st.0 = 0.0;
                Duration::from_secs_f64(deficit / self.rate_bps)
            }
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

/// Sync `Write` whose output is handed to an async pump in slabs (§10.2).
pub struct ChannelWriter {
    tx: mpsc::Sender<Bytes>,
    buf: BytesMut,
    slab: usize,
    meter: Option<Arc<StageMeter>>,
}

impl ChannelWriter {
    pub fn new(tx: mpsc::Sender<Bytes>, slab: usize) -> Self {
        Self {
            tx,
            buf: BytesMut::with_capacity(slab),
            slab,
            meter: None,
        }
    }

    pub fn with_meter(mut self, meter: Arc<StageMeter>) -> Self {
        self.meter = Some(meter);
        self
    }
}

impl Write for ChannelWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= self.slab {
            self.flush()?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let slab = self.buf.split().freeze();
        match self.tx.try_send(slab) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(slab)) => {
                let t = Instant::now();
                let res = self
                    .tx
                    .blocking_send(slab)
                    .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe));
                if let Some(m) = &self.meter {
                    m.add_wait_out(t.elapsed());
                }
                res
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
        }
    }
}

/// Sync `Read` over slabs delivered by an async pump. A closed channel is end-of-stream (§10.2).
pub struct ChannelReader {
    rx: mpsc::Receiver<Bytes>,
    cur: Bytes,
    meter: Option<Arc<StageMeter>>,
}

impl ChannelReader {
    pub fn new(rx: mpsc::Receiver<Bytes>) -> Self {
        Self {
            rx,
            cur: Bytes::new(),
            meter: None,
        }
    }

    pub fn with_meter(mut self, meter: Arc<StageMeter>) -> Self {
        self.meter = Some(meter);
        self
    }
}

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.cur.is_empty() {
            match self.rx.try_recv() {
                Ok(b) => self.cur = b,
                Err(mpsc::error::TryRecvError::Empty) => {
                    let t = Instant::now();
                    let next = self.rx.blocking_recv();
                    if let Some(m) = &self.meter {
                        m.add_wait_in(t.elapsed());
                    }
                    match next {
                        Some(b) => self.cur = b,
                        None => return Ok(0),
                    }
                }
                Err(mpsc::error::TryRecvError::Disconnected) => return Ok(0),
            }
        }
        let n = out.len().min(self.cur.len());
        out[..n].copy_from_slice(&self.cur.split_to(n));
        Ok(n)
    }
}

/// channel -> stream. The caller finishes the stream (`shutdown`) only after the producer
/// reported success; otherwise it resets it.
pub async fn pump_out<W: AsyncWrite + Unpin>(
    mut rx: mpsc::Receiver<Bytes>,
    w: &mut W,
    limiter: Option<&RateLimiter>,
) -> io::Result<u64> {
    let mut total = 0u64;
    while let Some(slab) = rx.recv().await {
        if let Some(lim) = limiter {
            lim.acquire(slab.len()).await;
        }
        w.write_all(&slab).await?;
        total += slab.len() as u64;
    }
    Ok(total)
}

/// stream -> channel. Ends at end-of-stream or when the consumer went away.
pub async fn pump_in<R: AsyncRead + Unpin>(
    r: &mut R,
    tx: mpsc::Sender<Bytes>,
    slab: usize,
) -> io::Result<u64> {
    let mut total = 0u64;
    loop {
        let mut buf = BytesMut::with_capacity(slab);
        let n = r.read_buf(&mut buf).await?;
        if n == 0 {
            return Ok(total);
        }
        total += n as u64;
        if tx.send(buf.freeze()).await.is_err() {
            return Ok(total);
        }
    }
}
