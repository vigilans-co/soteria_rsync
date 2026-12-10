use std::future::Future;
use std::io;
use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::stats::NetStats;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait StreamWrite: AsyncWrite + Send + Unpin {
    /// Abort the stream: the peer's read fails instead of seeing end-of-stream.
    fn reset(&mut self, code: u32);
}

pub trait StreamRead: AsyncRead + Send + Unpin {
    /// Tell the peer to stop sending; its next write fails. Used to cancel one transfer.
    fn stop(&mut self, code: u32);
}

pub type BoxWrite = Box<dyn StreamWrite>;
pub type BoxRead = Box<dyn StreamRead>;

pub trait Link: Send + Sync + 'static {
    fn open_bi(&self) -> BoxFuture<'_, io::Result<(BoxWrite, BoxRead)>>;
    fn accept_bi(&self) -> BoxFuture<'_, io::Result<(BoxWrite, BoxRead)>>;
    fn open_uni(&self) -> BoxFuture<'_, io::Result<BoxWrite>>;
    fn accept_uni(&self) -> BoxFuture<'_, io::Result<BoxRead>>;
    /// Snapshot of transport counters; `None` for the in-memory link.
    fn net_stats(&self) -> Option<NetStats>;
    fn close(&self, code: u32, reason: &str);
}
