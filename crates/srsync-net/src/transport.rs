use std::sync::Arc;
use std::time::Duration;

pub const UDP_BUFFER_BYTES: usize = 8 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Congestion {
    #[default]
    Cubic,
    Bbr,
}

impl Congestion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cubic => "cubic",
            Self::Bbr => "bbr",
        }
    }
}

#[derive(Clone, Debug)]
pub struct TransportTuning {
    pub max_peer_bidi_streams: u32,
    pub stream_window: u32,
    pub connection_window: u32,
    pub idle_timeout: Duration,
    pub keep_alive: Duration,
    pub congestion: Congestion,
}

impl Default for TransportTuning {
    fn default() -> Self {
        Self {
            max_peer_bidi_streams: 64,
            stream_window: 16 << 20,
            connection_window: 64 << 20,
            idle_timeout: Duration::from_secs(30),
            keep_alive: Duration::from_secs(5),
            congestion: Congestion::Cubic,
        }
    }
}

pub fn transport_config(t: &TransportTuning) -> Arc<quinn::TransportConfig> {
    let mut c = quinn::TransportConfig::default();
    c.max_concurrent_bidi_streams(t.max_peer_bidi_streams.into());
    c.max_concurrent_uni_streams(8u32.into());
    c.stream_receive_window(t.stream_window.into());
    let connection_window = t.connection_window.max(t.stream_window);
    c.receive_window(connection_window.into());
    c.send_window(connection_window as u64);
    c.datagram_receive_buffer_size(None);
    c.keep_alive_interval(Some(t.keep_alive));
    if let Ok(idle) = t.idle_timeout.try_into() {
        c.max_idle_timeout(Some(idle));
    }
    match t.congestion {
        Congestion::Cubic => {
            c.congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default()))
        }
        Congestion::Bbr => {
            c.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()))
        }
    };
    Arc::new(c)
}
