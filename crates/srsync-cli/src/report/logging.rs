use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use indicatif::MultiProgress;
use tracing::Subscriber;
use tracing_subscriber::Layer;
use tracing_subscriber::filter::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;

const FLIGHT_RECORDER_CAP: usize = 4096;

/// `tracing_subscriber` writer that suspends an active `MultiProgress` bar while writing (§11.6).
#[derive(Clone)]
pub struct BarWriter {
    multi: Option<MultiProgress>,
}

impl BarWriter {
    pub fn new(multi: Option<MultiProgress>) -> Self {
        Self { multi }
    }
}

pub struct BarWriterGuard {
    multi: Option<MultiProgress>,
    buf: Vec<u8>,
}

impl Write for BarWriterGuard {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for BarWriterGuard {
    fn drop(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let write_it = || {
            let mut err = io::stderr().lock();
            let _ = err.write_all(&self.buf);
        };
        if let Some(mp) = &self.multi {
            mp.suspend(write_it);
        } else {
            write_it();
        }
    }
}

impl<'a> MakeWriter<'a> for BarWriter {
    type Writer = BarWriterGuard;

    fn make_writer(&'a self) -> Self::Writer {
        BarWriterGuard {
            multi: self.multi.clone(),
            buf: Vec::new(),
        }
    }
}

/// Always-on ring buffer of the last 4,096 tracing events, dumped to disk on fatal error (§11.3).
#[derive(Clone, Default)]
pub struct FlightRecorder {
    ring: Arc<Mutex<VecDeque<String>>>,
}

impl FlightRecorder {
    pub fn new() -> Self {
        Self {
            ring: Arc::new(Mutex::new(VecDeque::with_capacity(256))),
        }
    }

    pub fn push(&self, record: String) {
        if let Ok(mut g) = self.ring.lock() {
            if g.len() >= FLIGHT_RECORDER_CAP {
                g.pop_front();
            }
            g.push_back(record);
        }
    }

    pub fn len(&self) -> usize {
        self.ring.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn flush_to_temp_file(&self) -> io::Result<Option<PathBuf>> {
        let lines: Vec<String> = self
            .ring
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default();
        if lines.is_empty() {
            return Ok(None);
        }
        let directory = flight_recorder_directory()?;
        let mut created = None;
        for _ in 0..8 {
            let path = directory.join(format!(
                "srsync-debug-{}-{}.log",
                std::process::id(),
                random_suffix()?
            ));
            match open_private_file(&path, true) {
                Ok(file) => {
                    created = Some((path, file));
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        let Some((path, mut f)) = created else {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not allocate a unique flight-recorder file",
            ));
        };
        for line in lines {
            writeln!(f, "{line}")?;
        }
        Ok(Some(path))
    }
}

fn flight_recorder_directory() -> io::Result<PathBuf> {
    let preferred = if cfg!(target_os = "macos") {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|home| home.join("Library/Logs/srsync"))
    } else {
        std::env::var_os("XDG_STATE_HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .map(|state| state.join("srsync"))
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .map(|home| home.join(".local/state/srsync"))
            })
    };
    let fallback =
        std::env::temp_dir().join(format!("srsync-{}", rustix::process::geteuid().as_raw()));
    for candidate in preferred.into_iter().chain(std::iter::once(fallback)) {
        if secure_log_directory(&candidate).is_ok() {
            return Ok(candidate);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "no safe directory is available for flight-recorder logs",
    ))
}

fn secure_log_directory(path: &Path) -> io::Result<()> {
    match fs::create_dir_all(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = directory.metadata()?;
    if !metadata.file_type().is_dir() || metadata.uid() != rustix::process::geteuid().as_raw() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "flight-recorder directory is not an owned directory",
        ));
    }
    directory.set_permissions(fs::Permissions::from_mode(0o700))
}

fn random_suffix() -> io::Result<String> {
    let mut random = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn open_private_file(path: &Path, create_new: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options
        .write(true)
        .append(!create_new)
        .create(!create_new)
        .create_new(create_new)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    let file = options.open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "log path must be a regular file",
        ));
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

struct FlightVisitor {
    fields: String,
}

impl tracing::field::Visit for FlightVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if !self.fields.is_empty() {
            self.fields.push(' ');
        }
        self.fields
            .push_str(&format!("{}={:?}", field.name(), value));
    }
}

struct FlightRecorderLayer {
    recorder: FlightRecorder,
}

impl<S: Subscriber> Layer<S> for FlightRecorderLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        let mut visitor = FlightVisitor {
            fields: String::new(),
        };
        event.record(&mut visitor);
        self.recorder.push(format!(
            "{} {}: {}",
            meta.level(),
            meta.target(),
            visitor.fields
        ));
    }
}

/// Build an `EnvFilter` from `--debug` topics and `SRSYNC_LOG` (§11.3).
pub fn build_log_filter(debug_topics: Option<&str>, verbose_level: u8) -> EnvFilter {
    if let Ok(env) = std::env::var("SRSYNC_LOG")
        && !env.trim().is_empty()
    {
        return EnvFilter::new(env);
    }
    if let Some(topics) = debug_topics {
        let mut parts = Vec::new();
        for raw in topics.split(',') {
            let t = raw.trim();
            if t.is_empty() {
                continue;
            }
            if t.eq_ignore_ascii_case("all") {
                parts.push(
                    "srsync=debug,srsync_net=debug,srsync_engine=debug,quinn=debug".to_string(),
                );
            } else if t.contains('=') {
                parts.push(t.to_string());
            } else if t == "quic" {
                parts.push("quinn=debug,srsync::net=debug".to_string());
            } else {
                parts.push(format!("srsync::{t}=debug"));
            }
        }
        if !parts.is_empty() {
            return EnvFilter::new(parts.join(","));
        }
    }
    if verbose_level >= 3 {
        EnvFilter::new("srsync=debug,srsync_net=debug,srsync_engine=debug")
    } else {
        EnvFilter::new("srsync=warn")
    }
}

pub fn init_logging(
    debug_topics: Option<&str>,
    verbose_level: u8,
    log_file: Option<&Path>,
    log_json: bool,
    multi: Option<MultiProgress>,
) -> FlightRecorder {
    let recorder = FlightRecorder::new();
    let filter = build_log_filter(debug_topics, verbose_level);
    let flight_layer = FlightRecorderLayer {
        recorder: recorder.clone(),
    };

    if let Some(path) = log_file {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(file) = open_private_file(path, false) {
            let file_arc = Arc::new(Mutex::new(file));
            let make = move || FileLogGuard(file_arc.clone());
            if log_json {
                let _ = tracing_subscriber::registry()
                    .with(flight_layer)
                    .with(
                        tracing_subscriber::fmt::layer()
                            .json()
                            .with_writer(make)
                            .with_filter(filter),
                    )
                    .try_init();
            } else {
                let _ = tracing_subscriber::registry()
                    .with(flight_layer)
                    .with(
                        tracing_subscriber::fmt::layer()
                            .with_ansi(false)
                            .with_writer(make)
                            .with_filter(filter),
                    )
                    .try_init();
            }
            return recorder;
        }
    }

    let writer = BarWriter::new(multi);
    if log_json {
        let _ = tracing_subscriber::registry()
            .with(flight_layer)
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_writer(writer)
                    .with_filter(filter),
            )
            .try_init();
    } else {
        let _ = tracing_subscriber::registry()
            .with(flight_layer)
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(writer)
                    .with_filter(filter),
            )
            .try_init();
    }
    recorder
}

struct FileLogGuard(Arc<Mutex<File>>);

impl Write for FileLogGuard {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Ok(mut f) = self.0.lock() {
            f.write(buf)
        } else {
            Ok(buf.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Ok(mut f) = self.0.lock() {
            f.flush()
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::open_private_file;
    use std::fs;
    use std::io;
    use std::os::unix::fs::{MetadataExt, symlink};

    #[test]
    fn private_log_file_is_mode_600_and_does_not_follow_symlinks() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("private.log");
        drop(open_private_file(&path, false)?);
        assert_eq!(fs::metadata(&path)?.mode() & 0o777, 0o600);

        let target = directory.path().join("target");
        fs::write(&target, b"unmodified")?;
        let link = directory.path().join("link.log");
        symlink(&target, &link)?;
        assert!(open_private_file(&link, false).is_err());
        assert_eq!(fs::read(target)?, b"unmodified");
        Ok(())
    }
}
