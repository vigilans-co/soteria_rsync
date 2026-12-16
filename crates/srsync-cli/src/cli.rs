use std::ffi::OsString;
use std::path::PathBuf;

use clap::{ArgMatches, Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use srsync_engine::parse_filter_file;
use srsync_proto::{FilterAction, FilterRule};

use crate::exit::CliError;

#[derive(Parser, Debug)]
#[command(
    name = "srsync",
    version,
    about = "Post-quantum QUIC file synchronization tool for Linux and macOS",
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    #[command(flatten)]
    pub sync: SyncArgs,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// List modules on a server or entries inside a module
    Ls(LsArgs),
    /// Run the srsync daemon
    Serve(ServeArgs),
    /// Generate a new identity keypair (ML-DSA-65 by default)
    Keygen(KeygenArgs),
    /// Manage keys, known hosts, and server authorization
    Key(KeyCommand),
    /// Generate shell completion scripts
    Completions {
        #[arg(value_enum)]
        shell: Shell,
    },
}

#[derive(Args, Debug, Clone)]
pub struct LsArgs {
    /// Remote target: HOST:[MODULE[/PATH]]
    pub target: OsString,
    #[arg(long)]
    pub identity: Option<PathBuf>,
    #[arg(long)]
    pub known_hosts: Option<PathBuf>,
    #[arg(long)]
    pub host_fingerprint: Option<String>,
    #[arg(long)]
    pub port: Option<u16>,
    #[arg(short = '4', conflicts_with = "ipv6")]
    pub ipv4: bool,
    #[arg(short = '6', conflicts_with = "ipv4")]
    pub ipv6: bool,
    #[arg(long)]
    pub connect_timeout: Option<String>,
    #[arg(long)]
    pub config: Option<PathBuf>,
    #[arg(long)]
    pub debug: Option<String>,
}

#[derive(Args, Debug, Clone)]
pub struct ServeArgs {
    /// Path to daemon configuration file
    #[arg(long, default_value = "/etc/srsync/srsyncd.toml")]
    pub config: PathBuf,
    /// Override listen address (e.g. [::\]:8730 or 127.0.0.1:9000)
    #[arg(long)]
    pub listen: Option<String>,
    /// Override listen port
    #[arg(long)]
    pub port: Option<u16>,
    /// Validate configuration and exit 0 (or 6 on error)
    #[arg(long)]
    pub check: bool,
    #[arg(long)]
    pub debug: Option<String>,
    #[arg(long)]
    pub log_file: Option<PathBuf>,
    #[arg(long, default_value = "text")]
    pub log_format: String,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum KeyAlgoArg {
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    #[value(name = "ed25519")]
    Ed25519,
}

#[derive(Args, Debug, Clone)]
pub struct KeygenArgs {
    /// Output private key path (default: platform config dir id.key)
    #[arg(short = 'o', long = "output")]
    pub output: Option<PathBuf>,
    /// Algorithm: ml-dsa-65 (default) or ed25519
    #[arg(long, value_enum, default_value = "ml-dsa-65")]
    pub algo: KeyAlgoArg,
    /// Key name label (default: USER@HOST)
    #[arg(long)]
    pub name: Option<String>,
    /// Overwrite an existing key file
    #[arg(long)]
    pub force: bool,
}

#[derive(Args, Debug, Clone)]
pub struct KeyCommand {
    #[command(subcommand)]
    pub sub: KeySubcommand,
}

#[derive(Subcommand, Debug, Clone)]
pub enum KeySubcommand {
    /// Print the public key line for a private key
    Show {
        #[arg(long)]
        identity: Option<PathBuf>,
        #[arg(long)]
        name: Option<String>,
    },
    /// Fetch and print a server's public key fingerprint
    Scan {
        host: String,
        #[arg(long)]
        port: Option<u16>,
        #[arg(short = '4', conflicts_with = "ipv6")]
        ipv4: bool,
        #[arg(short = '6', conflicts_with = "ipv4")]
        ipv6: bool,
        #[arg(long)]
        connect_timeout: Option<String>,
    },
    /// Pin a server's fingerprint in known_hosts
    Trust {
        host: String,
        fingerprint: String,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long, value_enum, default_value = "ml-dsa-65")]
        algo: KeyAlgoArg,
        #[arg(long)]
        known_hosts: Option<PathBuf>,
    },
    /// Remove a server's entries from known_hosts
    Forget {
        host: String,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        known_hosts: Option<PathBuf>,
    },
    /// Validate and append a client public key line to authorized_keys
    Authorize {
        /// Public key line (or '-' to read from stdin)
        pub_line: String,
        #[arg(long, default_value = "/etc/srsync/authorized_keys")]
        file: PathBuf,
        #[arg(long)]
        expires: Option<String>,
    },
    /// Revoke a client key by its authorized_keys name
    Revoke {
        name: String,
        #[arg(long, default_value = "/etc/srsync/authorized_keys")]
        file: PathBuf,
    },
}

#[derive(Args, Debug, Clone)]
pub struct SyncArgs {
    /// Archive mode (-rlptgo)
    #[arg(short = 'a', long)]
    pub archive: bool,
    #[arg(short = 'r', long)]
    pub recursive: bool,
    #[arg(long)]
    pub no_recursive: bool,
    #[arg(short = 'l', long)]
    pub links: bool,
    #[arg(long)]
    pub no_links: bool,
    #[arg(short = 'p', long)]
    pub perms: bool,
    #[arg(long)]
    pub no_perms: bool,
    #[arg(short = 't', long)]
    pub times: bool,
    #[arg(long)]
    pub no_times: bool,
    #[arg(short = 'o', long)]
    pub owner: bool,
    #[arg(short = 'g', long)]
    pub group: bool,
    #[arg(short = 'X', long)]
    pub xattrs: bool,
    #[arg(long)]
    pub preserve_suid: bool,
    #[arg(long)]
    pub safe_links: bool,
    #[arg(long = "xattr-namespace", action = clap::ArgAction::Append)]
    pub xattr_namespaces: Vec<String>,
    #[arg(short = 'H', long)]
    pub hard_links: bool,

    /// Compare files by full BLAKE3 checksum instead of size + mtime
    #[arg(short = 'c', long)]
    pub checksum: bool,
    #[arg(long)]
    pub size_only: bool,
    /// Mtime comparison tolerance in seconds
    #[arg(long, default_value_t = 0)]
    pub modify_window: u64,
    /// Skip files that are newer on the destination
    #[arg(short = 'u', long)]
    pub update: bool,
    #[arg(long)]
    pub ignore_existing: bool,
    #[arg(long)]
    pub existing: bool,

    /// Disable delta transfer; always send whole files
    #[arg(short = 'W', long)]
    pub whole_file: bool,
    /// Compress transfer streams with zstd
    #[arg(short = 'z', long)]
    pub compress: bool,
    #[arg(long)]
    pub compress_level: Option<i8>,
    /// Comma-separated file extensions to skip compressing
    #[arg(long)]
    pub skip_compress: Option<String>,
    /// Concurrent transfer streams
    #[arg(short = 'j', long)]
    pub jobs: Option<u16>,
    /// Bandwidth limit (e.g. 50M, 500K)
    #[arg(long)]
    pub bwlimit: Option<String>,

    /// Delete extraneous files from destination after successful transfer
    #[arg(long)]
    pub delete: bool,
    #[arg(long)]
    pub delete_excluded: bool,
    #[arg(long)]
    pub max_delete: Option<u64>,
    /// Dry run: show what would happen without modifying the destination
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    #[arg(long)]
    pub partial: bool,
    #[arg(long)]
    pub no_partial: bool,
    #[arg(long)]
    pub fsync: bool,
    #[arg(short = 'x', long)]
    pub one_file_system: bool,
    #[arg(long)]
    pub numeric_ids: bool,
    #[arg(long)]
    pub mkpath: bool,
    #[arg(long)]
    pub min_size: Option<String>,
    #[arg(long)]
    pub max_size: Option<String>,

    #[arg(long = "exclude")]
    pub exclude: Vec<String>,
    #[arg(long = "include")]
    pub include: Vec<String>,
    #[arg(long = "exclude-from")]
    pub exclude_from: Vec<PathBuf>,
    #[arg(long = "include-from")]
    pub include_from: Vec<PathBuf>,

    /// Shorthand for --partial --progress=bar
    #[arg(short = 'P')]
    pub short_p: bool,
    #[arg(long, num_args = 0..=1, default_missing_value = "bar")]
    pub progress: Option<String>,
    #[arg(long)]
    pub no_progress: bool,
    /// Print rsync-style itemize lines
    #[arg(short = 'i', long)]
    pub itemize_changes: bool,
    /// Increase verbosity (-v, -vv, -vvv)
    #[arg(short = 'v', long, action = clap::ArgAction::Count)]
    pub verbose: u8,
    /// Quiet: suppress progress and summary
    #[arg(short = 'q', long)]
    pub quiet: bool,
    /// Print detailed end-of-run statistics report
    #[arg(long)]
    pub stats: bool,
    #[arg(long, default_value = "text")]
    pub stats_format: String,
    #[arg(long)]
    pub stats_file: Option<PathBuf>,
    #[arg(long)]
    pub debug: Option<String>,
    #[arg(long)]
    pub log_file: Option<PathBuf>,
    #[arg(long, default_value = "text")]
    pub log_format: String,

    #[arg(long)]
    pub identity: Option<PathBuf>,
    #[arg(long)]
    pub known_hosts: Option<PathBuf>,
    #[arg(long)]
    pub host_fingerprint: Option<String>,
    #[arg(long)]
    pub require_pq_host: bool,
    #[arg(long)]
    pub port: Option<u16>,
    #[arg(short = '4', conflicts_with = "ipv6")]
    pub ipv4: bool,
    #[arg(short = '6', conflicts_with = "ipv4")]
    pub ipv6: bool,
    #[arg(long)]
    pub congestion: Option<String>,
    /// QUIC per-stream receive window (8 MiB to 256 MiB)
    #[arg(long)]
    pub stream_window: Option<String>,
    /// Persistent cache directory for receiver-side delta signatures
    #[arg(long)]
    pub signature_cache: Option<PathBuf>,
    #[arg(long)]
    pub connect_timeout: Option<String>,
    #[arg(long)]
    pub io_timeout: Option<String>,
    #[arg(long)]
    pub retries: Option<u32>,
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Sources followed by destination
    #[arg(value_name = "SRC... DEST")]
    pub operands: Vec<OsString>,
}

/// Parse CLI args while preserving exact interleaved order of `--exclude`/`--include` rules (§12.3).
pub fn parse_cli_from<I, T>(itr: I) -> Result<(Cli, Vec<FilterRule>), clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let matches = Cli::command().try_get_matches_from(itr)?;
    let cli = Cli::from_arg_matches(&matches)?;
    let filters = extract_ordered_filters(&matches).unwrap_or_default();
    Ok((cli, filters))
}

pub fn extract_ordered_filters(matches: &ArgMatches) -> Result<Vec<FilterRule>, CliError> {
    enum RawFilter {
        Inline(FilterAction, String),
        File(FilterAction, PathBuf),
    }

    let mut indexed: Vec<(usize, RawFilter)> = Vec::new();

    if let (Some(indices), Some(vals)) = (
        matches.indices_of("exclude"),
        matches.get_many::<String>("exclude"),
    ) {
        for (i, v) in indices.zip(vals) {
            indexed.push((i, RawFilter::Inline(FilterAction::Exclude, v.clone())));
        }
    }
    if let (Some(indices), Some(vals)) = (
        matches.indices_of("include"),
        matches.get_many::<String>("include"),
    ) {
        for (i, v) in indices.zip(vals) {
            indexed.push((i, RawFilter::Inline(FilterAction::Include, v.clone())));
        }
    }
    if let (Some(indices), Some(vals)) = (
        matches.indices_of("exclude_from"),
        matches.get_many::<PathBuf>("exclude_from"),
    ) {
        for (i, v) in indices.zip(vals) {
            indexed.push((i, RawFilter::File(FilterAction::Exclude, v.clone())));
        }
    }
    if let (Some(indices), Some(vals)) = (
        matches.indices_of("include_from"),
        matches.get_many::<PathBuf>("include_from"),
    ) {
        for (i, v) in indices.zip(vals) {
            indexed.push((i, RawFilter::File(FilterAction::Include, v.clone())));
        }
    }

    indexed.sort_by_key(|(idx, _)| *idx);
    let mut rules = Vec::new();
    for (_, raw) in indexed {
        match raw {
            RawFilter::Inline(action, pat) => rules.push(FilterRule {
                action,
                pattern: pat.into_bytes(),
            }),
            RawFilter::File(action, path) => {
                let text = std::fs::read_to_string(&path).map_err(|e| {
                    CliError::usage(format!(
                        "failed to read filter file {}: {e}",
                        path.display()
                    ))
                })?;
                rules.extend(parse_filter_file(&text, action));
            }
        }
    }
    Ok(rules)
}
