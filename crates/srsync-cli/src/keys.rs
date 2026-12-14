use std::io::{self, Read};
use std::time::Duration;

use srsync_net::{
    AddressFamily, Fingerprint, Identity, KeyAlgorithm, KnownHosts,
    authorize_key_in_file_with_expiry, default_key_name, format_host_port, pub_path_for,
    remove_key_in_file, scan_host,
};
use srsync_proto::DEFAULT_PORT;

use crate::cli::{KeyAlgoArg, KeyCommand, KeySubcommand, KeygenArgs};
use crate::config::{
    default_identity_path, default_known_hosts_path, expand_tilde, parse_duration,
};
use crate::exit::{CliError, map_net_error};

fn map_algo(a: KeyAlgoArg) -> KeyAlgorithm {
    match a {
        KeyAlgoArg::MlDsa65 => KeyAlgorithm::MlDsa65,
        KeyAlgoArg::Ed25519 => KeyAlgorithm::Ed25519,
    }
}

pub fn run_keygen(args: KeygenArgs) -> Result<(), CliError> {
    let key_path = args
        .output
        .map(|p| expand_tilde(&p))
        .unwrap_or_else(default_identity_path);
    let alg = map_algo(args.algo);
    let name = args.name.unwrap_or_else(default_key_name);
    let id = Identity::generate(alg).map_err(|e| map_net_error(e, None))?;
    let pub_path = id
        .save_keypair(&key_path, &name, args.force)
        .map_err(|e| map_net_error(e, None))?;

    println!("Generated {} identity key:", alg.cli_name());
    println!("  private key: {}", key_path.display());
    println!("  public file: {}", pub_path.display());
    println!("  public line: {}", id.public_line(&name));
    Ok(())
}

pub async fn run_key_command(cmd: KeyCommand) -> Result<(), CliError> {
    match cmd.sub {
        KeySubcommand::Show { identity, name } => {
            let key_path = identity
                .map(|p| expand_tilde(&p))
                .unwrap_or_else(default_identity_path);
            let id = Identity::load_file(&key_path).map_err(|e| map_net_error(e, None))?;
            let resolved_name = name
                .or_else(|| read_name_from_pub(&key_path))
                .unwrap_or_else(default_key_name);
            println!("{}", id.public_line(&resolved_name));
            Ok(())
        }
        KeySubcommand::Scan {
            host,
            port,
            ipv4,
            ipv6,
            connect_timeout,
        } => {
            let port = port.unwrap_or(DEFAULT_PORT);
            let family = if ipv4 {
                AddressFamily::V4Only
            } else if ipv6 {
                AddressFamily::V6Only
            } else {
                AddressFamily::Any
            };
            let timeout = match connect_timeout {
                Some(s) => parse_duration(&s)?,
                None => Duration::from_secs(10),
            };
            let (alg, fp) = scan_host(&host, port, family, timeout)
                .await
                .map_err(|e| map_net_error(e, None))?;
            println!("{} {} {fp}", format_host_port(&host, port), alg.pub_tag());
            Ok(())
        }
        KeySubcommand::Trust {
            host,
            fingerprint,
            port,
            algo,
            known_hosts,
        } => {
            let port = port.unwrap_or(DEFAULT_PORT);
            let fp =
                Fingerprint::parse(&fingerprint).map_err(|e| CliError::usage(e.to_string()))?;
            let kh_path = known_hosts
                .map(|p| expand_tilde(&p))
                .unwrap_or_else(default_known_hosts_path);
            let hp = format_host_port(&host, port);
            let alg = map_algo(algo);
            KnownHosts::trust_in_file(&kh_path, &hp, alg, fp)
                .map_err(|e| map_net_error(e, None))?;
            println!(
                "Trusted {hp} {} {fp} in {}",
                alg.pub_tag(),
                kh_path.display()
            );
            Ok(())
        }
        KeySubcommand::Forget {
            host,
            port,
            known_hosts,
        } => {
            let port = port.unwrap_or(DEFAULT_PORT);
            let kh_path = known_hosts
                .map(|p| expand_tilde(&p))
                .unwrap_or_else(default_known_hosts_path);
            let hp = format_host_port(&host, port);
            let removed =
                KnownHosts::forget_in_file(&kh_path, &hp).map_err(|e| map_net_error(e, None))?;
            println!(
                "Removed {removed} entry(s) for {hp} from {}",
                kh_path.display()
            );
            Ok(())
        }
        KeySubcommand::Authorize {
            pub_line,
            file,
            expires,
        } => {
            let line = if pub_line == "-" {
                let mut buf = String::new();
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| CliError::usage(format!("failed to read stdin: {e}")))?;
                buf
            } else {
                pub_line
            };
            let path = expand_tilde(&file);
            let entry = authorize_key_in_file_with_expiry(&path, &line, expires.as_deref())
                .map_err(|e| map_net_error(e, None))?;
            println!(
                "Authorized {} ({}) in {}",
                entry.name,
                entry.fingerprint,
                path.display()
            );
            Ok(())
        }
        KeySubcommand::Revoke { name, file } => {
            let path = expand_tilde(&file);
            if remove_key_in_file(&path, &name).map_err(|e| map_net_error(e, None))? {
                println!("Revoked key {name} from {}", path.display());
                Ok(())
            } else {
                Err(CliError::usage(format!(
                    "key {name:?} not found in {}",
                    path.display()
                )))
            }
        }
    }
}

pub fn read_name_from_pub(key_path: &std::path::Path) -> Option<String> {
    let pub_path = pub_path_for(key_path);
    let content = std::fs::read_to_string(pub_path).ok()?;
    content
        .lines()
        .find(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .and_then(|l| l.split_whitespace().nth(2))
        .map(ToOwned::to_owned)
}
