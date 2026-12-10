use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use srsync_proto::{RemotePath, validate_module_name};

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum Operand {
    Local {
        path: PathBuf,
        trailing_slash: bool,
    },
    Remote {
        host: String,
        port: Option<u16>,
        module: String,
        path: Vec<u8>,
        trailing_slash: bool,
    },
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct LsTarget {
    pub host: String,
    pub port: Option<u16>,
    pub module: Option<String>,
    pub path: Vec<u8>,
    pub trailing_slash: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct OperandError(pub String);

impl std::fmt::Display for OperandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for OperandError {}

/// Parse one CLI operand (source or destination) per §12.2.
pub fn parse_operand(raw: &OsStr) -> Result<Operand, OperandError> {
    let b = raw.as_bytes();
    if b.is_empty() {
        return Err(OperandError("empty path".into()));
    }
    if b.contains(&0) {
        return Err(OperandError("path contains NUL byte".into()));
    }
    if let Some((host, port, rest)) = split_remote(b)? {
        let (module, path, trailing_slash) = parse_module_and_path(rest)?;
        return Ok(Operand::Remote {
            host,
            port,
            module,
            path,
            trailing_slash,
        });
    }
    let trailing_slash = b.ends_with(b"/");
    Ok(Operand::Local {
        path: PathBuf::from(raw),
        trailing_slash,
    })
}

/// Parse `srsync ls HOST:[MODULE[/PATH]]` target (§12.2).
pub fn parse_ls_target(raw: &OsStr) -> Result<LsTarget, OperandError> {
    let b = raw.as_bytes();
    if b.is_empty() {
        return Err(OperandError("empty ls target".into()));
    }
    let Some((host, port, rest)) = split_remote(b)? else {
        return Err(OperandError(
            "ls target must be remote (HOST: or HOST:MODULE[/PATH])".into(),
        ));
    };
    if rest.is_empty() {
        return Ok(LsTarget {
            host,
            port,
            module: None,
            path: Vec::new(),
            trailing_slash: false,
        });
    }
    let (module, path, trailing_slash) = parse_module_and_path(rest)?;
    Ok(LsTarget {
        host,
        port,
        module: Some(module),
        path,
        trailing_slash,
    })
}

type SplitRemote<'a> = (String, Option<u16>, &'a [u8]);

fn split_remote(b: &[u8]) -> Result<Option<SplitRemote<'_>>, OperandError> {
    if let Some(after_scheme) = b.strip_prefix(b"srsync://") {
        let (auth, rest) = match after_scheme.iter().position(|&c| c == b'/') {
            Some(i) => (&after_scheme[..i], &after_scheme[i + 1..]),
            None => (after_scheme, &b""[..]),
        };
        let (host, port) = parse_authority(auth)?;
        return Ok(Some((host, port, rest)));
    }
    if b[0] == b'[' {
        // Bracketed IPv6 literal: [addr]:rest (no port in colon form; use --port or srsync://)
        let close = b
            .iter()
            .position(|&c| c == b']')
            .ok_or_else(|| OperandError("unclosed '[' in remote host".into()))?;
        let after = &b[close + 1..];
        if !after.starts_with(b":") {
            return Err(OperandError(
                "expected ':' after ']' in remote operand".into(),
            ));
        }
        let host = std::str::from_utf8(&b[1..close])
            .map_err(|_| OperandError("non-UTF-8 host name".into()))?;
        if host.is_empty() {
            return Err(OperandError("empty host name".into()));
        }
        return Ok(Some((host.to_owned(), None, &after[1..])));
    }
    // Colon form: remote iff a ':' precedes any '/'.
    let colon = b.iter().position(|&c| c == b':');
    let slash = b.iter().position(|&c| c == b'/');
    match (colon, slash) {
        (Some(c), None) => split_colon_host(&b[..c], &b[c + 1..]).map(Some),
        (Some(c), Some(s)) if c < s => split_colon_host(&b[..c], &b[c + 1..]).map(Some),
        _ => Ok(None),
    }
}

fn split_colon_host<'a>(host: &[u8], rest: &'a [u8]) -> Result<(String, Option<u16>, &'a [u8]), OperandError> {
    if host.is_empty() {
        return Err(OperandError("empty host name before ':'".into()));
    }
    let host = std::str::from_utf8(host).map_err(|_| OperandError("non-UTF-8 host name".into()))?;
    if host.bytes().any(|c| c.is_ascii_whitespace()) {
        return Err(OperandError("whitespace in host name".into()));
    }
    Ok((host.to_owned(), None, rest))
}

fn parse_authority(auth: &[u8]) -> Result<(String, Option<u16>), OperandError> {
    if auth.is_empty() {
        return Err(OperandError("empty host in srsync:// URL".into()));
    }
    let s = std::str::from_utf8(auth).map_err(|_| OperandError("non-UTF-8 host name".into()))?;
    if let Some(rest) = s.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| OperandError("unclosed '[' in srsync:// URL".into()))?;
        let host = &rest[..close];
        if host.is_empty() {
            return Err(OperandError("empty host in srsync:// URL".into()));
        }
        let after = &rest[close + 1..];
        let port = match after {
            "" => None,
            p if p.starts_with(':') => Some(
                p[1..]
                    .parse::<u16>()
                    .map_err(|_| OperandError(format!("invalid port {:?}", &p[1..])))?,
            ),
            _ => return Err(OperandError("unexpected characters after ']'".into())),
        };
        return Ok((host.to_owned(), port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) => {
            if h.is_empty() {
                return Err(OperandError("empty host in srsync:// URL".into()));
            }
            let port = p
                .parse::<u16>()
                .map_err(|_| OperandError(format!("invalid port {p:?}")))?;
            Ok((h.to_owned(), Some(port)))
        }
        None => Ok((s.to_owned(), None)),
    }
}

fn parse_module_and_path(rest: &[u8]) -> Result<(String, Vec<u8>, bool), OperandError> {
    if rest.is_empty() {
        return Err(OperandError(
            "missing module name (use 'srsync ls HOST:' to list modules)".into(),
        ));
    }
    if rest[0] == b'/' {
        return Err(OperandError(
            "remote paths start with a module name, not \"/\"".into(),
        ));
    }
    let (mod_bytes, tail) = match rest.iter().position(|&c| c == b'/') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, &b""[..]),
    };
    let module = validate_module_name(mod_bytes).map_err(|e| OperandError(e.into()))?;
    let trailing_slash = tail.ends_with(b"/") || tail.ends_with(b"/.") || tail == b".";
    let mut comps: Vec<&[u8]> = Vec::new();
    for c in tail.split(|&x| x == b'/') {
        match c {
            b"" | b"." => continue,
            b".." => {
                return Err(OperandError(
                    "\"..\" is not allowed in a remote path".into(),
                ));
            }
            other => comps.push(other),
        }
    }
    let mut path = Vec::new();
    for (i, c) in comps.iter().enumerate() {
        if i > 0 {
            path.push(b'/');
        }
        path.extend_from_slice(c);
    }
    // Empty path inside a module always means the module root itself.
    let trailing_slash = if path.is_empty() { true } else { trailing_slash };
    Ok((module, path, trailing_slash))
}

#[derive(Debug, Clone)]
pub enum SyncPlan {
    Local {
        sources: Vec<(PathBuf, bool)>,
        dest: (PathBuf, bool),
    },
    Push {
        sources: Vec<(PathBuf, bool)>,
        host: String,
        port: Option<u16>,
        module: String,
        dest: RemotePath,
    },
    Pull {
        host: String,
        port: Option<u16>,
        module: String,
        sources: Vec<RemotePath>,
        dest: (PathBuf, bool),
    },
}

/// Validate the full operand list (sources + destination) per §3.3 & §12.2.
pub fn build_sync_plan(raw_operands: &[std::ffi::OsString]) -> Result<SyncPlan, OperandError> {
    if raw_operands.len() < 2 {
        return Err(OperandError(
            "expected at least one SOURCE and one DEST".into(),
        ));
    }
    let mut parsed = Vec::with_capacity(raw_operands.len());
    for raw in raw_operands {
        parsed.push(parse_operand(raw)?);
    }
    let dest = parsed
        .pop()
        .ok_or_else(|| OperandError("missing destination".into()))?;
    let sources = parsed;

    let any_src_remote = sources.iter().any(|o| matches!(o, Operand::Remote { .. }));
    let dest_remote = matches!(dest, Operand::Remote { .. });

    if any_src_remote && dest_remote {
        return Err(OperandError(
            "source and destination cannot both be remote".into(),
        ));
    }

    if !any_src_remote && !dest_remote {
        let mut local_srcs = Vec::with_capacity(sources.len());
        for s in sources {
            if let Operand::Local {
                path,
                trailing_slash,
            } = s
            {
                local_srcs.push((path, trailing_slash));
            }
        }
        if let Operand::Local {
            path,
            trailing_slash,
        } = dest
        {
            return Ok(SyncPlan::Local {
                sources: local_srcs,
                dest: (path, trailing_slash),
            });
        }
    } else if dest_remote {
        let mut local_srcs = Vec::with_capacity(sources.len());
        for s in sources {
            if let Operand::Local {
                path,
                trailing_slash,
            } = s
            {
                local_srcs.push((path, trailing_slash));
            }
        }
        if let Operand::Remote {
            host,
            port,
            module,
            path,
            trailing_slash,
        } = dest
        {
            return Ok(SyncPlan::Push {
                sources: local_srcs,
                host,
                port,
                module,
                dest: RemotePath {
                    path,
                    trailing_slash,
                },
            });
        }
    } else {
        // Pull: all sources must be remote and share the same host, port, and module.
        let mut host = String::new();
        let mut port = None;
        let mut module = String::new();
        let mut remote_srcs = Vec::with_capacity(sources.len());
        for (idx, s) in sources.into_iter().enumerate() {
            match s {
                Operand::Local { .. } => {
                    return Err(OperandError(
                        "cannot mix local and remote sources".into(),
                    ));
                }
                Operand::Remote {
                    host: h,
                    port: p,
                    module: m,
                    path,
                    trailing_slash,
                } => {
                    if idx == 0 {
                        host = h;
                        port = p;
                        module = m;
                    } else {
                        if !h.eq_ignore_ascii_case(&host) || p != port {
                            return Err(OperandError(
                                "all remote sources must refer to the same host".into(),
                            ));
                        }
                        if m != module {
                            return Err(OperandError(
                                "all remote sources must be in the same module".into(),
                            ));
                        }
                    }
                    remote_srcs.push(RemotePath {
                        path,
                        trailing_slash,
                    });
                }
            }
        }
        if let Operand::Local {
            path,
            trailing_slash,
        } = dest
        {
            return Ok(SyncPlan::Pull {
                host,
                port,
                module,
                sources: remote_srcs,
                dest: (path, trailing_slash),
            });
        }
    }

    Err(OperandError("invalid operand combination".into()))
}
