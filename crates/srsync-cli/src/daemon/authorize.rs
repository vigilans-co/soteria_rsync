use std::path::PathBuf;
use std::sync::Arc;

use srsync_engine::ReceivePolicy;
use srsync_fs::{EntryKind, Located, SafeRoot, escape_display};
use srsync_proto::{
    AbortCode, Direction, Hello, MAX_PULL_PATHS, ModuleInfo, RemotePath, split_relative,
};

use crate::daemon::config::{ValidatedDaemonConfig, ValidatedModule};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    pub code: AbortCode,
    pub message: String,
}

impl PolicyError {
    pub fn new(code: AbortCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Clone)]
pub struct Grant {
    pub module_name: String,
    pub module_path: PathBuf,
    pub root: Arc<SafeRoot>,
    pub bwlimit: Option<u64>,
    pub max_streams: u16,
    pub receive_policy: ReceivePolicy,
    pub max_delete: Option<u64>,
    pub signature_cache: Option<PathBuf>,
}

/// Ordered authorization checks on `Hello` (§13.3).
/// Unknown module and unauthorized key produce the exact same error ("module not available")
/// so clients cannot probe for module names!
pub fn check_policy(
    cfg: &ValidatedDaemonConfig,
    key_name: &str,
    hello: &Hello,
) -> Result<ValidatedModule, PolicyError> {
    // 1. Module lookup + allow check (identical error for both!)
    let module = cfg
        .modules
        .iter()
        .find(|m| m.name == hello.module && (m.allow.contains(key_name) || m.allow.contains("*")))
        .ok_or_else(|| PolicyError::new(AbortCode::PermissionDenied, "module not available"))?;

    // 2. Write permission on Push
    if hello.direction == Direction::Push && module.read_only {
        return Err(PolicyError::new(
            AbortCode::PermissionDenied,
            "module is read-only",
        ));
    }

    // 3. Delete permission (applies only on Push, §3.3 / §13.3)
    if hello.direction == Direction::Push && hello.options.delete && !module.allow_delete {
        return Err(PolicyError::new(
            AbortCode::PermissionDenied,
            "--delete is not allowed on this module",
        ));
    }
    if hello.direction == Direction::Push
        && hello.options.delete
        && module.receive_policy.append_only
    {
        return Err(PolicyError::new(
            AbortCode::PermissionDenied,
            "--delete is not allowed on an append-only module",
        ));
    }

    // 4. Paths cardinality
    match hello.direction {
        Direction::Push => {
            if hello.paths.len() != 1 {
                return Err(PolicyError::new(
                    AbortCode::Protocol,
                    "push must specify exactly one destination path",
                ));
            }
        }
        Direction::Pull => {
            if hello.paths.is_empty() || hello.paths.len() > MAX_PULL_PATHS {
                return Err(PolicyError::new(
                    AbortCode::Protocol,
                    "invalid number of pull paths",
                ));
            }
        }
    }

    // 5. Strict wire-path syntax validation (no "..", ".", leading/trailing/doubled "/")
    for rp in &hello.paths {
        if let Err(e) = split_relative(&rp.path) {
            return Err(PolicyError::new(
                AbortCode::Protocol,
                format!("invalid remote path: {e}"),
            ));
        }
    }

    Ok(module.clone())
}

/// Open the module `SafeRoot` and validate every `Hello.paths` entry against it (§13.3).
pub fn authorize(
    cfg: &ValidatedDaemonConfig,
    key_name: &str,
    hello: &Hello,
) -> Result<Grant, PolicyError> {
    let module = check_policy(cfg, key_name, hello)?;
    let root = SafeRoot::open(&module.path)
        .map(Arc::new)
        .map_err(|e| PolicyError::new(AbortCode::Io, format!("cannot open module: {e}")))?;

    match hello.direction {
        Direction::Pull => {
            for rp in &hello.paths {
                validate_pull_path(&root, &module.name, rp)?;
            }
        }
        Direction::Push => {
            if let Some(rp) = hello.paths.first() {
                validate_push_path(&root, &module.name, rp, hello.options.mkpath)?;
            }
        }
    }

    // Effective bandwidth limit: min of session, module, and client limits.
    let bwlimit = [cfg.max_bw_per_session, module.max_bw, hello.options.bwlimit]
        .into_iter()
        .flatten()
        .min();
    let max_streams = cfg.max_streams_per_session.min(hello.options.jobs.max(1));
    let max_delete = effective_max_delete(hello.options.max_delete, module.max_delete);

    Ok(Grant {
        module_name: module.name,
        module_path: module.path,
        root,
        bwlimit,
        max_streams,
        receive_policy: module.receive_policy,
        max_delete,
        signature_cache: module.signature_cache,
    })
}

pub fn effective_max_delete(client: Option<u64>, module: Option<u64>) -> Option<u64> {
    match (client, module) {
        (Some(client), Some(module)) => Some(client.min(module)),
        (Some(client), None) => Some(client),
        (None, Some(module)) => Some(module),
        (None, None) => None,
    }
}

fn validate_pull_path(root: &SafeRoot, module: &str, rp: &RemotePath) -> Result<(), PolicyError> {
    let loc = root
        .locate(&rp.path, None)
        .map_err(|e| format_locate_err(root, module, &rp.path, e))?;
    match loc {
        Located::Root => Ok(()),
        Located::Entry { kind: None, .. } => Err(PolicyError::new(
            AbortCode::NotFound,
            format!(
                "{}/{}: no such file or directory",
                module,
                escape_display(&rp.path)
            ),
        )),
        Located::Entry {
            kind: Some(EntryKind::Dir),
            ..
        } => Ok(()),
        Located::Entry {
            kind: Some(EntryKind::Symlink),
            ..
        } if rp.trailing_slash => Err(PolicyError::new(
            AbortCode::NotFound,
            format!(
                "{}/{}: not a directory (symbolic links are not followed)",
                module,
                escape_display(&rp.path)
            ),
        )),
        Located::Entry { kind: Some(_), .. } if rp.trailing_slash => Err(PolicyError::new(
            AbortCode::NotFound,
            format!("{}/{}: not a directory", module, escape_display(&rp.path)),
        )),
        Located::Entry { kind: Some(_), .. } => Ok(()),
    }
}

fn validate_push_path(
    root: &SafeRoot,
    module: &str,
    rp: &RemotePath,
    mkpath: bool,
) -> Result<(), PolicyError> {
    if rp.path.is_empty() {
        return Ok(());
    }
    let comps = split_relative(&rp.path)
        .map_err(|e| PolicyError::new(AbortCode::Protocol, e.to_string()))?;
    let Some((_, parents)) = comps.split_last() else {
        return Ok(());
    };
    // Walk parents (don't create yet; if mkpath=false, parents must already exist).
    if !mkpath {
        if let Err(e) = root.open_dir(parents, None) {
            return Err(format_locate_err(root, module, &rp.path, e));
        }
    } else {
        // With mkpath, walk existing prefix to ensure no symlink or file blocks creation.
        if let Some((sub, is_link, inner)) = root.diagnose_walk(&rp.path)
            && inner.kind() != std::io::ErrorKind::NotFound
        {
            if is_link {
                return Err(PolicyError::new(
                    AbortCode::NotFound,
                    format!(
                        "{}/{}: not a directory (symbolic links are not followed)",
                        module,
                        escape_display(&sub)
                    ),
                ));
            }
            return Err(PolicyError::new(
                AbortCode::NotFound,
                format!("{}/{}: {inner}", module, escape_display(&sub)),
            ));
        }
        return Ok(());
    }

    let loc = root
        .locate(&rp.path, None)
        .map_err(|e| format_locate_err(root, module, &rp.path, e))?;
    if let Located::Entry {
        kind: Some(kind), ..
    } = loc
        && rp.trailing_slash
        && kind != EntryKind::Dir
    {
        let suffix = if kind == EntryKind::Symlink {
            " (symbolic links are not followed)"
        } else {
            ""
        };
        return Err(PolicyError::new(
            AbortCode::NotFound,
            format!(
                "{}/{}: not a directory{suffix}",
                module,
                escape_display(&rp.path)
            ),
        ));
    }
    Ok(())
}

fn format_locate_err(
    root: &SafeRoot,
    module: &str,
    rel: &[u8],
    err: std::io::Error,
) -> PolicyError {
    if let Some((sub, is_link, inner)) = root.diagnose_walk(rel) {
        if is_link {
            return PolicyError::new(
                AbortCode::NotFound,
                format!(
                    "{}/{}: not a directory (symbolic links are not followed)",
                    module,
                    escape_display(&sub)
                ),
            );
        }
        return PolicyError::new(
            AbortCode::NotFound,
            format!("{}/{}: {inner}", module, escape_display(&sub)),
        );
    }
    PolicyError::new(
        AbortCode::NotFound,
        format!("{}/{}: {err}", module, escape_display(rel)),
    )
}

/// Modules visible to `key_name` for `Control::ListModules` (§3.3.5, §13.3).
/// Deliberately omits filesystem paths.
pub fn visible_modules(cfg: &ValidatedDaemonConfig, key_name: &str) -> Vec<ModuleInfo> {
    cfg.modules
        .iter()
        .filter(|m| m.allow.contains(key_name) || m.allow.contains("*"))
        .map(|m| ModuleInfo {
            name: m.name.clone(),
            comment: m.comment.clone(),
            read_only: m.read_only,
        })
        .collect()
}
