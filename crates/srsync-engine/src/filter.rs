use std::io;

use globset::{GlobBuilder, GlobMatcher};
use srsync_proto::{FilterAction, FilterRule, MAX_FILTER_PATTERN, MAX_FILTER_RULES};

struct CompiledRule {
    action: FilterAction,
    dir_only: bool,
    anchored: bool,
    has_slash: bool,
    matcher: GlobMatcher,
}

/// Ordered rsync-style filter rules, first match wins (§8.11).
pub struct FilterSet {
    rules: Vec<CompiledRule>,
}

impl FilterSet {
    pub fn compile(rules: &[FilterRule]) -> io::Result<Self> {
        if rules.len() > MAX_FILTER_RULES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many filter rules",
            ));
        }
        let mut compiled = Vec::with_capacity(rules.len());
        for rule in rules {
            if rule.pattern.len() > MAX_FILTER_PATTERN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "filter pattern too long",
                ));
            }
            let raw = String::from_utf8_lossy(&rule.pattern);
            let mut pat = raw.as_ref();
            let anchored = pat.starts_with('/');
            if anchored {
                pat = &pat[1..];
            }
            let dir_only = pat.ends_with('/');
            if dir_only {
                pat = &pat[..pat.len() - 1];
            }
            let has_slash = pat.contains('/');
            let glob = GlobBuilder::new(pat)
                .literal_separator(true)
                .build()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            compiled.push(CompiledRule {
                action: rule.action,
                dir_only,
                anchored,
                has_slash,
                matcher: glob.compile_matcher(),
            });
        }
        Ok(Self { rules: compiled })
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Returns `true` if the path should be included, `false` if excluded.
    /// `rel_path` is `/`-separated without leading/trailing `/`.
    pub fn is_included(&self, rel_path: &[u8], is_dir: bool) -> bool {
        if self.rules.is_empty() {
            return true;
        }
        let path_str = String::from_utf8_lossy(rel_path);
        let basename = path_str.rsplit('/').next().unwrap_or(&path_str);
        for rule in &self.rules {
            if rule.dir_only && !is_dir {
                continue;
            }
            let matched = if rule.anchored {
                rule.matcher.is_match(path_str.as_ref())
            } else if rule.has_slash {
                // Match against the full relative path or any trailing subpath after '/'
                rule.matcher.is_match(path_str.as_ref())
                    || path_str
                        .match_indices('/')
                        .any(|(i, _)| rule.matcher.is_match(&path_str[i + 1..]))
            } else {
                rule.matcher.is_match(basename)
            };
            if matched {
                return matches!(rule.action, FilterAction::Include);
            }
        }
        true
    }
}

/// Parse `--exclude-from` / `--include-from` file contents (`#` comments, blank lines ignored).
pub fn parse_filter_file(content: &str, action: FilterAction) -> Vec<FilterRule> {
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| FilterRule {
            action,
            pattern: l.as_bytes().to_vec(),
        })
        .collect()
}
