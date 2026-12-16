use std::collections::HashSet;
use std::error::Error;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use fs_err as fs;

use crate::sysroot::{Sysroot, join_target_path, target_parent};

#[derive(Debug)]
pub enum LdSoConfError {
    /// I/O error
    Io(io::Error),
    /// Glob iteration error
    Glob(glob::GlobError),
    /// Invalid include directive
    InvalidIncludeDirective(String),
}

impl fmt::Display for LdSoConfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LdSoConfError::Io(e) => e.fmt(f),
            LdSoConfError::Glob(e) => e.fmt(f),
            LdSoConfError::InvalidIncludeDirective(line) => {
                write!(f, "invalid include directive: {}", line)
            }
        }
    }
}

impl Error for LdSoConfError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            LdSoConfError::Io(e) => e.source(),
            LdSoConfError::Glob(e) => e.source(),
            LdSoConfError::InvalidIncludeDirective(_) => None,
        }
    }
}

impl From<io::Error> for LdSoConfError {
    fn from(e: io::Error) -> Self {
        LdSoConfError::Io(e)
    }
}

impl From<glob::GlobError> for LdSoConfError {
    fn from(e: glob::GlobError) -> Self {
        LdSoConfError::Glob(e)
    }
}

/// Parse the `ld.so.conf` file on Linux
pub fn parse_ld_so_conf(
    path: impl AsRef<Path>,
    root: impl AsRef<Path>,
) -> Result<Vec<String>, LdSoConfError> {
    let path = path.as_ref();
    let root = root.as_ref();
    let conf = fs::read_to_string(path)?;
    let mut paths = Vec::new();
    for line in conf.lines() {
        if line.starts_with("#") {
            continue;
        }
        if let Some(include_path) = line.strip_prefix("include ") {
            let include_path = if !include_path.starts_with('/') {
                let parent = path.parent().unwrap();
                parent.join(include_path).display().to_string()
            } else {
                root.join(include_path.strip_prefix('/').unwrap_or(include_path))
                    .display()
                    .to_string()
            };
            for path in glob::glob(&include_path).map_err(|err| {
                LdSoConfError::InvalidIncludeDirective(format!("{} in '{}'", err, line))
            })? {
                let path = path?;
                paths.extend(parse_ld_so_conf(&path, root)?);
            }
        } else {
            paths.push(
                root.join(line.strip_prefix('/').unwrap_or(line))
                    .display()
                    .to_string(),
            );
        }
    }
    Ok(paths)
}

pub(crate) fn parse_ld_so_conf_in_sysroot(sysroot: &Sysroot, target_path: &str) -> Vec<String> {
    let mut visited = HashSet::new();
    let mut seen_dirs = HashSet::new();
    let mut out = Vec::new();
    parse_ld_so_conf_in_sysroot_inner(sysroot, target_path, &mut visited, &mut seen_dirs, &mut out);
    out
}

fn parse_ld_so_conf_in_sysroot_inner(
    sysroot: &Sysroot,
    target_path: &str,
    visited: &mut HashSet<PathBuf>,
    seen_dirs: &mut HashSet<String>,
    out: &mut Vec<String>,
) {
    let Ok(Some(resolved)) = sysroot.resolve_file(target_path) else {
        return;
    };
    if !visited.insert(resolved.host_path.clone()) {
        return;
    }
    let Ok(content) = fs::read_to_string(&resolved.host_path) else {
        return;
    };
    let current_dir = target_parent(&resolved.target_path).unwrap_or_else(|| "/".to_string());

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == "hwcap"
            || line
                .strip_prefix("hwcap")
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_whitespace()))
        {
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("include")
            .filter(|rest| rest.starts_with(|c: char| c.is_ascii_whitespace()))
        {
            for pattern in rest.split_whitespace() {
                let target_pattern = if pattern.starts_with('/') {
                    pattern.to_string()
                } else {
                    join_target_path(&current_dir, pattern)
                };
                for matched in expand_sysroot_glob(sysroot, &target_pattern) {
                    parse_ld_so_conf_in_sysroot_inner(sysroot, &matched, visited, seen_dirs, out);
                }
            }
            continue;
        }
        if line.starts_with('/') && seen_dirs.insert(line.to_string()) {
            out.push(line.to_string());
        }
    }
}

fn has_glob_meta(segment: &str) -> bool {
    segment.contains(['*', '?', '['])
}

fn expand_sysroot_glob(sysroot: &Sysroot, target_pattern: &str) -> Vec<String> {
    if !target_pattern.starts_with('/') {
        return Vec::new();
    }
    let segments: Vec<&str> = target_pattern
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    if segments.is_empty() {
        return Vec::new();
    }
    if !segments.iter().any(|segment| has_glob_meta(segment)) {
        return vec![target_pattern.to_string()];
    }

    let mut matches = Vec::new();
    expand_sysroot_glob_segments(sysroot, "/", &segments, &mut matches);
    matches
}

fn expand_sysroot_glob_segments(
    sysroot: &Sysroot,
    base_dir: &str,
    remaining: &[&str],
    out: &mut Vec<String>,
) {
    let mut idx = 0;
    let mut current = base_dir.to_string();
    while idx < remaining.len() && !has_glob_meta(remaining[idx]) {
        current = join_target_path(&current, remaining[idx]);
        idx += 1;
    }

    if idx == remaining.len() {
        out.push(current);
        return;
    }

    let Ok(Some(resolved_dir)) = sysroot.resolve_dir(&current) else {
        return;
    };
    let Ok(pattern) = glob::Pattern::new(remaining[idx]) else {
        return;
    };
    let Ok(read_dir) = fs::read_dir(&resolved_dir.host_path) else {
        return;
    };

    let mut names = Vec::new();
    for entry in read_dir.flatten() {
        if let Some(name) = entry.file_name().to_str()
            && pattern.matches(name)
        {
            names.push(name.to_string());
        }
    }
    names.sort();

    let rest = &remaining[idx + 1..];
    for name in names {
        let child_target = join_target_path(&resolved_dir.target_path, &name);
        if rest.is_empty() {
            out.push(child_target);
        } else {
            expand_sysroot_glob_segments(sysroot, &child_target, rest, out);
        }
    }
}

pub(crate) fn parse_musl_ld_path_in_sysroot(
    sysroot: &Sysroot,
    target_path: &str,
) -> Option<Vec<String>> {
    let resolved = sysroot.resolve_file(target_path).ok()??;
    let content = fs::read_to_string(&resolved.host_path).ok()?;
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();
    for entry in content.split([':', '\n']) {
        let trimmed = entry.trim();
        if trimmed.starts_with('/') && seen.insert(trimmed.to_string()) {
            dirs.push(trimmed.to_string());
        }
    }
    Some(dirs)
}
