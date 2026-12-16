use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::path::{Component, Path, PathBuf};

use fs_err as fs;

use crate::Error;

const MAX_SYMLINK_HOPS: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedPath {
    pub(crate) host_path: PathBuf,
    pub(crate) target_path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResolveKind {
    File,
    Dir,
}

#[derive(Debug)]
pub(crate) enum PathResolveError {
    TooManySymlinks(String),
    EscapesRoot(String),
    InvalidPath(String),
    Io(io::Error),
}

impl fmt::Display for PathResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PathResolveError::TooManySymlinks(path) => {
                write!(f, "too many levels of symbolic links: {path}")
            }
            PathResolveError::EscapesRoot(path) => {
                write!(f, "path escapes sysroot: {path}")
            }
            PathResolveError::InvalidPath(path) => {
                write!(f, "invalid target path: {path}")
            }
            PathResolveError::Io(err) => err.fmt(f),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Sysroot {
    raw_root: PathBuf,
    root: PathBuf,
}

impl Sysroot {
    pub(crate) fn new(root: &Path) -> Result<Self, Error> {
        let canonical = fs::canonicalize(root)?;
        let metadata = fs::metadata(&canonical)?;
        if !metadata.is_dir() {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::NotADirectory,
                format!("sysroot is not a directory: {}", root.display()),
            )));
        }
        Ok(Self {
            raw_root: root.to_path_buf(),
            root: canonical,
        })
    }

    pub(crate) fn resolve_file(
        &self,
        target_path: &str,
    ) -> Result<Option<ResolvedPath>, PathResolveError> {
        self.resolve(target_path, ResolveKind::File)
    }

    pub(crate) fn resolve_dir(
        &self,
        target_path: &str,
    ) -> Result<Option<ResolvedPath>, PathResolveError> {
        self.resolve(target_path, ResolveKind::Dir)
    }

    pub(crate) fn resolve(
        &self,
        target_path: &str,
        kind: ResolveKind,
    ) -> Result<Option<ResolvedPath>, PathResolveError> {
        if !is_valid_target_path(target_path) {
            return Err(PathResolveError::InvalidPath(target_path.to_string()));
        }

        let mut trailing_slash = target_path.ends_with('/');
        if kind == ResolveKind::File && trailing_slash {
            return Ok(None);
        }
        if kind == ResolveKind::Dir && target_path == "/" {
            return Ok(Some(ResolvedPath {
                host_path: self.root.clone(),
                target_path: "/".to_string(),
            }));
        }

        let mut pending: VecDeque<String> = target_path
            .split('/')
            .filter(|component| !component.is_empty())
            .map(ToString::to_string)
            .collect();

        let mut target_components: Vec<String> = Vec::new();
        let mut host_path = self.root.clone();
        let mut links: usize = 0;
        let mut last_meta: Option<std::fs::Metadata> = None;

        while let Some(component) = pending.pop_front() {
            if component.is_empty() || component == "." {
                continue;
            }
            if component == ".." {
                if target_components.is_empty() {
                    return Err(PathResolveError::EscapesRoot(target_path.to_string()));
                }
                target_components.pop();
                host_path.pop();
                last_meta = None;
                continue;
            }

            if !is_valid_target_component(&component) {
                return Err(PathResolveError::InvalidPath(target_path.to_string()));
            }

            target_components.push(component.clone());
            host_path.push(&component);

            let meta = match fs::symlink_metadata(&host_path) {
                Ok(meta) => meta,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Ok(None);
                }
                Err(err) => return Err(PathResolveError::Io(err)),
            };

            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                    && !meta.is_symlink()
                {
                    return Err(PathResolveError::InvalidPath(format!(
                        "unsupported reparse point: {}",
                        format_target_path(&target_components)
                    )));
                }
            }

            if meta.is_symlink() {
                links += 1;
                if links > MAX_SYMLINK_HOPS {
                    return Err(PathResolveError::TooManySymlinks(target_path.to_string()));
                }

                let link_target = fs::read_link(&host_path).map_err(PathResolveError::Io)?;
                let link_str = link_target
                    .to_str()
                    .ok_or_else(|| PathResolveError::InvalidPath(target_path.to_string()))?;

                if link_str.is_empty() || !is_valid_link_target(link_str) {
                    return Err(PathResolveError::InvalidPath(target_path.to_string()));
                }

                if link_str.starts_with('/') {
                    target_components.clear();
                    host_path = self.root.clone();
                } else {
                    target_components.pop();
                    host_path.pop();
                }

                if pending.is_empty() && link_str.ends_with('/') {
                    trailing_slash = true;
                }

                for seg in link_str
                    .split('/')
                    .filter(|segment| !segment.is_empty())
                    .rev()
                {
                    pending.push_front(seg.to_string());
                }
                last_meta = None;
            } else if !pending.is_empty() {
                if !meta.is_dir() {
                    return Ok(None);
                }
                last_meta = Some(meta);
            } else {
                last_meta = Some(meta);
            }
        }

        if kind == ResolveKind::File && trailing_slash {
            return Ok(None);
        }

        if target_components.is_empty() {
            return match kind {
                ResolveKind::Dir => Ok(Some(ResolvedPath {
                    host_path,
                    target_path: "/".to_string(),
                })),
                ResolveKind::File => Ok(None),
            };
        }

        let meta = match last_meta {
            Some(meta) => meta,
            None => match fs::symlink_metadata(&host_path) {
                Ok(meta) => meta,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Ok(None);
                }
                Err(err) => return Err(PathResolveError::Io(err)),
            },
        };

        let matches_kind = match kind {
            ResolveKind::File => meta.is_file(),
            ResolveKind::Dir => meta.is_dir(),
        };
        if !matches_kind {
            return Ok(None);
        }

        Ok(Some(ResolvedPath {
            host_path,
            target_path: format_target_path(&target_components),
        }))
    }

    pub(crate) fn resolve_input(
        &self,
        input_path: &Path,
    ) -> Result<(PathBuf, Option<String>), Error> {
        if let Some(target_path) = self.strip_sysroot_to_target(input_path) {
            return match self.resolve_file(&target_path) {
                Ok(Some(resolved)) => Ok((resolved.host_path, Some(resolved.target_path))),
                Ok(None) => Err(Error::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("input binary not found in sysroot: {target_path}"),
                ))),
                Err(PathResolveError::Io(err)) => Err(Error::Io(err)),
                Err(err) => Err(Error::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    err.to_string(),
                ))),
            };
        }

        if let Ok(canon) = fs::canonicalize(input_path)
            && let Ok(rel) = canon.strip_prefix(&self.root)
            && let Some(target_path) = relative_path_to_target(rel)
        {
            return Ok((canon, Some(target_path)));
        }

        Ok((input_path.to_path_buf(), None))
    }

    pub(crate) fn normalize_additional_path(&self, path: &Path) -> Option<String> {
        if let Some(target_path) = self.strip_sysroot_to_target(path) {
            return Some(target_path);
        }
        path.to_str()
            .filter(|s| s.starts_with('/'))
            .map(ToString::to_string)
    }

    pub(crate) fn candidate_host_path(&self, target_path: &str) -> PathBuf {
        let mut components: Vec<&str> = Vec::new();
        for component in target_path
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
        {
            if component == ".." {
                components.pop();
            } else {
                components.push(component);
            }
        }
        let mut path = self.root.clone();
        for component in components {
            path.push(component);
        }
        path
    }

    fn strip_sysroot_to_target(&self, path: &Path) -> Option<String> {
        if let Ok(rel) = path.strip_prefix(&self.raw_root) {
            return relative_path_to_target(rel);
        }
        if let Ok(rel) = path.strip_prefix(&self.root) {
            return relative_path_to_target(rel);
        }
        if let Ok(abs_path) = std::path::absolute(path) {
            if let Ok(abs_raw_root) = std::path::absolute(&self.raw_root)
                && let Ok(rel) = abs_path.strip_prefix(&abs_raw_root)
            {
                return relative_path_to_target(rel);
            }
            if let Ok(rel) = abs_path.strip_prefix(&self.root) {
                return relative_path_to_target(rel);
            }
            // Handle symlinked ancestor aliases of the sysroot (e.g. /var -> /private/var on macOS)
            // without calling canonicalize on path segments inside the sysroot itself.
            let ancestors: Vec<&Path> = abs_path.ancestors().collect();
            for anc in ancestors.into_iter().rev() {
                if anc.as_os_str().is_empty() {
                    continue;
                }
                if fs::canonicalize(anc).ok().as_deref() == Some(self.root.as_path())
                    && let Ok(rel) = abs_path.strip_prefix(anc)
                {
                    return relative_path_to_target(rel);
                }
            }
        }
        None
    }
}

pub(crate) fn target_parent(target_path: &str) -> Option<String> {
    if !target_path.starts_with('/') {
        return None;
    }
    let trimmed = target_path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Some("/".to_string());
    }
    match trimmed.rsplit_once('/') {
        Some(("", _)) => Some("/".to_string()),
        Some((parent, _)) => Some(parent.to_string()),
        None => None,
    }
}

pub(crate) fn join_target_path(dir: &str, name: &str) -> String {
    let trimmed = dir.trim_end_matches('/');
    if trimmed.is_empty() {
        format!("/{name}")
    } else {
        format!("{trimmed}/{name}")
    }
}

fn format_target_path(components: &[String]) -> String {
    if components.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", components.join("/"))
    }
}

fn relative_path_to_target(rel: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => parts.push("..".to_string()),
            Component::Normal(seg) => {
                let s = seg.to_str()?;
                if !is_valid_target_component(s) {
                    return None;
                }
                parts.push(s.to_string());
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(format_target_path(&parts))
}

fn is_valid_target_path(path: &str) -> bool {
    let basic = !path.is_empty() && path.starts_with('/') && !path.contains('\0');
    basic && (!cfg!(windows) || (!path.contains('\\') && !path.contains(':')))
}

fn is_valid_link_target(target: &str) -> bool {
    !target.contains('\0') && (!cfg!(windows) || (!target.contains('\\') && !target.contains(':')))
}

fn is_valid_target_component(component: &str) -> bool {
    let basic = !component.contains('\0') && !component.contains('/');
    basic && (!cfg!(windows) || (!component.contains('\\') && !component.contains(':')))
}
