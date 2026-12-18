//! Read the dynamic library dependency tree.
//!
//! Supports ELF (Linux), Mach-O (macOS), and PE (Windows) binary formats.
//!
//! This does not work like `ldd` in that we do not execute/load code (only read
//! files on disk).
use std::collections::{HashMap, VecDeque};
use std::env;
use std::path::{Path, PathBuf};

use fs_err as fs;
use goblin::Object;
use goblin::elf::{
    Elf,
    header::{self, EI_OSABI},
};
use goblin::mach::Mach;
use memmap2::Mmap;

mod elf;
mod errors;
pub mod ld_so_conf;
mod macho;
mod pe;
mod sysroot;

pub use errors::Error;
use ld_so_conf::parse_ld_so_conf;
use sysroot::{Sysroot, join_target_path, target_parent};

/// A library dependency
#[derive(Debug, Clone)]
pub struct Library {
    /// Library name
    pub name: String,
    /// The path to the library.
    pub path: PathBuf,
    /// The normalized real path to the library.
    pub realpath: Option<PathBuf>,
    /// The dependencies of this library.
    pub needed: Vec<String>,
    /// Runtime library search paths.
    pub rpath: Vec<String>,
}

impl Library {
    /// Is this library found in filesystem.
    pub fn found(&self) -> bool {
        self.realpath.is_some()
    }
}

/// Library dependency tree
#[derive(Debug, Clone)]
pub struct DependencyTree {
    /// The binary's program interpreter (e.g., dynamic linker).
    pub interpreter: Option<String>,
    /// A list of this binary's dynamic libraries it depends on directly.
    pub needed: Vec<String>,
    /// All of this binary's dynamic libraries it uses in detail.
    pub libraries: HashMap<String, Library>,
    /// Runtime library search paths.
    pub rpath: Vec<String>,
}

/// Result of analyzing a binary with diagnostic information.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AnalysisReport {
    /// The resolved dependency tree.
    pub tree: DependencyTree,
    /// Candidate paths that were inspected and rejected for a library or interpreter name.
    pub rejected_candidates: HashMap<String, Vec<RejectedCandidate>>,
    /// Raw `DT_NEEDED` dependency edges discovered during strict ELF traversal.
    pub edges: Vec<DependencyEdge>,
}

/// A `DT_NEEDED` dependency edge discovered during strict ELF traversal.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DependencyEdge {
    /// Requesting object key in `DependencyTree::libraries`, or `None` for the root binary.
    pub from: Option<String>,
    /// Raw `DT_NEEDED` entry as declared in the requesting object.
    pub needed: String,
    /// Key in `DependencyTree::libraries` and `AnalysisReport::rejected_candidates`.
    pub library_key: String,
}

/// A candidate file or path rejected while resolving a dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RejectedCandidate {
    /// Host path of the rejected candidate when a file inside the sysroot was reached.
    pub path: Option<PathBuf>,
    /// Target-relative POSIX path inside the sysroot, if applicable.
    pub target_path: Option<String>,
    /// Reason this candidate was rejected.
    pub reason: RejectionReason,
}

/// Reason a candidate dependency was rejected during resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RejectionReason {
    /// Candidate is an ELF object incompatible with the root binary.
    IncompatibleElf {
        /// Expected ELF `e_machine` from the root binary.
        expected_machine: u16,
        /// Candidate ELF `e_machine`.
        found_machine: u16,
        /// Expected 64-bit class from the root binary.
        expected_is_64: bool,
        /// Candidate 64-bit class.
        found_is_64: bool,
        /// Expected little-endian byte order from the root binary.
        expected_little_endian: bool,
        /// Candidate little-endian byte order.
        found_little_endian: bool,
        /// Expected `EI_OSABI` from the root binary.
        expected_osabi: u8,
        /// Candidate `EI_OSABI`.
        found_osabi: u8,
        /// Expected ELF `e_flags` from the root binary.
        expected_flags: u32,
        /// Candidate ELF `e_flags`.
        found_flags: u32,
    },
    /// Candidate file could not be parsed as a valid ELF object.
    InvalidElf,
    /// Candidate path could not be resolved safely inside the sysroot.
    PathResolution(String),
}

/// The binary format being analyzed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BinaryFormat {
    Elf,
    MachO,
    PE,
}

trait InspectDylib {
    /// Runtime library search paths.
    fn rpaths(&self) -> &[&str];
    /// A list of this binary's dynamic libraries it depends on directly.
    fn libraries(&self) -> Vec<&str>;
    /// The binary's program interpreter (e.g., dynamic linker).
    fn interpreter(&self) -> Option<&str>;
    /// See if two dynamic libraries are compatible.
    fn compatible(&self, other: &Object) -> bool;
    /// The binary format of this dylib.
    fn format(&self) -> BinaryFormat;
}

/// Library dependency analyzer
#[derive(Debug, Clone)]
pub struct DependencyAnalyzer {
    env_ld_paths: Vec<String>,
    conf_ld_paths: Vec<String>,
    additional_ld_paths: Vec<PathBuf>,
    root: PathBuf,
    strict_sysroot: bool,
    use_ld_so_conf: bool,
    /// Path to the main executable being analyzed (used for @executable_path on macOS)
    executable_path: Option<PathBuf>,
}

impl Default for DependencyAnalyzer {
    fn default() -> Self {
        Self::new(PathBuf::from("/"))
    }
}

/// Extracted library info: (rpaths, needed library names).
type LibInfo = (Vec<String>, Vec<String>);

impl DependencyAnalyzer {
    /// Create a new dependency analyzer.
    pub fn new(root: PathBuf) -> DependencyAnalyzer {
        DependencyAnalyzer {
            env_ld_paths: Vec::new(),
            conf_ld_paths: Vec::new(),
            additional_ld_paths: Vec::new(),
            root,
            strict_sysroot: false,
            use_ld_so_conf: true,
            executable_path: None,
        }
    }

    /// Enable strict sysroot isolation for ELF dependency resolution.
    ///
    /// When enabled, ELF resolution stays inside the configured `root` directory:
    ///
    /// - Never reads host `LD_LIBRARY_PATH`, host `/etc/ld.so.conf`, host musl
    ///   configuration, or the host current working directory.
    /// - Resolves every path component and symlink inside `root`, interpreting
    ///   absolute symlinks relative to `root` and rejecting traversal (`..`) that
    ///   escapes `root` or symlink chains deeper than 40 hops.
    /// - Ignores empty search entries, relative search paths, relative `DT_NEEDED`
    ///   paths, and unsupported dynamic string tokens (`$LIB`, `${PLATFORM}`).
    /// - Applies ELF `DT_RPATH` inheritance and `DT_RUNPATH` direct-only precedence
    ///   (`DT_RUNPATH` causes `DT_RPATH` and inherited `DT_RPATH` to be ignored for that
    ///   object's direct dependencies).
    /// - Reads target `/etc/ld.so.conf` or `/etc/ld-musl-<arch>.path` inside `root`
    ///   unless disabled with [`use_ld_so_conf(false)`](Self::use_ld_so_conf).
    /// - Populates [`AnalysisReport::edges`] with each declared `DT_NEEDED` entry and
    ///   its resolved key in [`DependencyTree::libraries`].
    /// - Checks already loaded paths and `DT_SONAME`s before searching. Aliases
    ///   keep separate lookup keys and reuse the first load's origin and dependencies.
    /// - Skips foreign machines and classes. A malformed candidate stops the search
    ///   for that dependency; see [`AnalysisReport::rejected_candidates`].
    /// - Treats `add_library_path` and `library_paths` entries as target paths
    ///   inside `root` (stripping a leading `root` prefix automatically so paths
    ///   are not double-prefixed, and never reading outside `root`).
    /// - Allows the explicitly supplied input binary to reside outside `root`
    ///   without expanding `$ORIGIN` against its host directory.
    ///
    /// Only affects ELF analysis; Mach-O and PE behavior is unchanged.
    ///
    /// # Example
    ///
    /// Auditing a cross-compiled ELF binary against a staged sysroot (as a
    /// downstream tool such as `cargo-portable` would):
    ///
    /// ```rust,no_run
    /// use std::collections::{HashSet, VecDeque};
    /// use std::path::PathBuf;
    /// use lddtree::{DependencyAnalyzer, RejectionReason};
    ///
    /// let sysroot = PathBuf::from("/path/to/aarch64-sysroot");
    /// let binary = sysroot.join("usr/bin/my-app");
    ///
    /// let report = DependencyAnalyzer::new(sysroot.clone())
    ///     .strict_sysroot(true)
    ///     .analyze_with_diagnostics(&binary)
    ///     .unwrap();
    ///
    /// // Reconstruct shortest dependency chains in breadth-first order.
    /// let mut visited = HashSet::new();
    /// let mut queue: VecDeque<Vec<String>> = report
    ///     .tree
    ///     .needed
    ///     .iter()
    ///     .filter(|name| visited.insert((*name).clone()))
    ///     .map(|name| vec![binary.display().to_string(), name.clone()])
    ///     .collect();
    ///
    /// while let Some(chain) = queue.pop_front() {
    ///     let name = chain.last().unwrap();
    ///     let lib = &report.tree.libraries[name];
    ///     if let Some(host_path) = &lib.realpath {
    ///         println!("{} => {}", chain.join(" -> "), host_path.display());
    ///         for child in &lib.needed {
    ///             if visited.insert(child.clone()) {
    ///                 let mut next = chain.clone();
    ///                 next.push(child.clone());
    ///                 queue.push_back(next);
    ///             }
    ///         }
    ///     } else if let Some(rejected) = report.rejected_candidates.get(name) {
    ///         for candidate in rejected {
    ///             match &candidate.reason {
    ///                 RejectionReason::IncompatibleElf {
    ///                     expected_machine,
    ///                     found_machine,
    ///                     ..
    ///                 } => {
    ///                     eprintln!(
    ///                         "{}: incompatible ELF machine {found_machine} (expected {expected_machine}) at {:?}",
    ///                         chain.join(" -> "),
    ///                         candidate.path
    ///                     );
    ///                 }
    ///                 other => eprintln!("{}: rejected ({other:?})", chain.join(" -> ")),
    ///             }
    ///         }
    ///     } else {
    ///         eprintln!("{}: not found in sysroot", chain.join(" -> "));
    ///     }
    /// }
    /// ```
    pub fn strict_sysroot(mut self, strict: bool) -> Self {
        self.strict_sysroot = strict;
        self
    }

    /// Control whether target loader configuration files inside `root` are read.
    ///
    /// Applies only in [`strict_sysroot`](Self::strict_sysroot) mode. Setting this
    /// to `false` skips target `/etc/ld.so.conf` and `/etc/ld-musl-<arch>.path`
    /// inside `root`. Target default directories and paths added with
    /// [`add_library_path`](Self::add_library_path) or
    /// [`library_paths`](Self::library_paths) remain active. Defaults to `true`.
    pub fn use_ld_so_conf(mut self, enabled: bool) -> Self {
        self.use_ld_so_conf = enabled;
        self
    }

    /// Add additional library path
    ///
    /// In default mode, additional library paths are treated as absolute paths,
    /// not relative to `root`. In [`strict_sysroot`](Self::strict_sysroot) mode,
    /// they are normalized to target paths inside `root`.
    pub fn add_library_path(mut self, path: PathBuf) -> Self {
        self.additional_ld_paths.push(path);
        self
    }

    /// Set additional library paths
    ///
    /// In default mode, additional library paths are treated as absolute paths,
    /// not relative to `root`. In [`strict_sysroot`](Self::strict_sysroot) mode,
    /// they are normalized to target paths inside `root`.
    pub fn library_paths(mut self, paths: Vec<PathBuf>) -> Self {
        self.additional_ld_paths = paths;
        self
    }

    /// Read and resolve rpaths from a parsed binary.
    ///
    /// For ELF: rpaths go through `parse_ld_paths` which handles `$ORIGIN` expansion.
    /// For MachO: rpaths may contain `@executable_path` or `@loader_path` which are
    ///   resolved relative to the given `path` (the binary that contains the rpaths).
    ///   `@rpath` entries within rpaths don't make sense and are kept as-is.
    fn read_rpath(&self, lib: &impl InspectDylib, path: &Path) -> Result<Vec<String>, Error> {
        let mut rpaths = Vec::new();
        for rpath in lib.rpaths() {
            if lib.format() == BinaryFormat::Elf {
                if let Ok(ld_paths) = self.parse_ld_paths(rpath, path) {
                    rpaths = ld_paths;
                }
            } else {
                // For MachO, rpaths may contain @executable_path or @loader_path.
                // These are resolved here so that when we later use these rpaths
                // for @rpath/ library name resolution, they are already absolute.
                // Example: rpath = "@loader_path/../Frameworks" with loader at
                // /app/Contents/MacOS/binary → resolves to /app/Contents/Frameworks
                let resolved = self.resolve_macho_path(rpath, path);
                if let Some(resolved) = resolved {
                    rpaths.push(resolved.display().to_string());
                } else {
                    rpaths.push(rpath.to_string());
                }
            }
        }
        Ok(rpaths)
    }

    /// Analyze the given binary.
    pub fn analyze(self, path: impl AsRef<Path>) -> Result<DependencyTree, Error> {
        self.analyze_with_diagnostics(path)
            .map(|report| report.tree)
    }

    /// Analyze the given binary and return both the dependency tree and diagnostics
    /// about any rejected candidate files or paths.
    pub fn analyze_with_diagnostics(
        mut self,
        path: impl AsRef<Path>,
    ) -> Result<AnalysisReport, Error> {
        let path = path.as_ref();
        if self.strict_sysroot {
            let sysroot = Sysroot::new(&self.root)?;
            let (open_path, input_target_path) = sysroot.resolve_input(path)?;
            self.executable_path = Some(open_path.clone());

            let file = fs::File::open(&open_path)?;
            // SAFETY: The file is memory-mapped read-only and we only perform read operations
            // on the mapped bytes. We do not prevent other processes from modifying the file
            // concurrently; such external modification is accepted as a risk for this tool.
            let bytes = unsafe { Mmap::map(&file)? };
            return match Object::parse(&bytes)? {
                Object::Elf(elf) => self.analyze_elf_strict(
                    &sysroot,
                    file_id(&file.metadata()?, &open_path),
                    input_target_path.as_deref(),
                    &elf,
                ),
                Object::Mach(mach) => {
                    let tree = self.analyze_macho(&open_path, mach)?;
                    Ok(AnalysisReport {
                        tree,
                        rejected_candidates: HashMap::new(),
                        edges: Vec::new(),
                    })
                }
                Object::PE(pe) => {
                    self.load_pe_paths(&open_path)?;
                    let tree = self.analyze_dylib(&open_path, pe)?;
                    Ok(AnalysisReport {
                        tree,
                        rejected_candidates: HashMap::new(),
                        edges: Vec::new(),
                    })
                }
                _ => Err(Error::UnsupportedBinary),
            };
        }

        self.executable_path = Some(path.to_path_buf());

        let file = fs::File::open(path)?;
        // SAFETY: The file is memory-mapped read-only and we only perform read operations
        // on the mapped bytes. We do not prevent other processes from modifying the file
        // concurrently; such external modification is accepted as a risk for this tool.
        let bytes = unsafe { Mmap::map(&file)? };
        let tree = match Object::parse(&bytes)? {
            Object::Elf(elf) => {
                self.load_elf_paths(path)?;
                self.analyze_dylib(path, elf)?
            }
            Object::Mach(mach) => self.analyze_macho(path, mach)?,
            Object::PE(pe) => {
                self.load_pe_paths(path)?;
                self.analyze_dylib(path, pe)?
            }
            _ => return Err(Error::UnsupportedBinary),
        };
        Ok(AnalysisReport {
            tree,
            rejected_candidates: HashMap::new(),
            edges: Vec::new(),
        })
    }

    fn analyze_macho(&mut self, path: &Path, mach: Mach<'_>) -> Result<DependencyTree, Error> {
        self.load_macho_paths(path)?;
        match mach {
            Mach::Fat(fat) => {
                let mut best = None;
                for arch in fat.into_iter() {
                    if let Ok(goblin::mach::SingleArch::MachO(macho)) = arch {
                        let is_native = {
                            #[cfg(target_arch = "x86_64")]
                            {
                                macho.header.cputype == goblin::mach::cputype::CPU_TYPE_X86_64
                            }
                            #[cfg(target_arch = "aarch64")]
                            {
                                macho.header.cputype == goblin::mach::cputype::CPU_TYPE_ARM64
                            }
                            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                            {
                                false
                            }
                        };
                        if is_native {
                            best = Some(macho);
                            break;
                        }
                        if best.is_none() {
                            best = Some(macho);
                        }
                    }
                }
                match best {
                    Some(macho) => self.analyze_dylib(path, macho),
                    None => Err(Error::UnsupportedBinary),
                }
            }
            Mach::Binary(macho) => self.analyze_dylib(path, macho),
        }
    }

    fn analyze_elf_strict(
        &self,
        sysroot: &Sysroot,
        root_id: FileId,
        input_target_path: Option<&str>,
        root_elf: &Elf<'_>,
    ) -> Result<AnalysisReport, Error> {
        let mut conf_and_default_dirs = Vec::new();
        if let Some(arch) = elf::elf_musl_arch(root_elf) {
            let configured = if self.use_ld_so_conf {
                let path_file = format!("/etc/ld-musl-{arch}.path");
                ld_so_conf::parse_musl_ld_path_in_sysroot(sysroot, &path_file)
                    .filter(|dirs| !dirs.is_empty())
            } else {
                None
            };
            let dirs = configured.unwrap_or_else(|| {
                vec![
                    "/lib".to_string(),
                    "/usr/local/lib".to_string(),
                    "/usr/lib".to_string(),
                ]
            });
            push_unique(&mut conf_and_default_dirs, dirs);
        } else {
            if self.use_ld_so_conf {
                push_unique(
                    &mut conf_and_default_dirs,
                    ld_so_conf::parse_ld_so_conf_in_sysroot(sysroot, "/etc/ld.so.conf"),
                );
            }
            push_unique(
                &mut conf_and_default_dirs,
                elf::elf_default_search_dirs(root_elf),
            );
        }

        let mut additional_dirs = Vec::new();
        for path in &self.additional_ld_paths {
            if let Some(target_dir) = sysroot.normalize_additional_path(path) {
                push_unique(&mut additional_dirs, [target_dir]);
            }
        }

        let root_origin = input_target_path.and_then(target_parent);
        let root_ctx = compute_elf_search_context(
            &root_elf.rpaths,
            &root_elf.runpaths,
            root_origin.as_deref(),
            &[],
        );

        struct QueueItem {
            library_key: String,
            expanded_target: Option<String>,
            direct_search: Vec<String>,
            inherited_rpaths: Vec<String>,
        }

        let mut needed: Vec<String> = Vec::with_capacity(root_elf.libraries.len());
        let mut edges: Vec<DependencyEdge> = Vec::new();
        let mut queue: VecDeque<QueueItem> = VecDeque::new();
        for raw_dep in &root_elf.libraries {
            let (library_key, expanded_target) =
                resolve_dependency_key(raw_dep, root_origin.as_deref());
            needed.push(library_key.clone());
            edges.push(DependencyEdge {
                from: None,
                needed: (*raw_dep).to_string(),
                library_key: library_key.clone(),
            });
            queue.push_back(QueueItem {
                library_key,
                expanded_target,
                direct_search: root_ctx.direct_search.clone(),
                inherited_rpaths: root_ctx.next_inherited.clone(),
            });
        }

        let mut libraries: HashMap<String, Library> = HashMap::new();
        let mut rejected_candidates: HashMap<String, Vec<RejectedCandidate>> = HashMap::new();

        // Lookup keys identify edges, but only the first load of a file sets
        // its search context. None denotes the input itself in a cycle.
        // Each first load emits a contiguous range of outgoing edges. Reuse
        // those spellings and expanded keys without re-enqueuing any children.
        #[derive(Clone)]
        struct FirstLoad {
            key: Option<String>,
            edges: std::ops::Range<usize>,
        }
        let root = FirstLoad {
            key: None,
            edges: 0..edges.len(),
        };
        let mut loaded_names = HashMap::new();
        if let Some(name) = root_elf.soname {
            loaded_names.insert(name.to_owned(), root.clone());
        }
        let mut loaded = HashMap::from([(root_id, root)]);

        while let Some(item) = queue.pop_front() {
            if libraries.contains_key(&item.library_key) {
                continue;
            }
            let mut reuse = |first: &FirstLoad, path: Option<PathBuf>| {
                let mut alias = match &first.key {
                    Some(key) => libraries[key].clone(),
                    None => Library {
                        name: String::new(),
                        path: self
                            .executable_path
                            .clone()
                            .expect("input path set before traversal"),
                        realpath: self.executable_path.clone(),
                        needed: needed.clone(),
                        rpath: root_ctx.reported_rpath.clone(),
                    },
                };
                alias.name = item.library_key.clone();
                if let Some(path) = path {
                    alias.path = path;
                }
                for index in first.edges.clone() {
                    edges.push(DependencyEdge {
                        from: Some(item.library_key.clone()),
                        ..edges[index].clone()
                    });
                }
                libraries.insert(item.library_key.clone(), alias);
            };
            if let Some(first) = loaded_names.get(&item.library_key) {
                reuse(first, None);
                continue;
            }

            let mut rejected = Vec::new();
            let candidate_targets: Vec<String> = if let Some(target_path) = item.expanded_target {
                vec![target_path]
            } else if item.library_key.contains('/') {
                rejected.push(RejectedCandidate {
                    path: None,
                    target_path: None,
                    reason: RejectionReason::PathResolution(format!(
                        "cannot resolve target path for dependency: {}",
                        item.library_key
                    )),
                });
                Vec::new()
            } else if !is_valid_library_soname(&item.library_key) {
                rejected.push(RejectedCandidate {
                    path: None,
                    target_path: None,
                    reason: RejectionReason::PathResolution(format!(
                        "invalid library name: {}",
                        item.library_key
                    )),
                });
                Vec::new()
            } else {
                let mut targets = Vec::new();
                for dir in item
                    .direct_search
                    .iter()
                    .chain(conf_and_default_dirs.iter())
                    .chain(additional_dirs.iter())
                {
                    push_unique(&mut targets, [join_target_path(dir, &item.library_key)]);
                }
                targets
            };

            let mut resolved_entry = None;
            for candidate_target in candidate_targets {
                match sysroot.resolve_file(&candidate_target) {
                    Ok(None) => continue,
                    Err(err) => {
                        rejected.push(RejectedCandidate {
                            path: None,
                            target_path: Some(candidate_target),
                            reason: RejectionReason::PathResolution(err.to_string()),
                        });
                        if matches!(err, sysroot::PathResolveError::TooManySymlinks(_)) {
                            break;
                        }
                    }
                    Ok(Some(resolved)) => {
                        match inspect_elf_candidate(root_elf, &resolved.host_path) {
                            Ok(cand_info) => {
                                resolved_entry = Some((candidate_target, resolved, cand_info));
                                break;
                            }
                            Err(reason) => {
                                let skip = reason.allows_fallback();
                                rejected.push(RejectedCandidate {
                                    path: Some(resolved.host_path),
                                    target_path: Some(resolved.target_path),
                                    reason,
                                });
                                if !skip {
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            if !rejected.is_empty() {
                rejected_candidates.insert(item.library_key.clone(), rejected);
            }

            if let Some((candidate_target, resolved, cand_info)) = resolved_entry {
                let path = sysroot.candidate_host_path(&candidate_target);
                if let Some(first) = loaded.get(&cand_info.id) {
                    reuse(first, Some(path));
                    continue;
                }
                let child_origin = target_parent(&candidate_target).map(|dir| {
                    sysroot
                        .resolve_dir(&dir)
                        .ok()
                        .flatten()
                        .map(|resolved_dir| resolved_dir.target_path)
                        .unwrap_or(dir)
                });
                let rpath_refs: Vec<&str> = cand_info.rpaths.iter().map(String::as_str).collect();
                let runpath_refs: Vec<&str> =
                    cand_info.runpaths.iter().map(String::as_str).collect();
                let child_ctx = compute_elf_search_context(
                    &rpath_refs,
                    &runpath_refs,
                    child_origin.as_deref(),
                    &item.inherited_rpaths,
                );

                let edge_start = edges.len();
                let mut child_needed = Vec::with_capacity(cand_info.needed.len());
                for raw_dep in cand_info.needed {
                    let (dep_key, expanded_target) =
                        resolve_dependency_key(&raw_dep, child_origin.as_deref());
                    child_needed.push(dep_key.clone());
                    edges.push(DependencyEdge {
                        from: Some(item.library_key.clone()),
                        needed: raw_dep,
                        library_key: dep_key.clone(),
                    });
                    if !libraries.contains_key(&dep_key) {
                        queue.push_back(QueueItem {
                            library_key: dep_key,
                            expanded_target,
                            direct_search: child_ctx.direct_search.clone(),
                            inherited_rpaths: child_ctx.next_inherited.clone(),
                        });
                    }
                }

                let first = FirstLoad {
                    key: Some(item.library_key.clone()),
                    edges: edge_start..edges.len(),
                };
                for name in std::iter::once(candidate_target).chain(cand_info.soname) {
                    loaded_names.entry(name).or_insert_with(|| first.clone());
                }
                loaded.insert(cand_info.id, first);
                let library = Library {
                    name: item.library_key.clone(),
                    path,
                    realpath: Some(resolved.host_path),
                    needed: child_needed,
                    rpath: child_ctx.reported_rpath,
                };
                libraries.insert(item.library_key, library);
            } else {
                let fallback_path = rejected_candidates
                    .get(&item.library_key)
                    .and_then(|list| list.last())
                    .and_then(|cand| {
                        cand.path.clone().or_else(|| {
                            cand.target_path
                                .as_deref()
                                .map(|p| sysroot.candidate_host_path(p))
                        })
                    })
                    .unwrap_or_else(|| PathBuf::from(&item.library_key));
                libraries.insert(
                    item.library_key.clone(),
                    Library {
                        name: item.library_key,
                        path: fallback_path,
                        realpath: None,
                        needed: Vec::new(),
                        rpath: Vec::new(),
                    },
                );
            }
        }

        let interpreter = root_elf.interpreter.map(ToString::to_string);
        if let Some(ref interp) = interpreter {
            let interp_name = interp
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or(interp.as_str());
            if !libraries.contains_key(interp) && !libraries.contains_key(interp_name) {
                if !interp.starts_with('/') {
                    rejected_candidates.insert(
                        interp_name.to_string(),
                        vec![RejectedCandidate {
                            path: None,
                            target_path: None,
                            reason: RejectionReason::PathResolution(format!(
                                "interpreter path must be absolute: {interp}"
                            )),
                        }],
                    );
                    libraries.insert(
                        interp_name.to_string(),
                        Library {
                            name: interp_name.to_string(),
                            path: PathBuf::from(interp),
                            realpath: None,
                            needed: Vec::new(),
                            rpath: Vec::new(),
                        },
                    );
                } else {
                    match sysroot.resolve_file(interp) {
                        Ok(Some(resolved)) => {
                            match inspect_elf_candidate(root_elf, &resolved.host_path) {
                                Ok(_) => {
                                    libraries.insert(
                                        interp_name.to_string(),
                                        Library {
                                            name: interp_name.to_string(),
                                            path: sysroot.candidate_host_path(interp),
                                            realpath: Some(resolved.host_path),
                                            needed: Vec::new(),
                                            rpath: Vec::new(),
                                        },
                                    );
                                }
                                Err(reason) => {
                                    let host_path = resolved.host_path;
                                    rejected_candidates.insert(
                                        interp_name.to_string(),
                                        vec![RejectedCandidate {
                                            path: Some(host_path.clone()),
                                            target_path: Some(resolved.target_path),
                                            reason,
                                        }],
                                    );
                                    libraries.insert(
                                        interp_name.to_string(),
                                        Library {
                                            name: interp_name.to_string(),
                                            path: host_path,
                                            realpath: None,
                                            needed: Vec::new(),
                                            rpath: Vec::new(),
                                        },
                                    );
                                }
                            }
                        }
                        Ok(None) => {
                            libraries.insert(
                                interp_name.to_string(),
                                Library {
                                    name: interp_name.to_string(),
                                    path: sysroot.candidate_host_path(interp),
                                    realpath: None,
                                    needed: Vec::new(),
                                    rpath: Vec::new(),
                                },
                            );
                        }
                        Err(err) => {
                            rejected_candidates.insert(
                                interp_name.to_string(),
                                vec![RejectedCandidate {
                                    path: None,
                                    target_path: Some(interp.clone()),
                                    reason: RejectionReason::PathResolution(err.to_string()),
                                }],
                            );
                            libraries.insert(
                                interp_name.to_string(),
                                Library {
                                    name: interp_name.to_string(),
                                    path: PathBuf::from(interp),
                                    realpath: None,
                                    needed: Vec::new(),
                                    rpath: Vec::new(),
                                },
                            );
                        }
                    }
                }
            }
        }

        Ok(AnalysisReport {
            tree: DependencyTree {
                interpreter,
                needed,
                libraries,
                rpath: root_ctx.reported_rpath,
            },
            rejected_candidates,
            edges,
        })
    }

    fn analyze_dylib(
        &mut self,
        path: &Path,
        dylib: impl InspectDylib,
    ) -> Result<DependencyTree, Error> {
        let rpaths = self.read_rpath(&dylib, path)?;
        let needed: Vec<String> = dylib.libraries().iter().map(ToString::to_string).collect();
        let mut libraries = HashMap::new();

        // Dependency resolution stack. Each entry carries:
        //  - lib_name: the library to resolve (e.g., "libfoo.dylib" or "@rpath/libbar.dylib")
        //  - loader_path: path of the binary that imports this library, used to resolve
        //    @loader_path on macOS. For direct deps this is the main binary; for transitive
        //    deps it's the intermediate library that depends on this one.
        //  - lib_rpaths: rpaths from the importing binary, used to resolve @rpath/ prefixes.
        //    Each library has its own rpaths (from LC_RPATH load commands on macOS, or
        //    DT_RPATH/DT_RUNPATH on ELF). When resolving a library's own dependencies,
        //    we use *that library's* rpaths, not the top-level binary's rpaths.
        let mut stack: Vec<(String, PathBuf, Vec<String>)> = needed
            .iter()
            .map(|n| (n.clone(), path.to_path_buf(), rpaths.clone()))
            .collect();

        while let Some((lib_name, loader_path, current_rpaths)) = stack.pop() {
            if libraries.contains_key(&lib_name) {
                continue;
            }

            // API set DLLs (api-ms-win-*, ext-ms-win-*) are virtual DLLs that Windows
            // resolves at runtime through an API set schema mapping. They never exist as
            // real files on disk. We record them as not-found and skip dependency
            // resolution to avoid pointless (and expensive) filesystem searches.
            // See: https://learn.microsoft.com/en-us/windows/win32/apiindex/windows-apisets
            if dylib.format() == BinaryFormat::PE && is_api_set_dll(&lib_name) {
                libraries.insert(lib_name.clone(), not_found_library(&lib_name));
                continue;
            }

            let library = self.find_library(&dylib, &lib_name, &loader_path, &current_rpaths)?;

            // For transitive dependency resolution, use the *found library's* path as the
            // loader_path and its rpaths for @rpath/ resolution. This ensures that:
            // - @loader_path in a transitive dep resolves relative to the intermediate
            //   library, not the top-level binary
            // - @rpath uses the intermediate library's LC_RPATH entries, not the top-level's
            let dep_loader = library.realpath.as_ref().unwrap_or(&library.path).clone();
            let dep_rpaths = library.rpath.clone();
            let dep_needed: Vec<String> = library.needed.clone();

            libraries.insert(lib_name, library);

            for needed_name in dep_needed {
                if !libraries.contains_key(&needed_name) {
                    stack.push((needed_name, dep_loader.clone(), dep_rpaths.clone()));
                }
            }
        }

        let interpreter = dylib.interpreter().map(|interp| interp.to_string());
        if let Some(ref interp) = interpreter {
            let interp_path = self.root.join(interp.strip_prefix('/').unwrap_or(interp));
            let interp_name = interp_path
                .file_name()
                .expect("missing filename")
                .to_str()
                .expect("Filename isn't valid Unicode");
            // Key the interpreter by its soname (basename), like pax-utils'
            // lddtree. On glibc the dynamic loader is also reachable via
            // DT_NEEDED (libc.so.6 lists e.g. "ld-linux-aarch64.so.1"), and
            // keying by the full interpreter path would record the same file
            // twice under two different keys.
            if !libraries.contains_key(interp) && !libraries.contains_key(interp_name) {
                let interp_realpath = fs::canonicalize(PathBuf::from(&interp_path)).ok();
                libraries.insert(
                    interp_name.to_string(),
                    Library {
                        name: interp_name.to_string(),
                        path: interp_path,
                        realpath: interp_realpath,
                        needed: Vec::new(),
                        rpath: Vec::new(),
                    },
                );
            }
        }
        let dep_tree = DependencyTree {
            interpreter,
            needed,
            libraries,
            rpath: rpaths,
        };
        Ok(dep_tree)
    }

    // ---- ELF-specific path loading ----

    /// Parse the colon-delimited list of paths and apply ldso rules (ELF-specific).
    ///
    /// Handles `$ORIGIN` / `${ORIGIN}` expansion (replaced with the directory of the
    /// binary that contains the rpath) and root-relative path resolution.
    fn parse_ld_paths(&self, ld_path: &str, dylib_path: &Path) -> Result<Vec<String>, Error> {
        let mut paths = Vec::new();
        for path in ld_path.split(':') {
            let normpath = if path.is_empty() {
                // The ldso treats empty paths as the current directory
                env::current_dir()
            } else if path.contains("$ORIGIN") || path.contains("${ORIGIN}") {
                let dylib_path = fs::canonicalize(dylib_path)?;
                let dylib_dir = dylib_path.parent().expect("no parent");
                let replacement = dylib_dir.to_str().unwrap();
                let path = path
                    .replace("${ORIGIN}", replacement)
                    .replace("$ORIGIN", replacement);
                fs::canonicalize(PathBuf::from(path))
            } else {
                fs::canonicalize(self.root.join(path.strip_prefix('/').unwrap_or(path)))
            };
            if let Ok(normpath) = normpath {
                paths.push(normpath.display().to_string());
            }
        }
        Ok(paths)
    }

    fn load_elf_paths(&mut self, _dylib_path: &Path) -> Result<(), Error> {
        #[cfg(unix)]
        if let Ok(env_ld_path) = env::var("LD_LIBRARY_PATH")
            && self.root == Path::new("/")
        {
            self.env_ld_paths = self.parse_ld_paths(&env_ld_path, _dylib_path)?;
        }
        // Load all the paths from a ldso config file
        match find_musl_libc() {
            // musl libc
            Ok(Some(_musl_libc)) => {
                // from https://git.musl-libc.org/cgit/musl/tree/ldso/dynlink.c?id=3f701faace7addc75d16dea8a6cd769fa5b3f260#n1063
                let root_str = self.root.display().to_string();
                let root_str = root_str.strip_suffix("/").unwrap_or(&root_str);
                let pattern = format!("{}/etc/ld-musl-*.path", root_str);
                if let Some(entry) = glob::glob(&pattern)
                    .expect("invalid glob pattern")
                    .flatten()
                    .next()
                {
                    let content = fs::read_to_string(&entry)?;
                    for line in content.lines() {
                        let line_stripped = line.trim();
                        if !line_stripped.is_empty() {
                            self.conf_ld_paths
                                .push(root_str.to_string() + line_stripped);
                        }
                    }
                }
                // default ld paths
                if self.conf_ld_paths.is_empty() {
                    self.conf_ld_paths.push(root_str.to_string() + "/lib");
                    self.conf_ld_paths
                        .push(root_str.to_string() + "/usr/local/lib");
                    self.conf_ld_paths.push(root_str.to_string() + "/usr/lib");
                }
            }
            // glibc
            _ => {
                // Load up /etc/ld.so.conf
                if let Ok(paths) = parse_ld_so_conf("/etc/ld.so.conf", &self.root) {
                    self.conf_ld_paths = paths;
                }
                // the trusted directories are not necessarily in ld.so.conf
                for path in &["/lib", "/lib64/", "/usr/lib", "/usr/lib64"] {
                    self.conf_ld_paths.push(path.to_string());
                }
            }
        }
        self.conf_ld_paths.dedup();
        Ok(())
    }

    // ---- MachO-specific path loading ----

    /// Load macOS-specific library search paths.
    ///
    /// macOS dyld search order (simplified):
    /// 1. `DYLD_LIBRARY_PATH` — searched first using leaf filename only
    /// 2. rpaths — for `@rpath/` prefixed install names, each LC_RPATH entry is tried
    /// 3. The library's install name path — absolute or `@executable_path`/`@loader_path`
    /// 4. `DYLD_FALLBACK_LIBRARY_PATH` — defaults to `~/lib:/usr/local/lib:/lib:/usr/lib`
    ///
    /// References:
    /// - <http://clarkkromenaker.com/post/library-dynamic-loading-mac/>
    /// - <https://matthew-brett.github.io/docosx/mac_runtime_link.html>
    fn load_macho_paths(&mut self, _dylib_path: &Path) -> Result<(), Error> {
        // DYLD_LIBRARY_PATH: searched before everything else, using leaf filename only.
        // This is intentionally not gated on root == "/" because it's commonly used
        // for testing and development overrides.
        if let Ok(dyld_lib_path) = env::var("DYLD_LIBRARY_PATH") {
            for path in dyld_lib_path.split(':') {
                if !path.is_empty() {
                    self.env_ld_paths.push(path.to_string());
                }
            }
        }
        // DYLD_FALLBACK_LIBRARY_PATH: searched after rpaths and install name.
        // If not set, macOS dyld uses a default set of fallback directories.
        match env::var("DYLD_FALLBACK_LIBRARY_PATH") {
            Ok(fallback_path) => {
                for path in fallback_path.split(':') {
                    if !path.is_empty() {
                        self.conf_ld_paths.push(path.to_string());
                    }
                }
            }
            Err(_) => {
                // Default fallback paths per dyld behavior
                if let Ok(home) = env::var("HOME") {
                    self.conf_ld_paths.push(format!("{}/lib", home));
                }
                let root_str = self.root.display().to_string();
                let root_str = root_str.strip_suffix('/').unwrap_or(&root_str);
                self.conf_ld_paths
                    .push(format!("{}/usr/local/lib", root_str));
                self.conf_ld_paths.push(format!("{}/lib", root_str));
                self.conf_ld_paths.push(format!("{}/usr/lib", root_str));
            }
        }
        self.conf_ld_paths.dedup();
        Ok(())
    }

    /// Resolve a macOS install name path variable.
    ///
    /// macOS uses three special prefixes in library install names and rpaths:
    /// - `@executable_path/` — the directory of the main executable (set once at analyze time)
    /// - `@loader_path/` — the directory of the Mach-O binary that contains the load command.
    ///   This changes for each binary in the dependency chain: when A loads B which loads C,
    ///   `@loader_path` for C's resolution is B's directory, not A's.
    /// - `@rpath/` — a search variable; the remainder is appended to each LC_RPATH entry.
    ///   Returns None because the caller must iterate over rpaths to resolve it.
    fn resolve_macho_path(&self, path: &str, loader_path: &Path) -> Option<PathBuf> {
        if let Some(rest) = path.strip_prefix("@executable_path/") {
            let exe_dir = self
                .executable_path
                .as_ref()
                .and_then(|p| p.parent())
                .unwrap_or(Path::new("."));
            Some(exe_dir.join(rest))
        } else if let Some(rest) = path.strip_prefix("@loader_path/") {
            let loader_dir = loader_path.parent().unwrap_or(Path::new("."));
            Some(loader_dir.join(rest))
        } else if path.starts_with("@rpath/") {
            // @rpath must be resolved by iterating rpaths — return None to signal this
            None
        } else {
            // Absolute or relative path — use as-is
            Some(PathBuf::from(path))
        }
    }

    // ---- PE-specific path loading ----

    /// Load Windows PE-specific library search paths.
    ///
    /// Windows DLL search order (Standard Search Order for Desktop Applications):
    /// 1. The directory from which the application loaded
    /// 2. The system directory (e.g., `C:\Windows\System32`)
    /// 3. The 16-bit system directory (e.g., `C:\Windows\System`)
    /// 4. The Windows directory (e.g., `C:\Windows`)
    /// 5. The current directory
    /// 6. Directories listed in the `PATH` environment variable
    ///
    /// References:
    /// - <https://stefanoborini.com/windows-dll-search-path/>
    /// - <https://stmxcsr.com/dll-search-order.html>
    fn load_pe_paths(&mut self, dylib_path: &Path) -> Result<(), Error> {
        let root_str = self.root.display().to_string();
        let root_str = root_str.strip_suffix('/').unwrap_or(&root_str);
        let root_str = root_str.strip_suffix('\\').unwrap_or(root_str);

        // 1. Application directory
        if let Some(app_dir) = dylib_path.parent() {
            self.env_ld_paths.push(app_dir.display().to_string());
        }

        // 2-4. System directories (relative to root)
        // On 64-bit Windows, System32 contains 64-bit DLLs and SysWOW64 contains
        // 32-bit DLLs. When a 32-bit process accesses System32, Windows transparently
        // redirects to SysWOW64 (the "WoW64 File System Redirector"). Since we don't
        // emulate this redirector, we include both directories and rely on the
        // compatible() check to select the correct architecture.
        //
        // References:
        // - https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector
        // - delvewheel's _translate_directory() handles System32 ↔ SysWOW64 ↔ Sysnative
        for sys_dir in &[
            "Windows/System32",
            "Windows/SysWOW64",
            "Windows/System",
            "Windows",
            "windows/system32",
            "windows/syswow64",
            "windows/system",
            "windows",
            // Wine-style paths
            "drive_c/windows/system32",
            "drive_c/windows/syswow64",
            "drive_c/windows",
        ] {
            let full_path = format!("{}/{}", root_str, sys_dir);
            if Path::new(&full_path).is_dir() {
                self.conf_ld_paths.push(full_path);
            }
        }

        // 5-6. Current directory and PATH environment variable.
        // Only use these when analyzing against the real filesystem root,
        // since they contain absolute paths that don't make sense with a
        // custom sysroot. This mirrors how ELF only uses LD_LIBRARY_PATH
        // when root is "/".
        #[cfg(windows)]
        {
            let is_system_root = self.root == Path::new("/")
                || self.root == Path::new("\\")
                || self
                    .root
                    .to_str()
                    .is_some_and(|s| s.len() <= 3 && s.contains(':'));
            if is_system_root {
                if let Ok(cwd) = env::current_dir() {
                    self.conf_ld_paths.push(cwd.display().to_string());
                }
                if let Ok(path_env) = env::var("PATH") {
                    for path in path_env.split(';') {
                        if !path.is_empty() {
                            self.conf_ld_paths.push(path.to_string());
                        }
                    }
                }
            }
        }

        self.conf_ld_paths.dedup();
        Ok(())
    }

    // ---- Library finding ----

    /// Try to locate a `lib_name` that is compatible to `dylib`.
    ///
    /// Dispatches to format-specific find logic based on the binary format.
    /// `loader_path` and `rpaths` provide per-dependency context for MachO/ELF
    /// resolution (see `analyze_dylib` for how they are threaded through the
    /// dependency graph).
    fn find_library(
        &self,
        dylib: &impl InspectDylib,
        lib_name: &str,
        loader_path: &Path,
        rpaths: &[String],
    ) -> Result<Library, Error> {
        match dylib.format() {
            BinaryFormat::MachO => self.find_macho_library(dylib, lib_name, loader_path, rpaths),
            BinaryFormat::PE => self.find_pe_library(dylib, lib_name),
            BinaryFormat::Elf => self.find_elf_library(dylib, lib_name, rpaths),
        }
    }

    /// Try to locate an ELF library.
    ///
    /// Search order: rpaths, `LD_LIBRARY_PATH`, `ld.so.conf` paths, additional paths.
    fn find_elf_library(
        &self,
        dylib: &impl InspectDylib,
        lib_name: &str,
        rpaths: &[String],
    ) -> Result<Library, Error> {
        let candidates: Vec<PathBuf> = rpaths
            .iter()
            .chain(self.env_ld_paths.iter())
            .chain(self.conf_ld_paths.iter())
            .map(|ld_path| {
                self.root
                    .join(ld_path.strip_prefix('/').unwrap_or(ld_path))
                    .join(lib_name)
            })
            .chain(
                self.additional_ld_paths
                    .iter()
                    .map(|ld_path| ld_path.join(lib_name)),
            )
            .collect();
        self.try_library_candidates(dylib, lib_name, &candidates)
    }

    /// Try to locate a Mach-O library.
    ///
    /// Handles `@rpath/`, `@loader_path/`, `@executable_path/` prefixes.
    ///
    /// Search order:
    /// 1. `DYLD_LIBRARY_PATH` (leaf filename only)
    /// 2. `@rpath` expansion — each rpath from the *depending library* is tried
    /// 3. `@executable_path` / `@loader_path` resolution, or direct absolute path
    /// 4. `DYLD_FALLBACK_LIBRARY_PATH` (leaf filename only)
    /// 5. Additional user-provided paths
    ///
    /// The `rpaths` parameter contains the rpaths from the library that depends on
    /// `lib_name`, NOT the top-level binary. This is critical for transitive deps:
    /// if A (rpaths=[/a/lib]) depends on B (rpaths=[/b/lib]) which depends on
    /// `@rpath/libC.dylib`, we search /b/lib (B's rpaths), not /a/lib (A's rpaths).
    fn find_macho_library(
        &self,
        dylib: &impl InspectDylib,
        lib_name: &str,
        loader_path: &Path,
        rpaths: &[String],
    ) -> Result<Library, Error> {
        let mut candidates: Vec<PathBuf> = Vec::new();

        // Extract the leaf filename for searching flat directories.
        // Install names like "/usr/lib/libSystem.B.dylib" → "libSystem.B.dylib"
        let file_name = Path::new(lib_name)
            .file_name()
            .unwrap_or_default()
            .to_str()
            .unwrap_or(lib_name);

        // 1. DYLD_LIBRARY_PATH — searched first, using just the leaf filename
        for path in &self.env_ld_paths {
            candidates.push(PathBuf::from(path).join(file_name));
        }

        // 2-3. Handle @-prefixed install names
        if let Some(rest) = lib_name.strip_prefix("@rpath/") {
            // @rpath/foo.dylib → try each rpath directory with the suffix.
            // rpaths come from the *depending* library, already resolved by read_rpath
            // (so @loader_path/@executable_path within rpaths are already expanded).
            for rpath in rpaths {
                candidates.push(PathBuf::from(rpath).join(rest));
            }
            // Fallback: also try the @rpath suffix (not just the leaf filename) against
            // DYLD_FALLBACK_LIBRARY_PATH. This matches delocate's behavior of appending
            // /usr/local/lib and /usr/lib as fallback search directories for @rpath
            // resolution. For @rpath/subdir/libfoo.dylib this correctly tries
            // /usr/local/lib/subdir/libfoo.dylib rather than just /usr/local/lib/libfoo.dylib.
            for path in &self.conf_ld_paths {
                candidates.push(PathBuf::from(path).join(rest));
            }
            for path in &self.additional_ld_paths {
                candidates.push(path.join(rest));
            }
        } else if let Some(resolved) = self.resolve_macho_path(lib_name, loader_path) {
            // @executable_path/..., @loader_path/..., or absolute path.
            // For absolute paths, also probe through the sysroot so that a custom
            // root (e.g., cross-compilation SDK) is searched instead of / on the host.
            if resolved.is_absolute()
                && let Ok(relative) = resolved.strip_prefix("/")
            {
                let sysroot_path = self.root.join(relative);
                if sysroot_path != resolved {
                    candidates.push(sysroot_path);
                }
            }
            candidates.push(resolved);

            // 4. DYLD_FALLBACK_LIBRARY_PATH — for non-@rpath install names, search
            // using the leaf filename (the path-less library name portion).
            for path in &self.conf_ld_paths {
                candidates.push(PathBuf::from(path).join(file_name));
            }

            // 5. Additional user-provided paths
            for path in &self.additional_ld_paths {
                candidates.push(path.join(file_name));
            }
        }

        self.try_library_candidates(dylib, lib_name, &candidates)
    }

    /// Try to locate a PE library (DLL).
    ///
    /// Uses case-insensitive filename matching because Windows filesystems are
    /// case-insensitive but this tool may run on a case-sensitive filesystem
    /// (e.g., Linux analyzing a Windows sysroot). Without this, a PE importing
    /// "KERNEL32.dll" would fail to match a file named "kernel32.dll".
    ///
    /// Search order:
    /// 1. Application directory (from `env_ld_paths`)
    /// 2. System directories (from `conf_ld_paths`)
    /// 3. `PATH` directories (from `conf_ld_paths`)
    /// 4. Additional user-provided paths
    fn find_pe_library(&self, dylib: &impl InspectDylib, lib_name: &str) -> Result<Library, Error> {
        let search_dirs = self
            .env_ld_paths
            .iter()
            .chain(self.conf_ld_paths.iter())
            .map(|s| Path::new(s.as_str()).to_path_buf())
            .chain(self.additional_ld_paths.iter().cloned());
        for dir in search_dirs {
            if let Some(lib_path) = find_file_case_insensitive(&dir, lib_name)
                && let Some(lib) = self.try_single_candidate(dylib, lib_name, &lib_path)?
            {
                return Ok(lib);
            }
        }
        Ok(not_found_library(lib_name))
    }

    /// Try a list of candidate paths and return the first compatible library found.
    ///
    /// Used by ELF and MachO library finding, which generate candidate paths directly.
    fn try_library_candidates(
        &self,
        dylib: &impl InspectDylib,
        lib_name: &str,
        candidates: &[PathBuf],
    ) -> Result<Library, Error> {
        for lib_path in candidates {
            if !lib_path.exists() {
                continue;
            }
            if let Some(lib) = self.try_single_candidate(dylib, lib_name, lib_path)? {
                return Ok(lib);
            }
        }
        Ok(not_found_library(lib_name))
    }

    /// Check if a parsed binary is compatible with the main binary and extract
    /// its rpaths and needed libraries.
    fn check_compatible(
        &self,
        dylib: &impl InspectDylib,
        lib: &impl InspectDylib,
        obj: &Object,
        lib_path: &Path,
    ) -> Result<Option<LibInfo>, Error> {
        if dylib.compatible(obj) {
            Ok(Some((
                self.read_rpath(lib, lib_path)?,
                lib.libraries().iter().map(ToString::to_string).collect(),
            )))
        } else {
            Ok(None)
        }
    }

    /// Try to parse a single candidate file and check compatibility.
    ///
    /// Opens the file, memory-maps it, parses the binary format, checks that it is
    /// compatible with the main binary, and extracts rpaths and needed libraries.
    ///
    /// For fat/universal Mach-O binaries, iterates through architecture slices to find
    /// one that is compatible with the main binary. This is important because dependent
    /// libraries on macOS are often distributed as universal binaries containing
    /// multiple architectures (e.g., x86_64 + arm64), and we need to pick the right
    /// slice to extract the correct rpaths and dependency list.
    fn try_single_candidate(
        &self,
        dylib: &impl InspectDylib,
        lib_name: &str,
        lib_path: &Path,
    ) -> Result<Option<Library>, Error> {
        let file = match fs::File::open(lib_path) {
            Ok(f) => f,
            Err(_) => return Ok(None),
        };
        // SAFETY: The file is memory-mapped read-only and we only perform read operations
        // on the mapped bytes.
        let bytes = match unsafe { Mmap::map(&file) } {
            Ok(m) => m,
            Err(_) => return Ok(None),
        };
        let obj = match Object::parse(&bytes) {
            Ok(o) => o,
            Err(_) => return Ok(None),
        };

        let info = match obj {
            Object::Elf(ref elf) => self.check_compatible(dylib, elf, &obj, lib_path)?,
            Object::Mach(ref mach) => match mach {
                Mach::Fat(fat) => {
                    // Fat/universal Mach-O: iterate through architecture slices to find
                    // one that is compatible with the main binary. We construct a
                    // temporary Object for each slice to reuse the compatible() trait
                    // method, which checks cputype, bitness, and endianness.
                    //
                    // MultiArch re-parses from the underlying byte buffer on each
                    // iteration, so the fat binary can be iterated multiple times.
                    let mut found = None;
                    for arch in fat.into_iter() {
                        if let Ok(goblin::mach::SingleArch::MachO(inner)) = arch {
                            // Wrap in Object to reuse compatible(), then unwrap to
                            // extract rpaths/libraries from the matched architecture.
                            let inner_obj = Object::Mach(Mach::Binary(inner));
                            if dylib.compatible(&inner_obj) {
                                let Object::Mach(Mach::Binary(ref macho)) = inner_obj else {
                                    unreachable!()
                                };
                                found = Some((
                                    self.read_rpath(macho, lib_path)?,
                                    macho.libraries().iter().map(ToString::to_string).collect(),
                                ));
                                break;
                            }
                        }
                    }
                    found
                }
                Mach::Binary(macho) => self.check_compatible(dylib, macho, &obj, lib_path)?,
            },
            Object::PE(ref pe) => self.check_compatible(dylib, pe, &obj, lib_path)?,
            _ => None,
        };

        if let Some((rpath, needed)) = info {
            Ok(Some(Library {
                name: lib_name.to_string(),
                path: lib_path.to_path_buf(),
                realpath: fs::canonicalize(lib_path).ok(),
                needed,
                rpath,
            }))
        } else {
            Ok(None)
        }
    }
}

/// Create a not-found library entry.
///
/// Used when a library cannot be located on disk (or is a virtual library like
/// Windows API sets). The library is recorded with `realpath: None` so callers
/// can detect it via `Library::found()`.
fn not_found_library(lib_name: &str) -> Library {
    Library {
        name: lib_name.to_string(),
        path: PathBuf::from(lib_name),
        realpath: None,
        needed: Vec::new(),
        rpath: Vec::new(),
    }
}

/// Check if a DLL name is a Windows API set.
///
/// API sets (e.g., `api-ms-win-crt-runtime-l1-1-0.dll`) and extension API sets
/// (e.g., `ext-ms-win-ntuser-draw-l1-1-0.dll`) are virtual DLL names that Windows
/// resolves to real host DLLs at runtime via an API set schema. They never exist
/// as files on disk. Trying to locate them is pointless and expensive.
///
/// References:
/// - <https://learn.microsoft.com/en-us/windows/win32/apiindex/windows-apisets>
/// - delvewheel uses `re.compile('api-.*')` to skip these
fn is_api_set_dll(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower.starts_with("api-") || lower.starts_with("ext-ms-")
}

/// Find a file in a directory using case-insensitive name matching.
///
/// Windows filesystems (NTFS, FAT32) are case-insensitive: `KERNEL32.dll`,
/// `kernel32.dll`, and `Kernel32.DLL` all refer to the same file. However, when
/// analyzing a Windows sysroot on a case-sensitive filesystem (e.g., Linux ext4),
/// an exact-case lookup for `KERNEL32.dll` will fail if the file is stored as
/// `kernel32.dll`. This function handles that mismatch by falling back to a
/// directory scan with case-insensitive comparison when the exact match fails.
fn find_file_case_insensitive(dir: &Path, name: &str) -> Option<PathBuf> {
    // Fast path: try exact match first (also handles case-insensitive filesystems
    // like macOS HFS+ and Windows NTFS natively)
    let exact = dir.join(name);
    if exact.is_file() {
        return Some(exact);
    }
    // Slow path: scan directory entries for case-insensitive match.
    // This is O(n) in the number of directory entries, but only runs when the
    // exact match fails (i.e., on case-sensitive filesystems with case mismatches).
    let name_lower = name.to_lowercase();
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return None,
    };
    for entry in entries.flatten() {
        if let Some(file_name) = entry.file_name().to_str()
            && file_name.to_lowercase() == name_lower
        {
            let path = entry.path();
            if path.is_file() {
                return Some(path);
            }
        }
    }
    None
}

fn resolve_dependency_key(
    raw_needed: &str,
    declaring_origin: Option<&str>,
) -> (String, Option<String>) {
    if raw_needed.contains('/') {
        match elf::expand_elf_search_entry(raw_needed, declaring_origin) {
            Some(expanded) => (expanded.clone(), Some(expanded)),
            None => (raw_needed.to_string(), None),
        }
    } else {
        (raw_needed.to_string(), None)
    }
}

struct ElfSearchContext {
    direct_search: Vec<String>,
    next_inherited: Vec<String>,
    reported_rpath: Vec<String>,
}

fn compute_elf_search_context(
    elf_rpaths: &[&str],
    elf_runpaths: &[&str],
    origin: Option<&str>,
    inherited_rpaths: &[String],
) -> ElfSearchContext {
    let expand_entries = |raw: &[&str]| -> Vec<String> {
        let mut out = Vec::new();
        for entry in raw {
            for part in entry.split(':') {
                if let Some(expanded) = elf::expand_elf_search_entry(part, origin) {
                    push_unique(&mut out, [expanded]);
                }
            }
        }
        out
    };

    if !elf_runpaths.is_empty() {
        let own_runpaths = expand_entries(elf_runpaths);
        ElfSearchContext {
            direct_search: own_runpaths.clone(),
            next_inherited: inherited_rpaths.to_vec(),
            reported_rpath: own_runpaths,
        }
    } else {
        let own_rpaths = expand_entries(elf_rpaths);
        let mut direct_search = Vec::new();
        push_unique(&mut direct_search, own_rpaths.iter().cloned());
        push_unique(&mut direct_search, inherited_rpaths.iter().cloned());
        let next_inherited = direct_search.clone();
        ElfSearchContext {
            direct_search,
            next_inherited,
            reported_rpath: own_rpaths,
        }
    }
}

#[cfg(unix)]
type FileId = (u64, u64);
#[cfg(not(unix))]
type FileId = PathBuf;

#[cfg(unix)]
fn file_id(meta: &std::fs::Metadata, _: &Path) -> FileId {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
fn file_id(_: &std::fs::Metadata, resolved: &Path) -> FileId {
    resolved.to_path_buf()
}

struct StrictElfCandidateInfo {
    id: FileId,
    soname: Option<String>,
    rpaths: Vec<String>,
    runpaths: Vec<String>,
    needed: Vec<String>,
}

impl RejectionReason {
    fn allows_fallback(&self) -> bool {
        match self {
            Self::IncompatibleElf {
                expected_machine,
                found_machine,
                expected_is_64,
                found_is_64,
                expected_little_endian,
                found_little_endian,
                ..
            } => {
                expected_is_64 != found_is_64
                    || (expected_little_endian == found_little_endian
                        && expected_machine != found_machine)
            }
            Self::PathResolution(_) => true,
            Self::InvalidElf => false,
        }
    }
}

fn inspect_elf_candidate(
    root_elf: &Elf<'_>,
    host_path: &Path,
) -> Result<StrictElfCandidateInfo, RejectionReason> {
    let file = fs::File::open(host_path)
        .map_err(|err| RejectionReason::PathResolution(err.to_string()))?;
    let meta = file
        .metadata()
        .map_err(|err| RejectionReason::PathResolution(err.to_string()))?;
    // glibc reads a complete native ELF header before checking the class.
    let header_size = if root_elf.is_64 {
        header::header64::SIZEOF_EHDR
    } else {
        header::header32::SIZEOF_EHDR
    };
    if meta.len() < header_size as u64 {
        return Err(RejectionReason::InvalidElf);
    }
    // SAFETY: The file is memory-mapped read-only and we only perform read operations
    // on the mapped bytes.
    let bytes = unsafe { Mmap::map(&file) }.map_err(|_| RejectionReason::InvalidElf)?;
    // Foreign objects need not have readable program or section tables.
    let header = Elf::parse_header(&bytes).map_err(|_| RejectionReason::InvalidElf)?;
    let is_64 = header.e_ident[header::EI_CLASS] == header::ELFCLASS64;
    let little_endian = header.e_ident[header::EI_DATA] == header::ELFDATA2LSB;
    let incompatible = || RejectionReason::IncompatibleElf {
        expected_machine: root_elf.header.e_machine,
        found_machine: header.e_machine,
        expected_is_64: root_elf.is_64,
        found_is_64: is_64,
        expected_little_endian: root_elf.little_endian,
        found_little_endian: little_endian,
        expected_osabi: root_elf.header.e_ident[EI_OSABI],
        found_osabi: header.e_ident[EI_OSABI],
        expected_flags: root_elf.header.e_flags,
        found_flags: header.e_flags,
    };
    if is_64 != root_elf.is_64 || little_endian != root_elf.little_endian {
        return Err(incompatible());
    }
    if header.e_ident[header::EI_VERSION] != header::EV_CURRENT
        || header.e_version != u32::from(header::EV_CURRENT)
    {
        return Err(RejectionReason::InvalidElf);
    }
    if header.e_machine != root_elf.header.e_machine {
        return Err(incompatible());
    }
    let phentsize = if is_64 {
        goblin::elf64::program_header::SIZEOF_PHDR
    } else {
        goblin::elf32::program_header::SIZEOF_PHDR
    };
    if usize::from(header.e_phentsize) != phentsize || !elf::valid_abi_version(&header) {
        return Err(RejectionReason::InvalidElf);
    }
    let elf = Elf::parse(&bytes).map_err(|_| RejectionReason::InvalidElf)?;
    if !elf::elf_is_compatible(root_elf, &elf) {
        return Err(incompatible());
    }
    // ET_DYN alone also matches position-independent executables (DF_1_PIE).
    if !elf.is_lib || elf.dynamic.as_ref().is_none_or(|d| d.dyns.is_empty()) {
        return Err(RejectionReason::InvalidElf);
    }
    Ok(StrictElfCandidateInfo {
        id: file_id(&meta, host_path),
        soname: elf.soname.map(str::to_owned),
        rpaths: elf.rpaths.into_iter().map(str::to_owned).collect(),
        runpaths: elf.runpaths.into_iter().map(str::to_owned).collect(),
        needed: elf.libraries.into_iter().map(str::to_owned).collect(),
    })
}

fn push_unique(dest: &mut Vec<String>, items: impl IntoIterator<Item = String>) {
    for item in items {
        if !dest.contains(&item) {
            dest.push(item);
        }
    }
}

fn is_valid_library_soname(name: &str) -> bool {
    let basic = !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('\0')
        && !name.contains('/')
        && !name.contains('\\');
    basic && (!cfg!(windows) || !name.contains(':'))
}

/// Find musl libc path
fn find_musl_libc() -> Result<Option<PathBuf>, Error> {
    match glob::glob("/lib/libc.musl-*.so.1")
        .expect("invalid glob pattern")
        .next()
    {
        Some(Ok(path)) => Ok(Some(path)),
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_api_set_dll() {
        assert!(is_api_set_dll("api-ms-win-crt-runtime-l1-1-0.dll"));
        assert!(is_api_set_dll("api-ms-win-core-synch-l1-2-0.dll"));
        assert!(is_api_set_dll("API-MS-WIN-CRT-STDIO-L1-1-0.DLL"));
        assert!(is_api_set_dll("ext-ms-win-ntuser-draw-l1-1-0.dll"));
        assert!(!is_api_set_dll("KERNEL32.dll"));
        assert!(!is_api_set_dll("vcruntime140.dll"));
        assert!(!is_api_set_dll("libSystem.B.dylib"));
    }
}
