use std::collections::{HashSet, VecDeque};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use goblin::elf::{
    dynamic::{
        DF_1_PIE, DT_FLAGS_1, DT_NEEDED, DT_NULL, DT_RPATH, DT_RUNPATH, DT_SONAME, DT_STRSZ,
        DT_STRTAB,
    },
    header::{
        ELFCLASS32, ELFCLASS64, ELFDATA2LSB, ELFDATA2MSB, ELFOSABI_FREEBSD, ELFOSABI_GNU,
        ELFOSABI_NONE, EM_386, EM_AARCH64, EM_ARM, EM_MIPS, EM_X86_64, ET_DYN, EV_CURRENT,
    },
    program_header::{PF_R, PF_W, PF_X, PT_DYNAMIC, PT_INTERP, PT_LOAD},
};
use lddtree::{DependencyAnalyzer, DependencyEdge, DependencyTree, Error, RejectionReason};

const EF_ARM_ABI_FLOAT_SOFT: u32 = 0x200;
const EF_ARM_ABI_FLOAT_HARD: u32 = 0x400;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = env::temp_dir().join(format!("lddtree_strict_{prefix}_{pid}_{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Clone)]
struct ElfFixture {
    is_64: bool,
    little_endian: bool,
    machine: u16,
    osabi: u8,
    flags: u32,
    interpreter: Option<String>,
    soname: Option<String>,
    pie: bool,
    needed: Vec<String>,
    rpaths: Vec<String>,
    runpaths: Vec<String>,
}

impl ElfFixture {
    fn aarch64() -> Self {
        Self {
            is_64: true,
            little_endian: true,
            machine: EM_AARCH64,
            osabi: ELFOSABI_NONE,
            flags: 0,
            interpreter: None,
            soname: None,
            pie: false,
            needed: Vec::new(),
            rpaths: Vec::new(),
            runpaths: Vec::new(),
        }
    }

    fn x86_64() -> Self {
        Self {
            machine: EM_X86_64,
            ..Self::aarch64()
        }
    }

    fn i386() -> Self {
        Self {
            is_64: false,
            machine: EM_386,
            ..Self::aarch64()
        }
    }

    fn arm(flags: u32) -> Self {
        Self {
            is_64: false,
            machine: EM_ARM,
            flags,
            ..Self::aarch64()
        }
    }

    fn osabi(mut self, osabi: u8) -> Self {
        self.osabi = osabi;
        self
    }

    fn interpreter(mut self, interp: impl Into<String>) -> Self {
        self.interpreter = Some(interp.into());
        self
    }

    fn needed(mut self, libs: &[&str]) -> Self {
        self.needed = libs.iter().map(|s| (*s).to_string()).collect();
        self
    }

    fn soname(mut self, name: &str) -> Self {
        self.soname = Some(name.into());
        self
    }

    fn rpaths(mut self, paths: &[&str]) -> Self {
        self.rpaths = paths.iter().map(|s| (*s).to_string()).collect();
        self
    }

    fn runpaths(mut self, paths: &[&str]) -> Self {
        self.runpaths = paths.iter().map(|s| (*s).to_string()).collect();
        self
    }

    fn build(&self) -> Vec<u8> {
        let write_u16 = |buf: &mut Vec<u8>, v: u16| {
            let bytes = if self.little_endian {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            buf.extend_from_slice(&bytes);
        };
        let write_u32 = |buf: &mut Vec<u8>, v: u32| {
            let bytes = if self.little_endian {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            buf.extend_from_slice(&bytes);
        };
        let write_u64 = |buf: &mut Vec<u8>, v: u64| {
            let bytes = if self.little_endian {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            buf.extend_from_slice(&bytes);
        };
        let patch_u32 = |buf: &mut [u8], offset: usize, v: u32| {
            let bytes = if self.little_endian {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            buf[offset..offset + 4].copy_from_slice(&bytes);
        };
        let patch_u64 = |buf: &mut [u8], offset: usize, v: u64| {
            let bytes = if self.little_endian {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            buf[offset..offset + 8].copy_from_slice(&bytes);
        };

        let mut dynstr = vec![0u8];
        let mut push_str = |s: &str| -> u64 {
            let off = dynstr.len() as u64;
            dynstr.extend_from_slice(s.as_bytes());
            dynstr.push(0);
            off
        };

        let mut dyn_entries: Vec<(u64, u64)> = Vec::new();
        if self.pie {
            dyn_entries.push((DT_FLAGS_1, DF_1_PIE));
        }
        if let Some(name) = &self.soname {
            dyn_entries.push((DT_SONAME, push_str(name)));
        }
        for lib in &self.needed {
            let off = push_str(lib);
            dyn_entries.push((DT_NEEDED, off));
        }
        for rp in &self.rpaths {
            let off = push_str(rp);
            dyn_entries.push((DT_RPATH, off));
        }
        for runp in &self.runpaths {
            let off = push_str(runp);
            dyn_entries.push((DT_RUNPATH, off));
        }

        let ehdr_size: usize = if self.is_64 { 64 } else { 52 };
        let phentsize: usize = if self.is_64 { 56 } else { 32 };
        let phnum: usize = if self.interpreter.is_some() { 3 } else { 2 };

        let mut offset = ehdr_size + phnum * phentsize;
        let align8 = |n: usize| (n + 7) & !7;

        let interp_bytes = self.interpreter.as_ref().map(|s| {
            let mut b = s.as_bytes().to_vec();
            b.push(0);
            b
        });
        let interp_offset = if let Some(ref bytes) = interp_bytes {
            offset = align8(offset);
            let off = offset;
            offset += bytes.len();
            Some(off)
        } else {
            None
        };

        offset = align8(offset);
        let dynstr_offset = offset;
        offset += dynstr.len();

        offset = align8(offset);
        let dyn_offset = offset;
        dyn_entries.push((DT_STRTAB, dynstr_offset as u64));
        dyn_entries.push((DT_STRSZ, dynstr.len() as u64));
        dyn_entries.push((DT_NULL, 0));

        let dyn_entry_size = if self.is_64 { 16 } else { 8 };
        let dyn_size = dyn_entries.len() * dyn_entry_size;
        let total_size = dyn_offset + dyn_size;

        let mut buf = Vec::with_capacity(total_size);
        buf.extend_from_slice(b"\x7fELF");
        buf.push(if self.is_64 { ELFCLASS64 } else { ELFCLASS32 });
        buf.push(if self.little_endian {
            ELFDATA2LSB
        } else {
            ELFDATA2MSB
        });
        buf.push(EV_CURRENT);
        buf.push(self.osabi);
        buf.extend_from_slice(&[0u8; 8]);

        write_u16(&mut buf, ET_DYN);
        write_u16(&mut buf, self.machine);
        write_u32(&mut buf, u32::from(EV_CURRENT));
        if self.is_64 {
            write_u64(&mut buf, 0);
            write_u64(&mut buf, ehdr_size as u64);
            write_u64(&mut buf, 0);
        } else {
            write_u32(&mut buf, 0);
            write_u32(&mut buf, ehdr_size as u32);
            write_u32(&mut buf, 0);
        }
        write_u32(&mut buf, self.flags);
        write_u16(&mut buf, ehdr_size as u16);
        write_u16(&mut buf, phentsize as u16);
        write_u16(&mut buf, phnum as u16);
        write_u16(&mut buf, 0);
        write_u16(&mut buf, 0);
        write_u16(&mut buf, 0);
        assert_eq!(buf.len(), ehdr_size);

        let write_phdr = |buf: &mut Vec<u8>,
                          p_type: u32,
                          p_flags: u32,
                          p_offset: u64,
                          p_vaddr: u64,
                          p_filesz: u64,
                          p_memsz: u64,
                          p_align: u64| {
            if self.is_64 {
                write_u32(buf, p_type);
                write_u32(buf, p_flags);
                write_u64(buf, p_offset);
                write_u64(buf, p_vaddr);
                write_u64(buf, p_vaddr);
                write_u64(buf, p_filesz);
                write_u64(buf, p_memsz);
                write_u64(buf, p_align);
            } else {
                write_u32(buf, p_type);
                write_u32(buf, p_offset as u32);
                write_u32(buf, p_vaddr as u32);
                write_u32(buf, p_vaddr as u32);
                write_u32(buf, p_filesz as u32);
                write_u32(buf, p_memsz as u32);
                write_u32(buf, p_flags);
                write_u32(buf, p_align as u32);
            }
        };

        let load_phdr_start = buf.len();
        write_phdr(&mut buf, PT_LOAD, PF_R | PF_X, 0, 0, 0, 0, 0x1000);
        write_phdr(
            &mut buf,
            PT_DYNAMIC,
            PF_R | PF_W,
            dyn_offset as u64,
            dyn_offset as u64,
            dyn_size as u64,
            dyn_size as u64,
            if self.is_64 { 8 } else { 4 },
        );
        if let (Some(off), Some(bytes)) = (interp_offset, &interp_bytes) {
            write_phdr(
                &mut buf,
                PT_INTERP,
                PF_R,
                off as u64,
                off as u64,
                bytes.len() as u64,
                bytes.len() as u64,
                1,
            );
        }

        if let (Some(off), Some(bytes)) = (interp_offset, &interp_bytes) {
            buf.resize(off, 0);
            buf.extend_from_slice(bytes);
        }
        buf.resize(dynstr_offset, 0);
        buf.extend_from_slice(&dynstr);
        buf.resize(dyn_offset, 0);
        for (tag, val) in dyn_entries {
            if self.is_64 {
                write_u64(&mut buf, tag);
                write_u64(&mut buf, val);
            } else {
                write_u32(&mut buf, tag as u32);
                write_u32(&mut buf, val as u32);
            }
        }

        let final_len = buf.len();
        if self.is_64 {
            patch_u64(&mut buf, load_phdr_start + 32, final_len as u64);
            patch_u64(&mut buf, load_phdr_start + 40, final_len as u64);
        } else {
            patch_u32(&mut buf, load_phdr_start + 16, final_len as u32);
            patch_u32(&mut buf, load_phdr_start + 20, final_len as u32);
        }

        buf
    }

    fn write_to(&self, path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(path, self.build()).expect("write elf fixture");
    }
}

fn write_text(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write text file");
}

#[cfg(unix)]
fn symlink_path(target: &str, link: &Path) {
    if let Some(parent) = link.parent() {
        fs::create_dir_all(parent).expect("create symlink parent");
    }
    std::os::unix::fs::symlink(target, link).expect("create symlink");
}

fn bfs_dependency_chains(tree: &DependencyTree) -> Vec<Vec<String>> {
    let mut chains = Vec::new();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    for dep in &tree.needed {
        if visited.insert(dep.clone()) {
            queue.push_back(vec![dep.clone()]);
        }
    }
    while let Some(chain) = queue.pop_front() {
        let leaf = chain.last().unwrap().clone();
        chains.push(chain.clone());
        if let Some(lib) = tree.libraries.get(&leaf) {
            for next in &lib.needed {
                if visited.insert(next.clone()) {
                    let mut next_chain = chain.clone();
                    next_chain.push(next.clone());
                    queue.push_back(next_chain);
                }
            }
        }
    }
    chains
}

#[test]
fn test_absolute_dt_needed_isolated_from_host() {
    let tmp = TempDir::new("abs_dt_needed");
    let sysroot = tmp.path().join("sysroot");
    let host_only = tmp.path().join("host_only");
    fs::create_dir_all(&sysroot).unwrap();

    let host_lib = host_only.join("libsecret.so");
    ElfFixture::aarch64().write_to(&host_lib);

    let abs_needed = if cfg!(unix) {
        host_lib.to_str().unwrap().to_string()
    } else {
        "/opt/host_only/libsecret.so".to_string()
    };
    let app = sysroot.join("usr/bin/app");
    ElfFixture::aarch64().needed(&[&abs_needed]).write_to(&app);

    #[cfg(unix)]
    {
        let legacy = DependencyAnalyzer::new(sysroot.clone())
            .analyze(&app)
            .unwrap();
        assert!(
            legacy.libraries[&abs_needed].found(),
            "legacy non-strict mode is expected to leak host absolute DT_NEEDED"
        );
    }

    let report = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze_with_diagnostics(&app)
        .unwrap();
    assert!(!report.tree.libraries[&abs_needed].found());

    let staged = sysroot.join(abs_needed.trim_start_matches('/'));
    ElfFixture::aarch64().write_to(&staged);
    let report_after = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze_with_diagnostics(&app)
        .unwrap();
    let lib = &report_after.tree.libraries[&abs_needed];
    assert!(lib.found());
    assert_eq!(
        lib.realpath.as_deref(),
        Some(fs::canonicalize(&staged).unwrap().as_path())
    );
}

#[test]
fn test_host_cwd_and_ld_library_path_decoys_ignored_in_strict_mode() {
    if let (Some(sysroot), Some(app)) = (
        env::var_os("LDDTREE_TEST_DECOY_SYSROOT"),
        env::var_os("LDDTREE_TEST_DECOY_APP"),
    ) {
        let sysroot = PathBuf::from(sysroot);
        let app = PathBuf::from(app);

        #[cfg(unix)]
        {
            let legacy_root = DependencyAnalyzer::default().analyze(&app).unwrap();
            assert!(
                legacy_root.libraries["libcwd.so"].found(),
                "legacy mode with root='/' should resolve empty RPATH from host CWD"
            );
            assert!(
                legacy_root.libraries["libenv.so"].found(),
                "legacy mode with root='/' should resolve from LD_LIBRARY_PATH"
            );
        }
        let legacy_sysroot = DependencyAnalyzer::new(sysroot.clone())
            .analyze(&app)
            .unwrap();
        assert!(
            !legacy_sysroot.rpath.is_empty(),
            "legacy mode leaks host CWD into rpath on empty RPATH entry"
        );

        let strict = DependencyAnalyzer::new(sysroot.clone())
            .strict_sysroot(true)
            .analyze_with_diagnostics(&app)
            .unwrap();
        assert!(!strict.tree.libraries["libcwd.so"].found());
        assert!(!strict.tree.libraries["libenv.so"].found());
        assert!(strict.tree.rpath.is_empty());

        #[cfg(unix)]
        {
            let strict_root = DependencyAnalyzer::default()
                .strict_sysroot(true)
                .analyze_with_diagnostics(&app)
                .unwrap();
            assert!(!strict_root.tree.libraries["libcwd.so"].found());
            assert!(!strict_root.tree.libraries["libenv.so"].found());
            assert!(strict_root.tree.rpath.is_empty());
        }
        return;
    }

    let tmp = TempDir::new("host_decoys");
    let sysroot = tmp.path().join("sysroot");
    let host_cwd = tmp.path().join("host_cwd");
    let host_env_dir = tmp.path().join("host_env");
    fs::create_dir_all(&sysroot).unwrap();
    fs::create_dir_all(&host_cwd).unwrap();
    fs::create_dir_all(&host_env_dir).unwrap();

    ElfFixture::aarch64().write_to(&host_cwd.join("libcwd.so"));
    ElfFixture::aarch64().write_to(&host_env_dir.join("libenv.so"));

    let app = sysroot.join("usr/bin/app");
    ElfFixture::aarch64()
        .rpaths(&[""])
        .needed(&["libcwd.so", "libenv.so"])
        .write_to(&app);

    let output = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "test_host_cwd_and_ld_library_path_decoys_ignored_in_strict_mode",
            "--nocapture",
        ])
        .current_dir(&host_cwd)
        .env("LD_LIBRARY_PATH", &host_env_dir)
        .env("LDDTREE_TEST_DECOY_SYSROOT", &sysroot)
        .env("LDDTREE_TEST_DECOY_APP", &app)
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "isolated decoy test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[test]
fn test_absolute_and_directory_symlinks_inside_sysroot_and_host_escape_blocked() {
    let tmp = TempDir::new("symlinks");
    let sysroot = tmp.path().join("sysroot");
    let host_outside = tmp.path().join("outside");
    fs::create_dir_all(sysroot.join("usr/lib")).unwrap();
    fs::create_dir_all(&host_outside).unwrap();

    let libfoo_real = sysroot.join("usr/lib/libfoo.so.1");
    let libbar_real = sysroot.join("usr/lib/libbar.so.1");
    ElfFixture::aarch64().write_to(&libfoo_real);
    ElfFixture::aarch64().write_to(&libbar_real);

    let host_decoy = host_outside.join("libhost.so");
    ElfFixture::aarch64().write_to(&host_decoy);

    symlink_path("/usr/lib", &sysroot.join("lib"));
    symlink_path("/usr/lib/libfoo.so.1", &sysroot.join("usr/lib/libfoo.so"));
    symlink_path(
        host_decoy.to_str().unwrap(),
        &sysroot.join("usr/lib/libhost.so"),
    );

    let app = sysroot.join("usr/bin/app");
    ElfFixture::aarch64()
        .needed(&["libfoo.so", "libbar.so.1", "libhost.so"])
        .write_to(&app);

    let legacy = DependencyAnalyzer::new(sysroot.clone())
        .analyze(&app)
        .unwrap();
    assert!(
        legacy.libraries["libhost.so"].found(),
        "legacy mode follows host symlink outside sysroot"
    );

    let report = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze_with_diagnostics(&app)
        .unwrap();

    let libfoo = &report.tree.libraries["libfoo.so"];
    assert!(libfoo.found());
    assert_eq!(
        libfoo.realpath.as_deref(),
        Some(fs::canonicalize(&libfoo_real).unwrap().as_path())
    );

    let libbar = &report.tree.libraries["libbar.so.1"];
    assert!(libbar.found());
    assert_eq!(
        libbar.realpath.as_deref(),
        Some(fs::canonicalize(&libbar_real).unwrap().as_path())
    );

    assert!(!report.tree.libraries["libhost.so"].found());
}

#[cfg(unix)]
#[test]
fn test_relative_symlinks_traversal_escapes_and_symlink_loops() {
    let tmp = TempDir::new("rel_symlinks_loops");
    let sysroot = tmp.path().join("sysroot");
    let outside_lib = tmp.path().join("outside.so");
    ElfFixture::aarch64().write_to(&outside_lib);

    let good_real = sysroot.join("usr/private/libgood.so.1");
    ElfFixture::aarch64().write_to(&good_real);
    symlink_path(
        "../private/libgood.so.1",
        &sysroot.join("usr/lib/libgood.so"),
    );

    symlink_path("../../../../outside.so", &sysroot.join("lib/libescape.so"));

    symlink_path("libloop_b.so", &sysroot.join("lib/libloop_a.so"));
    symlink_path("libloop_a.so", &sysroot.join("lib/libloop_b.so"));

    symlink_path("libselfloop.so", &sysroot.join("lib/libselfloop.so"));

    let app = sysroot.join("usr/bin/app");
    ElfFixture::aarch64()
        .rpaths(&["$ORIGIN/../../../../outside_dir"])
        .needed(&[
            "libgood.so",
            "libescape.so",
            "libloop_a.so",
            "libselfloop.so",
            "/lib/../../outside.so",
        ])
        .write_to(&app);

    let report = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze_with_diagnostics(&app)
        .unwrap();

    assert_eq!(
        report.tree.libraries["libgood.so"].realpath.as_deref(),
        Some(fs::canonicalize(&good_real).unwrap().as_path())
    );

    for blocked in [
        "libescape.so",
        "libloop_a.so",
        "libselfloop.so",
        "/lib/../../outside.so",
    ] {
        assert!(
            !report.tree.libraries[blocked].found(),
            "{blocked} must not resolve"
        );
        let rejected = report
            .rejected_candidates
            .get(blocked)
            .unwrap_or_else(|| panic!("expected rejected candidate for {blocked}"));
        assert!(
            rejected
                .iter()
                .any(|c| matches!(c.reason, RejectionReason::PathResolution(_))),
            "expected PathResolution rejection for {blocked}, got {rejected:?}"
        );
    }

    assert!(
        report.rejected_candidates["libloop_a.so"]
            .iter()
            .any(|c| matches!(&c.reason, RejectionReason::PathResolution(msg) if msg.contains("symbolic links")))
    );
    assert!(
        report.rejected_candidates["libselfloop.so"]
            .iter()
            .any(|c| matches!(&c.reason, RejectionReason::PathResolution(msg) if msg.contains("symbolic links")))
    );
}

#[test]
fn test_origin_expansion_in_app_symlinked_app_outside_app_and_transitive_deps() {
    let tmp = TempDir::new("origin");
    let sysroot = tmp.path().join("sysroot");

    let app = sysroot.join("opt/app/bin/app");
    let liba = sysroot.join("opt/app/lib/liba.so");
    let libb = sysroot.join("opt/app/sub/libb.so");
    let libextra = sysroot.join("opt/app/extra/libextra.so");

    ElfFixture::aarch64()
        .rpaths(&["$ORIGIN/../lib:${ORIGIN}/../extra"])
        .needed(&["liba.so", "libextra.so"])
        .write_to(&app);
    ElfFixture::aarch64()
        .runpaths(&["$ORIGIN/../sub"])
        .needed(&["libb.so"])
        .write_to(&liba);
    ElfFixture::aarch64().write_to(&libb);
    ElfFixture::aarch64().write_to(&libextra);

    let legacy = DependencyAnalyzer::new(sysroot.clone())
        .analyze(&app)
        .unwrap();
    assert!(
        !legacy.libraries["liba.so"].found(),
        "legacy mode double-prefixes $ORIGIN under custom sysroot"
    );

    let report = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze_with_diagnostics(&app)
        .unwrap();
    assert_eq!(
        report.tree.libraries["liba.so"].realpath.as_deref(),
        Some(fs::canonicalize(&liba).unwrap().as_path())
    );
    assert_eq!(
        report.tree.libraries["libb.so"].realpath.as_deref(),
        Some(fs::canonicalize(&libb).unwrap().as_path())
    );
    assert_eq!(
        report.tree.libraries["libextra.so"].realpath.as_deref(),
        Some(fs::canonicalize(&libextra).unwrap().as_path())
    );

    #[cfg(unix)]
    {
        let link = sysroot.join("usr/bin/app_link");
        symlink_path("/opt/app/bin/app", &link);
        let sym_report = DependencyAnalyzer::new(sysroot.clone())
            .strict_sysroot(true)
            .analyze_with_diagnostics(&link)
            .unwrap();
        assert_eq!(
            sym_report.tree.libraries["liba.so"].realpath.as_deref(),
            Some(fs::canonicalize(&liba).unwrap().as_path())
        );
        assert_eq!(
            sym_report.tree.libraries["libb.so"].realpath.as_deref(),
            Some(fs::canonicalize(&libb).unwrap().as_path())
        );
    }

    let outside_dir = tmp.path().join("outside_bin");
    let outside_app = outside_dir.join("app");
    let outside_sibling = outside_dir.join("libneighbor.so");
    ElfFixture::aarch64()
        .rpaths(&["$ORIGIN"])
        .needed(&["libneighbor.so", "$ORIGIN/libneighbor.so"])
        .write_to(&outside_app);
    ElfFixture::aarch64().write_to(&outside_sibling);

    let outside_report = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze_with_diagnostics(&outside_app)
        .unwrap();
    assert!(!outside_report.tree.libraries["libneighbor.so"].found());
    assert!(!outside_report.tree.libraries["$ORIGIN/libneighbor.so"].found());
    assert!(outside_report.tree.rpath.is_empty());
    assert!(
        outside_report
            .rejected_candidates
            .contains_key("$ORIGIN/libneighbor.so")
    );
}

#[test]
fn test_rpath_inheritance_vs_runpath_direct_only_and_precedence() {
    let tmp = TempDir::new("rpath_runpath");
    let sysroot = tmp.path().join("sysroot");

    let rpath_dir = sysroot.join("opt/rpath_libs");
    let runpath_dir = sysroot.join("opt/runpath_libs");

    let liba_rpath = rpath_dir.join("libA.so");
    let libb_rpath = rpath_dir.join("libB.so");
    ElfFixture::aarch64()
        .needed(&["libB.so"])
        .write_to(&liba_rpath);
    ElfFixture::aarch64().write_to(&libb_rpath);

    let liba_runpath = runpath_dir.join("libA.so");
    let libb_runpath = runpath_dir.join("libB.so");
    ElfFixture::aarch64()
        .needed(&["libB.so"])
        .write_to(&liba_runpath);
    ElfFixture::aarch64().write_to(&libb_runpath);

    let app_rpath = sysroot.join("usr/bin/app_rpath");
    ElfFixture::aarch64()
        .rpaths(&["/opt/rpath_libs"])
        .needed(&["libA.so"])
        .write_to(&app_rpath);
    let r1 = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze(&app_rpath)
        .unwrap();
    assert_eq!(
        r1.libraries["libA.so"].realpath.as_deref(),
        Some(fs::canonicalize(&liba_rpath).unwrap().as_path())
    );
    assert_eq!(
        r1.libraries["libB.so"].realpath.as_deref(),
        Some(fs::canonicalize(&libb_rpath).unwrap().as_path())
    );

    let app_runpath = sysroot.join("usr/bin/app_runpath");
    ElfFixture::aarch64()
        .runpaths(&["/opt/runpath_libs"])
        .needed(&["libA.so"])
        .write_to(&app_runpath);
    let r2 = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze(&app_runpath)
        .unwrap();
    assert_eq!(
        r2.libraries["libA.so"].realpath.as_deref(),
        Some(fs::canonicalize(&liba_runpath).unwrap().as_path())
    );
    assert!(!r2.libraries["libB.so"].found());

    let app_both = sysroot.join("usr/bin/app_both");
    ElfFixture::aarch64()
        .rpaths(&["/opt/rpath_libs"])
        .runpaths(&["/opt/runpath_libs"])
        .needed(&["libA.so"])
        .write_to(&app_both);
    let r3 = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze(&app_both)
        .unwrap();
    assert_eq!(
        r3.libraries["libA.so"].realpath.as_deref(),
        Some(fs::canonicalize(&liba_runpath).unwrap().as_path())
    );
    assert!(!r3.libraries["libB.so"].found());
    assert_eq!(r3.rpath, vec!["/opt/runpath_libs"]);
}

#[test]
fn test_missing_transitive_cycles_and_diamond_chain_reconstruction() {
    let tmp = TempDir::new("graph");
    let sysroot = tmp.path().join("sysroot");
    let libdir = sysroot.join("usr/lib");

    let app = sysroot.join("usr/bin/app");
    ElfFixture::aarch64()
        .needed(&["libA.so", "libB.so", "libCycle1.so", "libSelf.so"])
        .write_to(&app);
    ElfFixture::aarch64()
        .needed(&["libC.so", "libMissing.so"])
        .write_to(&libdir.join("libA.so"));
    ElfFixture::aarch64()
        .needed(&["libC.so"])
        .write_to(&libdir.join("libB.so"));
    ElfFixture::aarch64().write_to(&libdir.join("libC.so"));
    ElfFixture::aarch64()
        .needed(&["libCycle2.so"])
        .write_to(&libdir.join("libCycle1.so"));
    ElfFixture::aarch64()
        .needed(&["libCycle1.so"])
        .write_to(&libdir.join("libCycle2.so"));
    ElfFixture::aarch64()
        .needed(&["libSelf.so"])
        .write_to(&libdir.join("libSelf.so"));

    let tree = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze(&app)
        .unwrap();

    assert!(tree.libraries["libA.so"].found());
    assert!(tree.libraries["libB.so"].found());
    assert!(tree.libraries["libC.so"].found());
    assert!(tree.libraries["libCycle1.so"].found());
    assert!(tree.libraries["libCycle2.so"].found());
    assert!(tree.libraries["libSelf.so"].found());
    assert!(!tree.libraries["libMissing.so"].found());

    let chains = bfs_dependency_chains(&tree);
    assert!(chains.contains(&vec!["libA.so".to_string(), "libC.so".to_string()]));
    assert!(chains.contains(&vec!["libA.so".to_string(), "libMissing.so".to_string()]));
    assert!(chains.contains(&vec![
        "libCycle1.so".to_string(),
        "libCycle2.so".to_string()
    ]));
}

#[test]
fn test_cross_arch_multiarch_compatibility_and_diagnostics() {
    let tmp = TempDir::new("cross_arch");
    let sysroot = tmp.path().join("sysroot");

    let multiarch = sysroot.join("usr/lib/aarch64-linux-gnu");
    for name in [
        "libz.so.1",
        "libpthread.so.0",
        "libm.so.6",
        "libdl.so.2",
        "libc.so.6",
    ] {
        ElfFixture::aarch64()
            .osabi(ELFOSABI_GNU)
            .write_to(&multiarch.join(name));
    }
    ElfFixture::aarch64().write_to(&sysroot.join("lib/ld-linux-aarch64.so.1"));

    let test_elf_report = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze_with_diagnostics("tests/test.elf")
        .unwrap();
    assert_eq!(test_elf_report.tree.libraries.len(), 6);
    for (name, lib) in &test_elf_report.tree.libraries {
        assert!(
            lib.found(),
            "expected {name} to resolve in multiarch sysroot"
        );
    }

    let early = sysroot.join("opt/early");
    let late = sysroot.join("opt/late");
    ElfFixture::x86_64().write_to(&early.join("libmixed.so"));
    let good_mixed = late.join("libmixed.so");
    ElfFixture::aarch64().write_to(&good_mixed);

    ElfFixture::x86_64()
        .needed(&["foreign-child.so"])
        .write_to(&early.join("libwrongarch.so"));
    ElfFixture::i386().write_to(&early.join("libwrongclass.so"));
    ElfFixture::aarch64()
        .osabi(ELFOSABI_FREEBSD)
        .write_to(&early.join("libfreebsd.so"));
    write_text(&early.join("libcorrupt.so"), "not an elf binary");
    write_text(&early.join("libempty.so"), "");

    let app = sysroot.join("usr/bin/app");
    ElfFixture::aarch64()
        .rpaths(&["/opt/early:/opt/late"])
        .needed(&[
            "libmixed.so",
            "libwrongarch.so",
            "libwrongclass.so",
            "libfreebsd.so",
            "libcorrupt.so",
            "libempty.so",
        ])
        .write_to(&app);

    let report = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze_with_diagnostics(&app)
        .unwrap();

    assert!(!report.tree.libraries.contains_key("foreign-child.so"));
    assert!(
        !report
            .edges
            .iter()
            .any(|edge| edge.needed == "foreign-child.so")
    );
    assert_eq!(
        report.tree.libraries["libmixed.so"].realpath.as_deref(),
        Some(fs::canonicalize(&good_mixed).unwrap().as_path())
    );
    assert!(matches!(
        report.rejected_candidates["libmixed.so"]
            .first()
            .map(|c| &c.reason),
        Some(RejectionReason::IncompatibleElf {
            expected_machine: EM_AARCH64,
            found_machine: EM_X86_64,
            expected_is_64: true,
            found_is_64: true,
            ..
        })
    ));

    assert!(!report.tree.libraries["libwrongarch.so"].found());
    assert!(matches!(
        report.rejected_candidates["libwrongarch.so"][0].reason,
        RejectionReason::IncompatibleElf {
            expected_machine: EM_AARCH64,
            found_machine: EM_X86_64,
            ..
        }
    ));

    assert!(!report.tree.libraries["libwrongclass.so"].found());
    assert!(matches!(
        report.rejected_candidates["libwrongclass.so"][0].reason,
        RejectionReason::IncompatibleElf {
            expected_is_64: true,
            found_is_64: false,
            ..
        }
    ));

    assert!(!report.tree.libraries["libfreebsd.so"].found());
    assert!(matches!(
        report.rejected_candidates["libfreebsd.so"][0].reason,
        RejectionReason::IncompatibleElf {
            expected_osabi: ELFOSABI_NONE,
            found_osabi: ELFOSABI_FREEBSD,
            ..
        }
    ));

    assert!(!report.tree.libraries["libcorrupt.so"].found());
    assert_eq!(
        report.rejected_candidates["libcorrupt.so"][0].reason,
        RejectionReason::InvalidElf
    );
    assert!(!report.tree.libraries["libempty.so"].found());
    assert_eq!(
        report.rejected_candidates["libempty.so"][0].reason,
        RejectionReason::InvalidElf
    );
}

#[test]
fn test_interpreter_ld_so_conf_musl_and_additional_paths() {
    let tmp = TempDir::new("config_and_interp");
    let sysroot = tmp.path().join("sysroot");
    let outside = tmp.path().join("outside_conf");

    write_text(&outside.join("leak.conf"), "/opt/leaked\n");
    ElfFixture::aarch64().write_to(&sysroot.join("opt/leaked/libleaked.so"));

    write_text(
        &sysroot.join("etc/ld.so.conf"),
        "# comment\nhwcap 0 nosegneg\ninclude ld.so.conf.d/*.conf\ninclude ../../outside_conf/*.conf\nrelative/dir\n/opt/from_root_conf\n",
    );
    write_text(
        &sysroot.join("etc/ld.so.conf.d/01-vendor.conf"),
        "/opt/from_include # inline comment\ninclude /etc/ld.so.conf\n",
    );

    let from_include = sysroot.join("opt/from_include/libinc.so");
    let from_root_conf = sysroot.join("opt/from_root_conf/libconf.so");
    let from_additional_target = sysroot.join("opt/vendor1/libv1.so");
    let from_additional_prefixed = sysroot.join("opt/vendor2/libv2.so");
    let outside_additional = tmp.path().join("host_vendor/libhostv.so");

    ElfFixture::aarch64().write_to(&from_include);
    ElfFixture::aarch64().write_to(&from_root_conf);
    ElfFixture::aarch64().write_to(&from_additional_target);
    ElfFixture::aarch64().write_to(&from_additional_prefixed);
    ElfFixture::aarch64().write_to(&outside_additional);

    let interp_real = sysroot.join("usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1");
    ElfFixture::aarch64().write_to(&interp_real);
    #[cfg(unix)]
    symlink_path(
        "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
        &sysroot.join("lib/ld-linux-aarch64.so.1"),
    );
    #[cfg(not(unix))]
    ElfFixture::aarch64().write_to(&sysroot.join("lib/ld-linux-aarch64.so.1"));

    let app = sysroot.join("usr/bin/app");
    ElfFixture::aarch64()
        .interpreter("/lib/ld-linux-aarch64.so.1")
        .needed(&[
            "libinc.so",
            "libconf.so",
            "libleaked.so",
            "libv1.so",
            "libv2.so",
            "libhostv.so",
        ])
        .write_to(&app);

    let report = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .library_paths(vec![
            PathBuf::from("/opt/vendor1"),
            sysroot.join("opt/vendor2"),
            outside_additional.parent().unwrap().to_path_buf(),
            PathBuf::from("relative/ignored"),
        ])
        .analyze_with_diagnostics(&app)
        .unwrap();

    assert_eq!(
        report.tree.libraries["libinc.so"].realpath.as_deref(),
        Some(fs::canonicalize(&from_include).unwrap().as_path())
    );
    assert_eq!(
        report.tree.libraries["libconf.so"].realpath.as_deref(),
        Some(fs::canonicalize(&from_root_conf).unwrap().as_path())
    );
    assert!(!report.tree.libraries["libleaked.so"].found());
    assert_eq!(
        report.tree.libraries["libv1.so"].realpath.as_deref(),
        Some(fs::canonicalize(&from_additional_target).unwrap().as_path())
    );
    assert_eq!(
        report.tree.libraries["libv2.so"].realpath.as_deref(),
        Some(
            fs::canonicalize(&from_additional_prefixed)
                .unwrap()
                .as_path()
        )
    );
    assert!(!report.tree.libraries["libhostv.so"].found());
    assert!(report.tree.libraries["ld-linux-aarch64.so.1"].found());
    #[cfg(unix)]
    assert_eq!(
        report.tree.libraries["ld-linux-aarch64.so.1"]
            .realpath
            .as_deref(),
        Some(fs::canonicalize(&interp_real).unwrap().as_path())
    );

    let bad_interp_sysroot = tmp.path().join("bad_interp_sysroot");
    ElfFixture::x86_64().write_to(&bad_interp_sysroot.join("lib/ld-linux-aarch64.so.1"));
    let app_bad_interp = bad_interp_sysroot.join("usr/bin/app");
    ElfFixture::aarch64()
        .interpreter("/lib/ld-linux-aarch64.so.1")
        .write_to(&app_bad_interp);
    let bad_interp_report = DependencyAnalyzer::new(bad_interp_sysroot.clone())
        .strict_sysroot(true)
        .analyze_with_diagnostics(&app_bad_interp)
        .unwrap();
    assert!(!bad_interp_report.tree.libraries["ld-linux-aarch64.so.1"].found());
    assert!(matches!(
        bad_interp_report.rejected_candidates["ld-linux-aarch64.so.1"][0].reason,
        RejectionReason::IncompatibleElf {
            expected_machine: EM_AARCH64,
            found_machine: EM_X86_64,
            ..
        }
    ));

    #[cfg(unix)]
    {
        let esc_interp_sysroot = tmp.path().join("esc_interp_sysroot");
        symlink_path(
            "../../../outside_ld.so",
            &esc_interp_sysroot.join("lib/ld-linux-aarch64.so.1"),
        );
        let app_esc = esc_interp_sysroot.join("usr/bin/app");
        ElfFixture::aarch64()
            .interpreter("/lib/ld-linux-aarch64.so.1")
            .write_to(&app_esc);
        let esc_report = DependencyAnalyzer::new(esc_interp_sysroot)
            .strict_sysroot(true)
            .analyze_with_diagnostics(&app_esc)
            .unwrap();
        assert!(!esc_report.tree.libraries["ld-linux-aarch64.so.1"].found());
        assert!(matches!(
            esc_report.rejected_candidates["ld-linux-aarch64.so.1"][0].reason,
            RejectionReason::PathResolution(_)
        ));
    }

    let musl_sysroot = tmp.path().join("musl_sysroot");
    write_text(
        &musl_sysroot.join("etc/ld-musl-aarch64.path"),
        "/opt/musl-a:/opt/musl-b\n/opt/musl-c\n",
    );
    let libm_a = musl_sysroot.join("opt/musl-a/libma.so");
    let libm_c = musl_sysroot.join("opt/musl-c/libmc.so");
    ElfFixture::aarch64().write_to(&libm_a);
    ElfFixture::aarch64().write_to(&libm_c);
    ElfFixture::aarch64().write_to(&musl_sysroot.join("lib/ld-musl-aarch64.so.1"));
    let musl_app = musl_sysroot.join("usr/bin/app");
    ElfFixture::aarch64()
        .interpreter("/lib/ld-musl-aarch64.so.1")
        .needed(&["libma.so", "libmc.so"])
        .write_to(&musl_app);
    let musl_report = DependencyAnalyzer::new(musl_sysroot)
        .strict_sysroot(true)
        .analyze_with_diagnostics(&musl_app)
        .unwrap();
    assert_eq!(
        musl_report.tree.libraries["libma.so"].realpath.as_deref(),
        Some(fs::canonicalize(&libm_a).unwrap().as_path())
    );
    assert_eq!(
        musl_report.tree.libraries["libmc.so"].realpath.as_deref(),
        Some(fs::canonicalize(&libm_c).unwrap().as_path())
    );
    assert!(musl_report.tree.libraries["ld-musl-aarch64.so.1"].found());
}

#[test]
fn test_empty_relative_and_unsupported_dynamic_tokens() {
    let tmp = TempDir::new("tokens");
    let sysroot = tmp.path().join("sysroot");

    let libgood = sysroot.join("lib/libgood.so");
    ElfFixture::aarch64().write_to(&libgood);
    ElfFixture::aarch64().write_to(&sysroot.join("usr/bin/librel.so"));

    let app = sysroot.join("usr/bin/app");
    ElfFixture::aarch64()
        .rpaths(&[":lib:./lib:$LIB:${PLATFORM}:$ORIGIN_EXTRA:/lib:"])
        .needed(&[
            "libgood.so",
            "./librel.so",
            "$LIB/libgood.so",
            "${PLATFORM}/libgood.so",
            "$ORIGIN_EXTRA/libgood.so",
        ])
        .write_to(&app);

    let report = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze_with_diagnostics(&app)
        .unwrap();

    assert_eq!(report.tree.rpath, vec!["/lib"]);
    assert_eq!(
        report.tree.libraries["libgood.so"].realpath.as_deref(),
        Some(fs::canonicalize(&libgood).unwrap().as_path())
    );

    for rejected_dep in [
        "./librel.so",
        "$LIB/libgood.so",
        "${PLATFORM}/libgood.so",
        "$ORIGIN_EXTRA/libgood.so",
    ] {
        assert!(!report.tree.libraries[rejected_dep].found());
        assert!(matches!(
            report.rejected_candidates[rejected_dep][0].reason,
            RejectionReason::PathResolution(_)
        ));
    }
}

#[test]
fn test_invalid_sysroot_returns_io_error() {
    let tmp = TempDir::new("invalid_root");
    let missing = tmp.path().join("does_not_exist");
    let file_as_root = tmp.path().join("not_a_dir");
    write_text(&file_as_root, "hello");

    let app = tmp.path().join("app");
    ElfFixture::aarch64().write_to(&app);

    assert!(matches!(
        DependencyAnalyzer::new(missing)
            .strict_sysroot(true)
            .analyze(&app),
        Err(Error::Io(_))
    ));
    assert!(matches!(
        DependencyAnalyzer::new(file_as_root)
            .strict_sysroot(true)
            .analyze(&app),
        Err(Error::Io(_))
    ));
}

#[test]
fn test_runpath_overrides_inherited_rpath_while_preserving_inheritance() {
    let tmp = TempDir::new("runpath_vs_inherited_rpath");
    let sysroot = tmp.path().join("sysroot");

    let one_a = sysroot.join("one/a.so");
    let one_b = sysroot.join("one/b.so");
    let one_c = sysroot.join("one/c.so");
    let one_d = sysroot.join("one/d.so");
    let two_b = sysroot.join("two/b.so");

    ElfFixture::aarch64().write_to(&one_b);
    ElfFixture::aarch64().write_to(&one_c);
    ElfFixture::aarch64().write_to(&one_d);
    ElfFixture::aarch64().needed(&["c.so"]).write_to(&two_b);
    ElfFixture::aarch64()
        .runpaths(&["/two"])
        .needed(&["b.so", "d.so"])
        .write_to(&one_a);

    let app = sysroot.join("usr/bin/app");
    ElfFixture::aarch64()
        .rpaths(&["/one"])
        .needed(&["a.so"])
        .write_to(&app);

    let report = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze_with_diagnostics(&app)
        .unwrap();

    assert_eq!(
        report.tree.libraries["a.so"].realpath.as_deref(),
        Some(fs::canonicalize(&one_a).unwrap().as_path())
    );
    assert_eq!(
        report.tree.libraries["b.so"].realpath.as_deref(),
        Some(fs::canonicalize(&two_b).unwrap().as_path())
    );
    assert!(!report.tree.libraries["d.so"].found());
    assert_eq!(
        report.tree.libraries["c.so"].realpath.as_deref(),
        Some(fs::canonicalize(&one_c).unwrap().as_path())
    );
}

#[test]
fn loaded_soname_preempts_search_and_unused_children() {
    let tmp = TempDir::new("soname");
    let root = tmp.path();
    let app = root.join("app");
    let elf = ElfFixture::x86_64();
    elf.clone()
        .needed(&["/a/plugin.so", "/b/plugin.so", "/c/live.so"])
        .write_to(&app);
    elf.clone()
        .needed(&["$ORIGIN/libcodec.so"])
        .write_to(&root.join("a/plugin.so"));
    elf.clone()
        .soname("libcodec.so")
        .needed(&["$ORIGIN/helper.so"])
        .write_to(&root.join("a/libcodec.so"));
    elf.clone()
        .runpaths(&["/b"])
        .needed(&["libcodec.so"])
        .write_to(&root.join("b/plugin.so"));
    elf.clone()
        .runpaths(&["/unused"])
        .needed(&["libextra.so", "ghost.so"])
        .write_to(&root.join("b/libcodec.so"));
    elf.clone()
        .needed(&["/live/child.so"])
        .write_to(&root.join("c/live.so"));
    elf.clone()
        .runpaths(&["/live"])
        .needed(&["libcodec.so", "libextra.so"])
        .write_to(&root.join("live/child.so"));
    elf.write_to(&root.join("unused/libextra.so"));
    for present in [false, true] {
        if present {
            fs::rename(
                root.join("unused/libextra.so"),
                root.join("live/libextra.so"),
            )
            .unwrap();
        }
        let report = DependencyAnalyzer::new(root.into())
            .strict_sysroot(true)
            .analyze_with_diagnostics(&app)
            .unwrap();
        let libs = &report.tree.libraries;
        assert_eq!(
            libs["libcodec.so"].realpath,
            libs["/a/libcodec.so"].realpath
        );
        assert_eq!(libs["libcodec.so"].needed, ["/a/helper.so"]);
        assert!(
            report
                .edges
                .iter()
                .any(|edge| edge.from.as_deref() == Some("libcodec.so")
                    && edge.needed == "$ORIGIN/helper.so"
                    && edge.library_key == "/a/helper.so")
        );
        assert!(!libs.contains_key("ghost.so"));
        assert_eq!(libs["libextra.so"].found(), present);
        for parent in ["/b/plugin.so", "/live/child.so"] {
            assert!(
                report
                    .edges
                    .iter()
                    .any(|edge| edge.from.as_deref() == Some(parent)
                        && edge.needed == "libcodec.so"
                        && edge.library_key == "libcodec.so")
            );
        }
    }

    // A second explicit path is a distinct request even with the same SONAME.
    elf.clone()
        .soname("libcodec.so")
        .write_to(&root.join("b/libcodec.so"));
    elf.clone()
        .needed(&["$ORIGIN/libcodec.so"])
        .write_to(&root.join("b/plugin.so"));
    let report = DependencyAnalyzer::new(root.into())
        .strict_sysroot(true)
        .analyze_with_diagnostics(&app)
        .unwrap();
    let libs = &report.tree.libraries;
    for dir in ["a", "b"] {
        let key = format!("/{dir}/libcodec.so");
        assert_eq!(
            libs[&key].realpath,
            Some(fs::canonicalize(root.join(&key[1..])).unwrap())
        );
        assert!(
            report
                .edges
                .iter()
                .any(|edge| edge.needed == "$ORIGIN/libcodec.so" && edge.library_key == key)
        );
    }
    assert_eq!(
        libs["libcodec.so"].realpath,
        libs["/a/libcodec.so"].realpath
    );
}

#[cfg(unix)]
#[test]
fn symlink_loop_after_foreign_candidate_reports_the_loop() {
    let tmp = TempDir::new("loop_after_foreign");
    let root = tmp.path();
    let app = root.join("app");
    ElfFixture::x86_64()
        .runpaths(&["/early:/loop:/late"])
        .needed(&["x.so"])
        .write_to(&app);
    ElfFixture::aarch64().write_to(&root.join("early/x.so"));
    symlink_path("x.so", &root.join("loop/x.so"));
    ElfFixture::x86_64().write_to(&root.join("late/x.so"));
    let report = DependencyAnalyzer::new(root.into())
        .strict_sysroot(true)
        .analyze_with_diagnostics(app)
        .unwrap();
    assert!(!report.tree.libraries["x.so"].found());
    assert_eq!(
        report.tree.libraries["x.so"].path,
        fs::canonicalize(root).unwrap().join("loop/x.so")
    );
    assert_eq!(
        report.rejected_candidates["x.so"][1].target_path.as_deref(),
        Some("/loop/x.so")
    );
}

#[test]
fn abi_version_limits_depend_on_machine_and_osabi() {
    let tmp = TempDir::new("abi_versions");
    let root = tmp.path();
    let app = root.join("app");
    for (machine, osabi, max) in [
        (EM_X86_64, ELFOSABI_NONE, 0),
        (EM_X86_64, ELFOSABI_GNU, 3),
        (EM_AARCH64, ELFOSABI_GNU, 2),
        (EM_MIPS, ELFOSABI_NONE, 5),
        (EM_MIPS, ELFOSABI_GNU, 5),
    ] {
        let elf = ElfFixture {
            machine,
            ..ElfFixture::x86_64()
        };
        elf.clone()
            .needed(&["/ok.so", "/invalid.so"])
            .write_to(&app);
        let mut bytes = elf.osabi(osabi).build();
        bytes[goblin::elf::header::EI_ABIVERSION] = max;
        fs::write(root.join("ok.so"), &bytes).unwrap();
        bytes[goblin::elf::header::EI_ABIVERSION] = max + 1;
        fs::write(root.join("invalid.so"), &bytes).unwrap();
        let report = DependencyAnalyzer::new(root.into())
            .strict_sysroot(true)
            .analyze_with_diagnostics(&app)
            .unwrap();
        assert!(report.tree.libraries["/ok.so"].found(), "{machine}/{osabi}");
        assert!(
            !report.tree.libraries["/invalid.so"].found(),
            "{machine}/{osabi}"
        );
    }
}

#[test]
fn pie_dependency_does_not_contribute_children() {
    let tmp = TempDir::new("pie");
    let root = tmp.path();
    let app = root.join("app");
    let pie = ElfFixture {
        pie: true,
        ..ElfFixture::x86_64()
    };
    pie.clone().needed(&["/plugin.so"]).write_to(&app);
    pie.needed(&["child.so"]).write_to(&root.join("plugin.so"));
    let report = DependencyAnalyzer::new(root.into())
        .strict_sysroot(true)
        .analyze_with_diagnostics(app)
        .unwrap();
    assert!(!report.tree.libraries["/plugin.so"].found());
    assert!(!report.tree.libraries.contains_key("child.so"));
    assert_eq!(report.edges.len(), 1);
}

#[test]
fn foreign_headers_allow_fallback_but_malformed_objects_block_it() {
    let tmp = TempDir::new("fallback");
    let root = tmp.path();
    let app = root.join("app");
    let elf = ElfFixture::x86_64();
    elf.clone()
        .runpaths(&["/early:/late"])
        .needed(&["libcodec.so"])
        .write_to(&app);
    elf.write_to(&root.join("late/libcodec.so"));
    fs::create_dir(root.join("early")).unwrap();
    let foreign = ElfFixture::aarch64().build();
    let mut invalid_abi = elf.clone().osabi(ELFOSABI_GNU).build();
    invalid_abi[goblin::elf::header::EI_ABIVERSION] = 9;
    let mut bad_phentsize = elf.build();
    bad_phentsize[54..56].copy_from_slice(&1u16.to_le_bytes());
    let mut no_dynamic = elf.build();
    no_dynamic[64 + 56..64 + 60].fill(0); // Remove PT_DYNAMIC.
    for (bytes, fallback) in [
        (&foreign[..64], true),
        (&foreign[..63], false),
        (b"broken".as_slice(), false),
        (&bad_phentsize, false),
        (&invalid_abi, false),
        (&no_dynamic, false),
    ] {
        fs::write(root.join("early/libcodec.so"), bytes).unwrap();
        let report = DependencyAnalyzer::new(root.into())
            .strict_sysroot(true)
            .analyze_with_diagnostics(&app)
            .unwrap();
        assert_eq!(report.tree.libraries["libcodec.so"].found(), fallback);
        let reason = &report.rejected_candidates["libcodec.so"][0].reason;
        if fallback {
            assert!(matches!(reason, RejectionReason::IncompatibleElf { .. }));
        } else {
            assert_eq!(reason, &RejectionReason::InvalidElf);
        }
    }
}

#[test]
fn test_origin_dt_needed_from_distinct_parents_and_edges() {
    let tmp = TempDir::new("origin_dt_needed");
    let sysroot = tmp.path().join("sysroot");

    let one_a = sysroot.join("one/a.so");
    let two_b = sysroot.join("two/b.so");
    let one_local = sysroot.join("one/local.so");
    let two_local = sysroot.join("two/local.so");
    let libx = sysroot.join("usr/lib/libX.so");
    let liby = sysroot.join("usr/lib/libY.so");

    ElfFixture::aarch64().write_to(&libx);
    ElfFixture::aarch64().write_to(&liby);
    ElfFixture::aarch64()
        .needed(&["libX.so"])
        .write_to(&one_local);
    ElfFixture::aarch64()
        .needed(&["$ORIGIN/local.so"])
        .write_to(&one_a);
    ElfFixture::aarch64()
        .needed(&["$ORIGIN/local.so"])
        .write_to(&two_b);

    let app = sysroot.join("usr/bin/app");
    ElfFixture::aarch64()
        .needed(&["/one/a.so", "/two/b.so"])
        .write_to(&app);

    let tree_only = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze(&app)
        .unwrap();
    assert!(tree_only.libraries["/one/local.so"].found());
    assert!(!tree_only.libraries["/two/local.so"].found());

    let report = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze_with_diagnostics(&app)
        .unwrap();

    assert_eq!(
        report.tree.libraries["/one/local.so"].realpath.as_deref(),
        Some(fs::canonicalize(&one_local).unwrap().as_path())
    );
    assert!(!report.tree.libraries["/two/local.so"].found());
    assert!(report.tree.libraries["libX.so"].found());
    assert_eq!(
        report.tree.libraries["/one/a.so"].needed,
        vec!["/one/local.so"]
    );
    assert_eq!(
        report.tree.libraries["/two/b.so"].needed,
        vec!["/two/local.so"]
    );
    for dep in &report.tree.needed {
        assert!(report.tree.libraries.contains_key(dep));
    }
    for lib in report.tree.libraries.values() {
        for dep in &lib.needed {
            assert!(report.tree.libraries.contains_key(dep));
        }
    }

    let has_edge = |edges: &[DependencyEdge],
                    from: Option<&str>,
                    needed: &str,
                    library_key: &str| {
        edges.iter().any(|edge| {
            edge.from.as_deref() == from && edge.needed == needed && edge.library_key == library_key
        })
    };

    assert!(has_edge(&report.edges, None, "/one/a.so", "/one/a.so"));
    assert!(has_edge(&report.edges, None, "/two/b.so", "/two/b.so"));
    assert!(has_edge(
        &report.edges,
        Some("/one/a.so"),
        "$ORIGIN/local.so",
        "/one/local.so"
    ));
    assert!(has_edge(
        &report.edges,
        Some("/two/b.so"),
        "$ORIGIN/local.so",
        "/two/local.so"
    ));

    ElfFixture::aarch64()
        .needed(&["libY.so"])
        .write_to(&two_local);

    let both_report = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze_with_diagnostics(&app)
        .unwrap();
    assert_eq!(
        both_report.tree.libraries["/one/local.so"]
            .realpath
            .as_deref(),
        Some(fs::canonicalize(&one_local).unwrap().as_path())
    );
    assert_eq!(
        both_report.tree.libraries["/two/local.so"]
            .realpath
            .as_deref(),
        Some(fs::canonicalize(&two_local).unwrap().as_path())
    );
    assert_eq!(
        both_report.tree.libraries["libX.so"].realpath.as_deref(),
        Some(fs::canonicalize(&libx).unwrap().as_path())
    );
    assert_eq!(
        both_report.tree.libraries["libY.so"].realpath.as_deref(),
        Some(fs::canonicalize(&liby).unwrap().as_path())
    );
    assert!(has_edge(
        &both_report.edges,
        Some("/one/local.so"),
        "libX.so",
        "libX.so"
    ));
    assert!(has_edge(
        &both_report.edges,
        Some("/two/local.so"),
        "libY.so",
        "libY.so"
    ));

    #[cfg(unix)]
    {
        symlink_path("/one/a.so", &sysroot.join("one/alias_a.so"));
        let alias_app = sysroot.join("usr/bin/alias_app");
        ElfFixture::aarch64()
            .runpaths(&["/one"])
            .needed(&["/one/a.so", "alias_a.so"])
            .write_to(&alias_app);
        let alias_report = DependencyAnalyzer::new(sysroot.clone())
            .strict_sysroot(true)
            .analyze_with_diagnostics(&alias_app)
            .unwrap();
        assert_eq!(
            alias_report.tree.libraries["alias_a.so"].needed,
            vec!["/one/local.so"]
        );
        assert!(has_edge(
            &alias_report.edges,
            Some("alias_a.so"),
            "$ORIGIN/local.so",
            "/one/local.so"
        ));
        for lib in alias_report.tree.libraries.values() {
            for dep in &lib.needed {
                assert!(alias_report.tree.libraries.contains_key(dep));
            }
        }

        let shared_real = sysroot.join("real/shared.so");
        let dir_a_local = sysroot.join("dir_a/local.so");
        ElfFixture::aarch64()
            .needed(&["$ORIGIN/local.so"])
            .write_to(&shared_real);
        ElfFixture::aarch64().write_to(&dir_a_local);
        symlink_path("/real/shared.so", &sysroot.join("dir_a/shared.so"));
        symlink_path("/real/shared.so", &sysroot.join("dir_b/shared.so"));
        let shared_app = sysroot.join("usr/bin/shared_app");
        ElfFixture::aarch64()
            .needed(&["/dir_a/shared.so", "/dir_b/shared.so"])
            .write_to(&shared_app);
        let shared_report = DependencyAnalyzer::new(sysroot)
            .strict_sysroot(true)
            .analyze_with_diagnostics(&shared_app)
            .unwrap();
        assert_eq!(
            shared_report.tree.libraries["/dir_a/shared.so"].needed,
            vec!["/dir_a/local.so"]
        );
        assert_eq!(
            shared_report.tree.libraries["/dir_b/shared.so"].needed,
            vec!["/dir_a/local.so"]
        );
        assert!(shared_report.tree.libraries["/dir_a/local.so"].found());
        assert!(!shared_report.tree.libraries.contains_key("/dir_b/local.so"));
        assert!(has_edge(
            &shared_report.edges,
            Some("/dir_b/shared.so"),
            "$ORIGIN/local.so",
            "/dir_a/local.so"
        ));
    }
}

#[cfg(unix)]
#[test]
fn aliases_reuse_first_load_without_supplying_unreachable_libraries() {
    let tmp = TempDir::new("first_load");
    let root = tmp.path();
    let app = root.join("app");
    let first = "/one/shared.so";
    ElfFixture::aarch64()
        .needed(&["$ORIGIN/local.so"])
        .write_to(&root.join("one/shared.so"));
    ElfFixture::aarch64().write_to(&root.join("one/local.so"));
    // Only the second origin can supply x.so. Its local.so also closes a cycle.
    ElfFixture::aarch64()
        .runpaths(&["$ORIGIN"])
        .needed(&[first, "x.so"])
        .write_to(&root.join("two/local.so"));
    ElfFixture::aarch64().write_to(&root.join("two/x.so"));
    ElfFixture::aarch64()
        .needed(&["/three/c.so"])
        .write_to(&root.join("three/b.so"));
    ElfFixture::aarch64()
        .needed(&["x.so"])
        .write_to(&root.join("three/c.so"));
    symlink_path(first, &root.join("two/link.so"));
    fs::hard_link(root.join("one/shared.so"), root.join("two/hard.so")).unwrap();

    for alias in ["/two/link.so", "/two/hard.so"] {
        for (a, b, local, found) in [
            (first, alias, "/one/local.so", false),
            (alias, first, "/two/local.so", true),
        ] {
            ElfFixture::aarch64()
                .needed(&[a, b, "/three/b.so"])
                .write_to(&app);
            let report = DependencyAnalyzer::new(root.into())
                .strict_sysroot(true)
                .analyze_with_diagnostics(&app)
                .unwrap();
            let libs = &report.tree.libraries;
            assert_eq!(libs["x.so"].found(), found, "first load: {a}");
            for key in [a, b] {
                assert_eq!(libs[key].needed, [local]);
                assert!(
                    report
                        .edges
                        .iter()
                        .any(|edge| edge.from.as_deref() == Some(key)
                            && edge.needed == "$ORIGIN/local.so"
                            && edge.library_key == local)
                );
            }
            for edge in &report.edges {
                assert!(libs.contains_key(&edge.library_key));
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn test_symlinked_shared_library_uses_load_path_for_origin() {
    let tmp = TempDir::new("symlink_shlib_origin");
    let sysroot = tmp.path().join("sysroot");

    let two_a = sysroot.join("two/a.so");
    let one_b = sysroot.join("one/b.so");
    ElfFixture::aarch64()
        .runpaths(&["$ORIGIN"])
        .needed(&["b.so"])
        .write_to(&two_a);
    ElfFixture::aarch64().write_to(&one_b);
    symlink_path("/two/a.so", &sysroot.join("one/a.so"));

    let app = sysroot.join("usr/bin/app");
    ElfFixture::aarch64()
        .runpaths(&["/one"])
        .needed(&["a.so"])
        .write_to(&app);

    let report = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze_with_diagnostics(&app)
        .unwrap();
    assert_eq!(
        report.tree.libraries["a.so"].realpath.as_deref(),
        Some(fs::canonicalize(&two_a).unwrap().as_path())
    );
    assert_eq!(report.tree.libraries["a.so"].rpath, vec!["/one"]);
    assert_eq!(
        report.tree.libraries["b.so"].realpath.as_deref(),
        Some(fs::canonicalize(&one_b).unwrap().as_path())
    );

    let two_b = sysroot.join("two/b.so");
    ElfFixture::aarch64().write_to(&two_b);

    let report_with_both = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze_with_diagnostics(&app)
        .unwrap();
    assert_eq!(
        report_with_both.tree.libraries["b.so"].realpath.as_deref(),
        Some(fs::canonicalize(&one_b).unwrap().as_path())
    );
}

#[test]
fn test_use_ld_so_conf_false_skips_target_loader_configs() {
    let tmp = TempDir::new("use_ld_so_conf");
    let glibc_sysroot = tmp.path().join("glibc_sysroot");

    write_text(&glibc_sysroot.join("etc/ld.so.conf"), "/opt/conf_only\n");
    let libconf = glibc_sysroot.join("opt/conf_only/libconf.so");
    let libdefault = glibc_sysroot.join("usr/lib/aarch64-linux-gnu/libdefault.so");
    let libextra = glibc_sysroot.join("opt/extra/libextra.so");
    ElfFixture::aarch64().write_to(&libconf);
    ElfFixture::aarch64().write_to(&libdefault);
    ElfFixture::aarch64().write_to(&libextra);

    let app = glibc_sysroot.join("usr/bin/app");
    ElfFixture::aarch64()
        .needed(&["libconf.so", "libdefault.so", "libextra.so"])
        .write_to(&app);

    let with_conf = DependencyAnalyzer::new(glibc_sysroot.clone())
        .strict_sysroot(true)
        .add_library_path(PathBuf::from("/opt/extra"))
        .analyze(&app)
        .unwrap();
    assert_eq!(
        with_conf.libraries["libconf.so"].realpath.as_deref(),
        Some(fs::canonicalize(&libconf).unwrap().as_path())
    );
    assert_eq!(
        with_conf.libraries["libdefault.so"].realpath.as_deref(),
        Some(fs::canonicalize(&libdefault).unwrap().as_path())
    );
    assert_eq!(
        with_conf.libraries["libextra.so"].realpath.as_deref(),
        Some(fs::canonicalize(&libextra).unwrap().as_path())
    );

    let without_conf = DependencyAnalyzer::new(glibc_sysroot)
        .strict_sysroot(true)
        .use_ld_so_conf(false)
        .add_library_path(PathBuf::from("/opt/extra"))
        .analyze(&app)
        .unwrap();
    assert!(!without_conf.libraries["libconf.so"].found());
    assert_eq!(
        without_conf.libraries["libdefault.so"].realpath.as_deref(),
        Some(fs::canonicalize(&libdefault).unwrap().as_path())
    );
    assert_eq!(
        without_conf.libraries["libextra.so"].realpath.as_deref(),
        Some(fs::canonicalize(&libextra).unwrap().as_path())
    );

    let musl_sysroot = tmp.path().join("musl_sysroot");
    write_text(
        &musl_sysroot.join("etc/ld-musl-aarch64.path"),
        "/opt/musl_conf\n",
    );
    let libmconf = musl_sysroot.join("opt/musl_conf/libmconf.so");
    let libmdefault = musl_sysroot.join("usr/lib/libmdefault.so");
    let libmextra = musl_sysroot.join("opt/musl_extra/libmextra.so");
    ElfFixture::aarch64().write_to(&libmconf);
    ElfFixture::aarch64().write_to(&libmdefault);
    ElfFixture::aarch64().write_to(&libmextra);
    ElfFixture::aarch64().write_to(&musl_sysroot.join("lib/ld-musl-aarch64.so.1"));

    let musl_app = musl_sysroot.join("usr/bin/app");
    ElfFixture::aarch64()
        .interpreter("/lib/ld-musl-aarch64.so.1")
        .needed(&["libmconf.so", "libmdefault.so", "libmextra.so"])
        .write_to(&musl_app);

    let musl_without_conf = DependencyAnalyzer::new(musl_sysroot)
        .strict_sysroot(true)
        .use_ld_so_conf(false)
        .add_library_path(PathBuf::from("/opt/musl_extra"))
        .analyze(&musl_app)
        .unwrap();
    assert!(!musl_without_conf.libraries["libmconf.so"].found());
    assert_eq!(
        musl_without_conf.libraries["libmdefault.so"]
            .realpath
            .as_deref(),
        Some(fs::canonicalize(&libmdefault).unwrap().as_path())
    );
    assert_eq!(
        musl_without_conf.libraries["libmextra.so"]
            .realpath
            .as_deref(),
        Some(fs::canonicalize(&libmextra).unwrap().as_path())
    );
}

#[test]
fn test_arm_float_abi_isolation_and_compatibility() {
    let tmp = TempDir::new("arm_float_abi");
    let sysroot = tmp.path().join("sysroot");

    let hf_good = sysroot.join("usr/lib/arm-linux-gnueabihf/libhf.so");
    let sf_only = sysroot.join("usr/lib/arm-linux-gnueabi/libsf_only.so");
    let sf_in_lib = sysroot.join("lib/libmismatch_sf.so");
    ElfFixture::arm(EF_ARM_ABI_FLOAT_HARD).write_to(&hf_good);
    ElfFixture::arm(EF_ARM_ABI_FLOAT_SOFT).write_to(&sf_only);
    ElfFixture::arm(EF_ARM_ABI_FLOAT_SOFT).write_to(&sf_in_lib);

    let sf_good = sysroot.join("usr/lib/arm-linux-gnueabi/libsf.so");
    let hf_only = sysroot.join("usr/lib/arm-linux-gnueabihf/libhf_only.so");
    let hf_in_lib = sysroot.join("lib/libmismatch_hf.so");
    ElfFixture::arm(EF_ARM_ABI_FLOAT_SOFT).write_to(&sf_good);
    ElfFixture::arm(EF_ARM_ABI_FLOAT_HARD).write_to(&hf_only);
    ElfFixture::arm(EF_ARM_ABI_FLOAT_HARD).write_to(&hf_in_lib);

    let app_hf = sysroot.join("usr/bin/app_hf");
    ElfFixture::arm(EF_ARM_ABI_FLOAT_HARD)
        .needed(&["libhf.so", "libsf_only.so", "libmismatch_sf.so"])
        .write_to(&app_hf);

    let hf_report = DependencyAnalyzer::new(sysroot.clone())
        .strict_sysroot(true)
        .analyze_with_diagnostics(&app_hf)
        .unwrap();
    assert_eq!(
        hf_report.tree.libraries["libhf.so"].realpath.as_deref(),
        Some(fs::canonicalize(&hf_good).unwrap().as_path())
    );
    assert!(!hf_report.tree.libraries["libsf_only.so"].found());
    assert!(!hf_report.rejected_candidates.contains_key("libsf_only.so"));
    assert!(!hf_report.tree.libraries["libmismatch_sf.so"].found());
    assert!(matches!(
        hf_report.rejected_candidates["libmismatch_sf.so"][0].reason,
        RejectionReason::IncompatibleElf {
            expected_machine: EM_ARM,
            found_machine: EM_ARM,
            expected_flags: EF_ARM_ABI_FLOAT_HARD,
            found_flags: EF_ARM_ABI_FLOAT_SOFT,
            ..
        }
    ));

    let app_sf = sysroot.join("usr/bin/app_sf");
    ElfFixture::arm(EF_ARM_ABI_FLOAT_SOFT)
        .needed(&["libsf.so", "libhf_only.so", "libmismatch_hf.so"])
        .write_to(&app_sf);

    let sf_report = DependencyAnalyzer::new(sysroot)
        .strict_sysroot(true)
        .analyze_with_diagnostics(&app_sf)
        .unwrap();
    assert_eq!(
        sf_report.tree.libraries["libsf.so"].realpath.as_deref(),
        Some(fs::canonicalize(&sf_good).unwrap().as_path())
    );
    assert!(!sf_report.tree.libraries["libhf_only.so"].found());
    assert!(!sf_report.rejected_candidates.contains_key("libhf_only.so"));
    assert!(!sf_report.tree.libraries["libmismatch_hf.so"].found());
    assert!(matches!(
        sf_report.rejected_candidates["libmismatch_hf.so"][0].reason,
        RejectionReason::IncompatibleElf {
            expected_machine: EM_ARM,
            found_machine: EM_ARM,
            expected_flags: EF_ARM_ABI_FLOAT_SOFT,
            found_flags: EF_ARM_ABI_FLOAT_HARD,
            ..
        }
    ));
}
