use goblin::{
    Object,
    elf::{
        Elf,
        header::{
            EI_ABIVERSION, EI_OSABI, ELFOSABI_GNU, ELFOSABI_NONE, EM_386, EM_AARCH64, EM_ARM,
            EM_MIPS, EM_PPC, EM_PPC64, EM_RISCV, EM_S390, EM_SPARC, EM_SPARC32PLUS, EM_SPARCV9,
            EM_X86_64, Header,
        },
    },
};

use crate::{BinaryFormat, InspectDylib};

const EM_LOONGARCH: u16 = 258;
const EF_ARM_ABI_FLOAT_SOFT: u32 = 0x200;
const EF_ARM_ABI_FLOAT_HARD: u32 = 0x400;

pub(crate) fn valid_abi_version(header: &Header) -> bool {
    // glibc's libc-abis assigns UNIQUE and ABSOLUTE on all targets, plus
    // IFUNC on selected targets. MIPS has its own list for both OSABIs.
    let max = match (header.e_ident[EI_OSABI], header.e_machine) {
        (ELFOSABI_NONE | ELFOSABI_GNU, EM_MIPS) => 5,
        (ELFOSABI_NONE, _) => 0,
        (
            ELFOSABI_GNU,
            EM_386 | EM_X86_64 | EM_PPC | EM_PPC64 | EM_RISCV | EM_SPARC | EM_SPARC32PLUS
            | EM_SPARCV9,
        ) => 3,
        (ELFOSABI_GNU, _) => 2,
        _ => return true,
    };
    header.e_ident[EI_ABIVERSION] <= max
}

fn arm_is_hard_float(elf: &Elf<'_>) -> bool {
    (elf.header.e_flags & EF_ARM_ABI_FLOAT_HARD) != 0
        || elf
            .interpreter
            .is_some_and(|interp| interp.contains("armhf"))
}

pub(crate) fn elf_is_compatible(expected: &Elf<'_>, candidate: &Elf<'_>) -> bool {
    if expected.is_64 != candidate.is_64 {
        return false;
    }
    if expected.little_endian != candidate.little_endian {
        return false;
    }
    if expected.header.e_machine != candidate.header.e_machine {
        return false;
    }
    if expected.header.e_machine == EM_ARM {
        let expected_hard = arm_is_hard_float(expected);
        let candidate_hard = arm_is_hard_float(candidate);
        let expected_soft = (expected.header.e_flags & EF_ARM_ABI_FLOAT_SOFT) != 0;
        let candidate_soft = (candidate.header.e_flags & EF_ARM_ABI_FLOAT_SOFT) != 0;
        if expected_hard != candidate_hard
            || (expected_hard && candidate_soft)
            || (expected_soft && candidate_hard)
        {
            return false;
        }
    }
    let compatible_osabis = &[ELFOSABI_NONE, ELFOSABI_GNU];
    let osabi1 = expected.header.e_ident[EI_OSABI];
    let osabi2 = candidate.header.e_ident[EI_OSABI];
    osabi1 == osabi2 || (compatible_osabis.contains(&osabi1) && compatible_osabis.contains(&osabi2))
}

pub(crate) fn elf_default_search_dirs(elf: &Elf<'_>) -> Vec<String> {
    let mut dirs = Vec::new();
    let push_multiarch = |out: &mut Vec<String>, tuple: &str| {
        out.push(format!("/lib/{tuple}"));
        out.push(format!("/usr/lib/{tuple}"));
    };
    let push_64_defaults = |out: &mut Vec<String>| {
        out.push("/lib64".to_string());
        out.push("/usr/lib64".to_string());
        out.push("/lib".to_string());
        out.push("/usr/lib".to_string());
    };
    let push_32_defaults = |out: &mut Vec<String>| {
        out.push("/lib".to_string());
        out.push("/usr/lib".to_string());
    };

    match elf.header.e_machine {
        EM_AARCH64 => {
            let tuple = if elf.little_endian {
                "aarch64-linux-gnu"
            } else {
                "aarch64_be-linux-gnu"
            };
            push_multiarch(&mut dirs, tuple);
            push_64_defaults(&mut dirs);
        }
        EM_X86_64 => {
            if elf.is_64 {
                push_multiarch(&mut dirs, "x86_64-linux-gnu");
                push_64_defaults(&mut dirs);
            } else {
                push_multiarch(&mut dirs, "x86_64-linux-gnux32");
                dirs.push("/libx32".to_string());
                dirs.push("/usr/libx32".to_string());
                push_32_defaults(&mut dirs);
            }
        }
        EM_386 => {
            push_multiarch(&mut dirs, "i386-linux-gnu");
            push_32_defaults(&mut dirs);
        }
        EM_ARM => {
            if arm_is_hard_float(elf) {
                push_multiarch(&mut dirs, "arm-linux-gnueabihf");
            } else {
                push_multiarch(&mut dirs, "arm-linux-gnueabi");
            }
            push_32_defaults(&mut dirs);
        }
        EM_RISCV => {
            if elf.is_64 {
                push_multiarch(&mut dirs, "riscv64-linux-gnu");
                push_64_defaults(&mut dirs);
            } else {
                push_multiarch(&mut dirs, "riscv32-linux-gnu");
                push_32_defaults(&mut dirs);
            }
        }
        EM_PPC64 => {
            let tuple = if elf.little_endian {
                "powerpc64le-linux-gnu"
            } else {
                "powerpc64-linux-gnu"
            };
            push_multiarch(&mut dirs, tuple);
            push_64_defaults(&mut dirs);
        }
        EM_PPC => {
            push_multiarch(&mut dirs, "powerpc-linux-gnu");
            push_32_defaults(&mut dirs);
        }
        EM_S390 => {
            if elf.is_64 {
                push_multiarch(&mut dirs, "s390x-linux-gnu");
                push_64_defaults(&mut dirs);
            } else {
                push_32_defaults(&mut dirs);
            }
        }
        EM_LOONGARCH => {
            if elf.is_64 {
                push_multiarch(&mut dirs, "loongarch64-linux-gnu");
                push_64_defaults(&mut dirs);
            } else {
                push_32_defaults(&mut dirs);
            }
        }
        EM_MIPS => {
            if elf.is_64 {
                let tuple = if elf.little_endian {
                    "mips64el-linux-gnuabi64"
                } else {
                    "mips64-linux-gnuabi64"
                };
                push_multiarch(&mut dirs, tuple);
                push_64_defaults(&mut dirs);
            } else {
                let tuple = if elf.little_endian {
                    "mipsel-linux-gnu"
                } else {
                    "mips-linux-gnu"
                };
                push_multiarch(&mut dirs, tuple);
                push_32_defaults(&mut dirs);
            }
        }
        _ => {
            if elf.is_64 {
                push_64_defaults(&mut dirs);
            } else {
                push_32_defaults(&mut dirs);
            }
        }
    }

    dirs
}

pub(crate) fn elf_musl_arch<'a>(elf: &'a Elf<'a>) -> Option<&'a str> {
    let interp = elf.interpreter?;
    let basename = interp.rsplit('/').next()?;
    basename
        .strip_prefix("ld-musl-")?
        .strip_suffix(".so.1")
        .filter(|arch| !arch.is_empty())
}

pub(crate) fn expand_elf_search_entry(entry: &str, origin: Option<&str>) -> Option<String> {
    if entry.is_empty() {
        return None;
    }

    let bytes = entry.as_bytes();
    let mut out = String::with_capacity(entry.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'$' {
            let rest = &entry[i + 1..];
            if let Some(after_brace) = rest.strip_prefix('{') {
                let close = after_brace.find('}')?;
                let token = &after_brace[..close];
                if token == "ORIGIN" {
                    let origin = origin?;
                    let next_idx = i + 2 + close + 1;
                    if origin == "/" && bytes.get(next_idx) == Some(&b'/') {
                        i = next_idx;
                    } else {
                        out.push_str(origin);
                        i = next_idx;
                    }
                } else {
                    return None;
                }
            } else if let Some(&next) = bytes.get(i + 1)
                && (next.is_ascii_alphanumeric() || next == b'_')
            {
                let mut end = i + 1;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                let token = &entry[i + 1..end];
                if token == "ORIGIN" {
                    let origin = origin?;
                    if origin == "/" && bytes.get(end) == Some(&b'/') {
                        i = end;
                    } else {
                        out.push_str(origin);
                        i = end;
                    }
                } else {
                    return None;
                }
            } else {
                out.push('$');
                i += 1;
            }
        } else {
            let ch = entry[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    if out.is_empty() || !out.starts_with('/') {
        return None;
    }
    Some(out)
}

impl InspectDylib for Elf<'_> {
    fn rpaths(&self) -> &[&str] {
        if !self.runpaths.is_empty() {
            &self.runpaths
        } else {
            &self.rpaths
        }
    }

    fn libraries(&self) -> Vec<&str> {
        self.libraries.clone()
    }

    fn interpreter(&self) -> Option<&str> {
        self.interpreter
    }

    fn compatible(&self, other: &Object) -> bool {
        match other {
            Object::Elf(other) => elf_is_compatible(self, other),
            _ => false,
        }
    }

    fn format(&self) -> BinaryFormat {
        BinaryFormat::Elf
    }
}
