use crate::bytes::{has_at, u16_at, u32_at};
use report::Format;

const PE_HEADER_POINTER: usize = 0x3c;
const CHARACTERISTICS: usize = 22;
const SUBSYSTEM: usize = 92;
const DLL_CHARACTERISTICS: usize = 94;
const IS_DLL: u16 = 0x2000;
const IS_WDM_DRIVER: u16 = 0x2000;
const NATIVE: u16 = 1;
const JAVA_CLASS_VERSIONS_START: u32 = 45;

pub fn format(bytes: &[u8]) -> Option<Format> {
    if has_at(bytes, 0, b"MZ") {
        return windows(bytes);
    }
    if has_at(bytes, 0, b"\x7fELF") {
        return Some(Format::Elf);
    }
    if has_at(bytes, 0, b"\x4c\0\0\0\x01\x14\x02\0") {
        return Some(Format::Shortcut);
    }
    is_mach_o(bytes).then_some(Format::MachO)
}

fn windows(bytes: &[u8]) -> Option<Format> {
    let header = usize::try_from(u32_at(bytes, PE_HEADER_POINTER)?).ok()?;
    if header >= bytes.len() {
        return Some(Format::Exe);
    }
    if !has_at(bytes, header, b"PE\0\0") {
        return None;
    }
    let field = |offset: usize| {
        header
            .checked_add(offset)
            .and_then(|start| u16_at(bytes, start))
            .unwrap_or_default()
    };
    if field(SUBSYSTEM) == NATIVE || field(DLL_CHARACTERISTICS) & IS_WDM_DRIVER != 0 {
        Some(Format::Driver)
    } else if field(CHARACTERISTICS) & IS_DLL != 0 {
        Some(Format::Dll)
    } else {
        Some(Format::Exe)
    }
}

fn is_mach_o(bytes: &[u8]) -> bool {
    let Some(magic) = bytes.first_chunk::<4>().map(|m| u32::from_be_bytes(*m)) else {
        return false;
    };
    match magic {
        0xfeed_face | 0xfeed_facf | 0xcefa_edfe | 0xcffa_edfe => true,
        0xcafe_babe => u32_at(bytes, 4)
            .map(u32::swap_bytes)
            .is_some_and(|count| (1..JAVA_CLASS_VERSIONS_START).contains(&count)),
        _ => false,
    }
}
