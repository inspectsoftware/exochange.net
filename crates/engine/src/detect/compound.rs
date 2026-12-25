use crate::bytes::{has_at, u16_at, u32_at};

const MAGIC: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";
const SECTOR_SHIFT: usize = 0x1e;
const FIRST_DIRECTORY_SECTOR: usize = 0x30;
const ROOT_CLASS: usize = 0x50;
const INSTALLER_CLASS_TAIL: &[u8] = b"\x10\x0c\0\0\0\0\0\xc0\0\0\0\0\0\0\x46";
const INSTALLER_CLASS_HEADS: [u8; 3] = [0x82, 0x84, 0x86];

pub fn is_installer(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
        && root_class(bytes).is_some_and(|class| {
            class
                .first()
                .is_some_and(|head| INSTALLER_CLASS_HEADS.contains(head))
                && has_at(class, 1, INSTALLER_CLASS_TAIL)
        })
}

fn root_class(bytes: &[u8]) -> Option<&[u8]> {
    let sector_size = 1usize.checked_shl(u32::from(u16_at(bytes, SECTOR_SHIFT)?))?;
    let sector = usize::try_from(u32_at(bytes, FIRST_DIRECTORY_SECTOR)?).ok()?;
    let start = sector
        .checked_add(1)?
        .checked_mul(sector_size)?
        .checked_add(ROOT_CLASS)?;
    bytes.get(start..)
}
