pub fn machine(value: Option<i32>) -> String {
    let name = match value.unwrap_or_default() {
        0x014c => "x86",
        0x8664 => "x64",
        0xaa64 => "ARM64",
        0xa641 => "ARM64EC",
        0xa64e => "ARM64X",
        0x01c0 => "ARM",
        0x01c2 => "ARM Thumb",
        0x01c4 => "ARM Thumb-2",
        0x0200 => "Itanium",
        0x0ebc => "EFI byte code",
        0x5032 => "RISC-V 32-bit",
        0x5064 => "RISC-V 64-bit",
        0x6232 => "LoongArch 32-bit",
        0x6264 => "LoongArch 64-bit",
        other => return format!("Unknown (0x{other:04x})"),
    };
    name.to_owned()
}

pub fn subsystem(value: Option<i32>) -> String {
    let name = match value.unwrap_or_default() {
        1 => "Native",
        2 => "Windows GUI",
        3 => "Windows console",
        5 => "OS/2 console",
        7 => "POSIX console",
        8 => "Windows 9x driver",
        9 => "Windows CE GUI",
        10 => "EFI application",
        11 => "EFI boot service driver",
        12 => "EFI runtime driver",
        13 => "EFI ROM image",
        14 => "Xbox",
        16 => "Windows boot application",
        other => return format!("Unknown ({other})"),
    };
    name.to_owned()
}

pub fn resource_kind(value: Option<i32>) -> String {
    let name = match value.unwrap_or_default() {
        1 => "CURSOR",
        2 => "BITMAP",
        3 => "ICON",
        4 => "MENU",
        5 => "DIALOG",
        6 => "STRING",
        7 => "FONTDIR",
        8 => "FONT",
        9 => "ACCELERATOR",
        10 => "RCDATA",
        11 => "MESSAGETABLE",
        12 => "GROUP_CURSOR",
        14 => "GROUP_ICON",
        16 => "VERSION",
        17 => "DLGINCLUDE",
        19 => "PLUGPLAY",
        20 => "VXD",
        21 => "ANICURSOR",
        22 => "ANIICON",
        23 => "HTML",
        24 => "MANIFEST",
        other => return format!("#{other}"),
    };
    name.to_owned()
}
