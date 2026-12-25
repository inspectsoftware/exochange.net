use super::der;

const HEADER: usize = 0x80;
const OPTIONAL: usize = HEADER + 24;
const DIRECTORIES: usize = OPTIONAL + 112;
const SECTION_TABLE: usize = DIRECTORIES + 16 * 8;
const HEADERS_SIZE: usize = 0x400;
const FILE_ALIGNMENT: usize = 0x200;
const PAGE: usize = 0x1000;
const BY_ORDINAL: u64 = 1 << 63;

pub const CODE: u32 = 0x6000_0020;
pub const DATA: u32 = 0xc000_0040;
pub const DLL: u16 = 0x2000;

pub enum Function {
    Name(&'static str),
    Ordinal(u16),
}

pub struct Builder {
    pub characteristics: u16,
    pub subsystem: u16,
    pub built_at: u32,
    pub pdb_path: Option<&'static str>,
    pub sections: Vec<(&'static str, Vec<u8>, u32)>,
    pub imports: Vec<(&'static str, Vec<Function>)>,
    pub export_slots: Vec<Option<&'static str>>,
    pub resource_address: Option<u32>,
}

impl Default for Builder {
    fn default() -> Self {
        Self {
            characteristics: 0x0022,
            subsystem: 3,
            built_at: 1_700_000_000,
            pdb_path: None,
            sections: vec![(".text", vec![0x90; 0x300], CODE)],
            imports: Vec::new(),
            export_slots: Vec::new(),
            resource_address: None,
        }
    }
}

impl Builder {
    pub fn section(mut self, name: &'static str, content: Vec<u8>, characteristics: u32) -> Self {
        self.sections.push((name, content, characteristics));
        self
    }

    pub fn import(mut self, library: &'static str, functions: &[&'static str]) -> Self {
        let functions = functions.iter().copied().map(Function::Name).collect();
        self.imports.push((library, functions));
        self
    }

    pub fn import_ordinals(mut self, library: &'static str, ordinals: &[u16]) -> Self {
        let functions = ordinals.iter().copied().map(Function::Ordinal).collect();
        self.imports.push((library, functions));
        self
    }

    pub fn build(self) -> Vec<u8> {
        let mut sections = self.sections;
        let mut directories = [(0usize, 0usize); 16];
        if !self.imports.is_empty() {
            let address = PAGE * (sections.len() + 1);
            let table = import_table(&self.imports, address);
            directories[1] = (address, table.len());
            sections.push((".idata", table, DATA));
        }
        if !self.export_slots.is_empty() {
            let address = PAGE * (sections.len() + 1);
            let table = export_table(&self.export_slots, address);
            directories[0] = (address, table.len());
            sections.push((".edata", table, DATA));
        }
        if let Some(content) = self.resource_address {
            let address = PAGE * (sections.len() + 1);
            let tree = resource_tree(content);
            directories[2] = (address, tree.len());
            sections.push((".rsrc", tree, DATA));
        }
        if let Some(path) = self.pdb_path {
            let address = PAGE * (sections.len() + 1);
            sections.push((".debug", debug_directory(path, address), DATA));
            directories[6] = (address, 28);
        }

        let mut file = vec![0u8; HEADERS_SIZE];
        put(&mut file, 0, b"MZ");
        put(&mut file, 0x3c, &(HEADER as u32).to_le_bytes());
        put(&mut file, HEADER, b"PE\0\0");
        put(&mut file, HEADER + 4, &0x8664u16.to_le_bytes());
        put(
            &mut file,
            HEADER + 6,
            &(sections.len() as u16).to_le_bytes(),
        );
        put(&mut file, HEADER + 8, &self.built_at.to_le_bytes());
        put(&mut file, HEADER + 20, &240u16.to_le_bytes());
        put(&mut file, HEADER + 22, &self.characteristics.to_le_bytes());
        put(&mut file, OPTIONAL, &0x20bu16.to_le_bytes());
        put(&mut file, OPTIONAL + 16, &(PAGE as u32).to_le_bytes());
        put(&mut file, OPTIONAL + 24, &0x1_4000_0000u64.to_le_bytes());
        put(&mut file, OPTIONAL + 32, &(PAGE as u32).to_le_bytes());
        put(
            &mut file,
            OPTIONAL + 36,
            &(FILE_ALIGNMENT as u32).to_le_bytes(),
        );
        put(
            &mut file,
            OPTIONAL + 60,
            &(HEADERS_SIZE as u32).to_le_bytes(),
        );
        put(&mut file, OPTIONAL + 68, &self.subsystem.to_le_bytes());
        put(&mut file, OPTIONAL + 108, &16u32.to_le_bytes());
        for (index, (address, size)) in directories.into_iter().enumerate() {
            put(
                &mut file,
                DIRECTORIES + index * 8,
                &(address as u32).to_le_bytes(),
            );
            put(
                &mut file,
                DIRECTORIES + index * 8 + 4,
                &(size as u32).to_le_bytes(),
            );
        }
        for (index, (name, content, characteristics)) in sections.iter().enumerate() {
            let entry = SECTION_TABLE + index * 40;
            let raw_size = content.len().next_multiple_of(FILE_ALIGNMENT);
            let raw_offset = file.len();
            put(&mut file, entry, name.as_bytes());
            put(&mut file, entry + 8, &(content.len() as u32).to_le_bytes());
            put(
                &mut file,
                entry + 12,
                &((PAGE * (index + 1)) as u32).to_le_bytes(),
            );
            put(&mut file, entry + 16, &(raw_size as u32).to_le_bytes());
            put(&mut file, entry + 20, &(raw_offset as u32).to_le_bytes());
            put(&mut file, entry + 36, &characteristics.to_le_bytes());
            file.extend(content);
            file.resize(raw_offset + raw_size, 0);
        }
        file
    }
}

pub fn sign(file: Vec<u8>, digest: &[u8; 32]) -> Vec<u8> {
    attach(file, &der::authenticode(digest, &[]))
}

pub fn sign_with_stamps(file: Vec<u8>, digest: &[u8; 32], stamps: &[Vec<u8>]) -> Vec<u8> {
    attach(file, &der::authenticode(digest, stamps))
}

fn attach(mut file: Vec<u8>, signature: &[u8]) -> Vec<u8> {
    let size = (signature.len() + 8).next_multiple_of(8);
    let start = file.len();
    put(&mut file, DIRECTORIES + 32, &(start as u32).to_le_bytes());
    put(&mut file, DIRECTORIES + 36, &(size as u32).to_le_bytes());
    file.extend(((signature.len() + 8) as u32).to_le_bytes());
    file.extend(0x0200u16.to_le_bytes());
    file.extend(0x0002u16.to_le_bytes());
    file.extend(signature);
    file.resize(start + size, 0);
    file
}

fn put(file: &mut [u8], offset: usize, bytes: &[u8]) {
    file[offset..offset + bytes.len()].copy_from_slice(bytes);
}

fn import_table(imports: &[(&str, Vec<Function>)], address: usize) -> Vec<u8> {
    let mut table = vec![0u8; (imports.len() + 1) * 20];
    for (index, (library, functions)) in imports.iter().enumerate() {
        let thunks: Vec<u64> = functions
            .iter()
            .map(|function| match function {
                Function::Ordinal(ordinal) => BY_ORDINAL | u64::from(*ordinal),
                Function::Name(name) => {
                    let hint = (address + table.len()) as u64;
                    table.extend([0, 0]);
                    table.extend(name.bytes().chain([0]));
                    hint
                }
            })
            .chain([0])
            .collect();
        let lookup = (address + table.len()) as u32;
        table.extend(thunks.iter().flat_map(|thunk| thunk.to_le_bytes()));
        let name = (address + table.len()) as u32;
        table.extend(library.bytes().chain([0]));
        put(&mut table, index * 20, &lookup.to_le_bytes());
        put(&mut table, index * 20 + 12, &name.to_le_bytes());
        put(&mut table, index * 20 + 16, &lookup.to_le_bytes());
    }
    table
}

fn export_table(slots: &[Option<&str>], address: usize) -> Vec<u8> {
    const HEADER: usize = 40;
    let named: Vec<_> = slots
        .iter()
        .enumerate()
        .filter_map(|(slot, name)| Some((slot, (*name)?)))
        .collect();
    let functions = HEADER;
    let names = functions + slots.len() * 4;
    let ordinals = names + named.len() * 4;
    let mut table = vec![0u8; ordinals + named.len() * 2];
    put(&mut table, 16, &1u32.to_le_bytes());
    for (at, value) in [
        (20, slots.len()),
        (24, named.len()),
        (28, address + functions),
        (32, address + names),
        (36, address + ordinals),
    ] {
        put(&mut table, at, &(value as u32).to_le_bytes());
    }
    for (index, (slot, name)) in named.into_iter().enumerate() {
        let text = (address + table.len()) as u32;
        table.extend(name.bytes().chain([0]));
        let entry = (PAGE + slot) as u32;
        put(&mut table, functions + slot * 4, &entry.to_le_bytes());
        put(&mut table, names + index * 4, &text.to_le_bytes());
        put(
            &mut table,
            ordinals + index * 2,
            &(slot as u16).to_le_bytes(),
        );
    }
    table
}

fn resource_tree(content: u32) -> Vec<u8> {
    const DIRECTORY: usize = 24;
    const IS_DIRECTORY: u32 = 1 << 31;
    const ICON: u32 = 3;
    let mut tree = vec![0u8; DIRECTORY * 3 + 16];
    for (level, id) in [ICON, 1, 1033].into_iter().enumerate() {
        let start = level * DIRECTORY;
        let next = ((level + 1) * DIRECTORY) as u32;
        let is_last = level == 2;
        put(&mut tree, start + 14, &1u16.to_le_bytes());
        put(&mut tree, start + 16, &id.to_le_bytes());
        let target = if is_last { next } else { next | IS_DIRECTORY };
        put(&mut tree, start + 20, &target.to_le_bytes());
    }
    put(&mut tree, DIRECTORY * 3, &content.to_le_bytes());
    put(&mut tree, DIRECTORY * 3 + 4, &64u32.to_le_bytes());
    tree
}

fn debug_directory(path: &str, address: usize) -> Vec<u8> {
    let mut directory = vec![0u8; 28];
    put(&mut directory, 12, &2u32.to_le_bytes());
    put(&mut directory, 20, &((address + 28) as u32).to_le_bytes());
    directory.extend(b"RSDS");
    directory.extend([7u8; 20]);
    directory.extend(path.bytes().chain([0]));
    let size = (directory.len() - 28) as u32;
    put(&mut directory, 16, &size.to_le_bytes());
    directory
}
