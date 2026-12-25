use std::collections::VecDeque;
use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};

pub struct Target {
    pub path: PathBuf,
    pub is_named: bool,
}

pub struct Walk {
    files: VecDeque<PathBuf>,
    folders: VecDeque<Folder>,
}

struct Folder {
    waiting: Vec<PathBuf>,
}

impl Walk {
    pub fn over(files: &[PathBuf], folders: &[PathBuf]) -> Self {
        Self {
            files: files.iter().cloned().collect(),
            folders: folders
                .iter()
                .map(|folder| Folder {
                    waiting: entries(folder),
                })
                .collect(),
        }
    }
}

impl Iterator for Walk {
    type Item = Target;

    fn next(&mut self) -> Option<Target> {
        if let Some(path) = self.files.pop_front() {
            return Some(Target {
                path,
                is_named: true,
            });
        }
        while let Some(mut folder) = self.folders.pop_front() {
            if let Some(path) = folder.next_file() {
                self.folders.push_back(folder);
                return Some(Target {
                    path,
                    is_named: false,
                });
            }
        }
        None
    }
}

impl Folder {
    fn next_file(&mut self) -> Option<PathBuf> {
        while let Some(path) = self.waiting.pop() {
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.is_dir() {
                self.waiting.extend(entries(&path));
            } else if metadata.is_file() && is_on_this_disk(&metadata) {
                return Some(path);
            }
        }
        None
    }
}

fn entries(folder: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(folder)
        .into_iter()
        .flatten()
        .filter_map(|entry| Some(entry.ok()?.path()))
        .collect();
    paths.sort_unstable_by(|a, b| b.cmp(a));
    paths
}

#[cfg(windows)]
fn is_on_this_disk(metadata: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const OFFLINE: u32 = 0x1000;
    const RECALL_ON_OPEN: u32 = 0x4_0000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
    metadata.file_attributes() & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) == 0
}

#[cfg(not(windows))]
fn is_on_this_disk(_: &Metadata) -> bool {
    true
}
