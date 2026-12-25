use crate::bytes::head;
use std::cell::Cell;
use std::io::Read;

const CHUNK: usize = 64 * 1024;
const MOST_WORK: usize = 128 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Limits {
    pub total: u64,
    pub item: u64,
    pub items: u32,
    pub depth: u8,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            total: 256 * 1024 * 1024,
            item: 64 * 1024 * 1024,
            items: 1_000,
            depth: 3,
        }
    }
}

pub struct Budget {
    bytes_left: Cell<u64>,
    items_left: Cell<u32>,
    item_limit: u64,
    depth: u8,
    stopped: Cell<bool>,
    work_left: Cell<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Completeness {
    Whole,
    Damaged,
    Stopped,
}

pub struct Unpacked {
    pub bytes: Vec<u8>,
    pub completeness: Completeness,
}

impl Budget {
    pub fn new(limits: &Limits) -> Self {
        Self {
            bytes_left: Cell::new(limits.total),
            items_left: Cell::new(limits.items),
            item_limit: limits.item,
            depth: limits.depth,
            stopped: Cell::new(false),
            work_left: Cell::new(MOST_WORK),
        }
    }

    pub fn depth(&self) -> u8 {
        self.depth
    }

    pub fn stopped(&self) -> bool {
        self.stopped.get()
    }

    pub fn stop(&self) {
        self.stopped.set(true);
    }

    pub fn claim_item(&self) -> bool {
        match self.items_left.get().checked_sub(1) {
            Some(left) => {
                self.items_left.set(left);
                true
            }
            None => {
                self.stop();
                false
            }
        }
    }

    pub fn spend(&self, work: usize) -> bool {
        let left = self.work_left.get().checked_sub(work);
        match left {
            Some(left) => self.work_left.set(left),
            None => self.stop(),
        }
        left.is_some()
    }

    pub fn allowance(&self) -> usize {
        usize::try_from(self.item_limit.min(self.bytes_left.get())).unwrap_or(usize::MAX)
    }

    pub fn charge(&self, produced: usize) {
        let produced = u64::try_from(produced).unwrap_or(u64::MAX);
        self.bytes_left
            .set(self.bytes_left.get().saturating_sub(produced));
    }

    pub fn unpack(&self, mut reader: impl Read) -> Unpacked {
        let allowance = self.allowance();
        let mut bytes = Vec::new();
        let mut chunk = vec![0; CHUNK];
        let completeness = loop {
            let read = match reader.read(&mut chunk) {
                Ok(0) => break Completeness::Whole,
                Ok(read) => read,
                Err(_) => break Completeness::Damaged,
            };
            let room = allowance.saturating_sub(bytes.len());
            bytes.extend_from_slice(head(&chunk, read.min(room)));
            if read > room {
                self.stop();
                break Completeness::Stopped;
            }
        };
        self.charge(bytes.len());
        Unpacked {
            bytes,
            completeness,
        }
    }
}
