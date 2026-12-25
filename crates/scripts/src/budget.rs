use std::cell::Cell;

const MAX_WORK: usize = 256_000_000;

/// How much work a script, or a group of scripts, may still cause.
#[derive(Debug)]
pub struct Budget {
    work_left: Cell<usize>,
    stopped: Cell<bool>,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            work_left: Cell::new(MAX_WORK),
            stopped: Cell::new(false),
        }
    }
}

impl Budget {
    pub fn charge(&self, work: usize) -> bool {
        let left = self.work_left.get().checked_sub(work);
        match left {
            Some(left) => self.work_left.set(left),
            None => self.stop(),
        }
        left.is_some()
    }

    pub fn stop(&self) {
        self.stopped.set(true);
    }

    pub const fn stopped(&self) -> bool {
        self.stopped.get()
    }
}
