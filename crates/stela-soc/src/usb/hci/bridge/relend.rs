//! When a fallen bridge lends the controller again: at an HCI Reset of the
//! guest, which begins a session that reads the controller's capabilities
//! and buffers afresh, so nothing of the old one carries over.
//!
//! - The guest's own Reset goes to the controller, first, and its answer
//!   within [`DEADLINE`] lends it again. Until then the guest's later
//!   commands wait; on any other outcome the guest gets the shadow's answer
//!   and the shadow stays its controller.
//! - The controller runs commands in order, so a late answer to an older
//!   Reset could pass for the new one's. While one may still come
//!   ([`Owed`]), a read whose answer cannot be stale goes first ([`MARKERS`]):
//!   once it is answered, every older answer has come.
//! - [`ATTEMPTS`] attempts, each no sooner after the bridge last fell back,
//!   or an attempt failed, than [`WAITS`] says. A Reset before that is the
//!   shadow's and takes no attempt. After [`Cause::Restarted`], which
//!   bluetoothd rejecting the bring-up causes too, there is one attempt, no
//!   sooner than [`RESTARTED_WAIT`]: Setup's first screen waits for a
//!   bring-up bluetoothd accepts. [`RESTORED`] lent with no fallback gives
//!   every attempt back.
//! - A controller whose transport failed is never lent again: its driver
//!   cannot open it.
use super::{Cause, READ_BD_ADDR, READ_BUFFER_SIZE, RESET};
use crate::counter::FREQUENCY_HZ;

/// System counts the controller has to answer the Reset that lends it
/// again, any marker before it included: five seconds. An AX210 holding a
/// link in sniff mode answered an LE Set Scan Enable after 3963 ms (T480
/// boot 51).
pub const DEADLINE: u64 = 5 * FREQUENCY_HZ;

/// Attempts until [`RESTORED`] gives them back.
pub const ATTEMPTS: usize = 3;

/// System counts from the last return to the model to each attempt.
pub const WAITS: [u64; ATTEMPTS] = [10 * FREQUENCY_HZ, 60 * FREQUENCY_HZ, 300 * FREQUENCY_HZ];

/// The least wait after [`Cause::Restarted`].
pub const RESTARTED_WAIT: u64 = 60 * FREQUENCY_HZ;

/// System counts lent again with no fallback that give every attempt back.
pub const RESTORED: u64 = 600 * FREQUENCY_HZ;

/// Reads the controller lists, one of which marks the end of the stale
/// answers: the first that is not itself [`Owed`] one.
pub const MARKERS: [u16; 2] = [READ_BD_ADDR, READ_BUFFER_SIZE];

/// The attempts made, and the wait for the next.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Budget {
    used: usize,
    /// Whether the one attempt after [`Cause::Restarted`] was made.
    restarted: bool,
    /// The system count at which the model last took over.
    since: u64,
    /// The system count the controller was lent again at.
    lent: Option<u64>,
}

impl Budget {
    /// The bridge fell back at `now`.
    pub fn fell(&mut self, now: u64) {
        if self
            .lent
            .take()
            .is_some_and(|lent| now.saturating_sub(lent) >= RESTORED)
        {
            *self = Self::default();
        }
        self.since = now;
    }

    /// The system count from which a Reset lends the controller again after
    /// a fallback for `cause`; `None` when none does.
    pub fn next(&self, cause: Cause) -> Option<u64> {
        let wait = *WAITS.get(self.used)?;
        let wait = match cause {
            Cause::HostFailed => return None,
            Cause::Restarted if self.restarted => return None,
            Cause::Restarted => wait.max(RESTARTED_WAIT),
            _ => wait,
        };
        Some(self.since.saturating_add(wait))
    }

    /// An attempt starts after a fallback for `cause`: its number.
    pub fn start(&mut self, cause: Cause) -> usize {
        self.used += 1;
        self.restarted |= cause == Cause::Restarted;
        self.used
    }

    /// The attempt failed at `now`.
    pub fn failed(&mut self, now: u64) {
        self.since = now;
    }

    /// The controller was lent again at `now`.
    pub fn lent(&mut self, now: u64) {
        self.lent = Some(now);
    }

    pub fn used(&self) -> usize {
        self.used
    }

    /// When the model last took over.
    pub fn since(&self) -> u64 {
        self.since
    }
}

/// How many Resets and [`MARKERS`] the controller was sent and has not
/// answered, whether or not anything still waits for the answer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Owed([u32; 1 + MARKERS.len()]);

impl Owed {
    fn place(opcode: u16) -> Option<usize> {
        let marker = || MARKERS.iter().position(|m| *m == opcode).map(|m| m + 1);
        (opcode == RESET).then_some(0).or_else(marker)
    }

    pub fn sent(&mut self, opcode: u16) {
        if let Some(place) = Self::place(opcode) {
            self.0[place] += 1;
        }
    }

    pub fn answered(&mut self, opcode: u16) {
        if let Some(place) = Self::place(opcode) {
            self.0[place] = self.0[place].saturating_sub(1);
        }
    }

    pub fn reset(&self) -> bool {
        self.0[0] != 0
    }

    /// A marker no answer is owed for.
    pub fn marker(&self) -> Option<u16> {
        let free = self.0[1..].iter().position(|owed| *owed == 0)?;
        Some(MARKERS[free])
    }

    /// The controller answered what was sent last: nothing older comes.
    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

/// An attempt under way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
    pub number: usize,
    /// When it started, and when its Reset was sent; `None` while the
    /// marker's answer is awaited.
    pub started: u64,
    pub reset: Option<u64>,
}

#[cfg(test)]
mod tests;
