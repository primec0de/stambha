//! The host samples taken inside the memory routines (`PES MEM`): memcpy,
//! memmove, memset and memcmp, which the compiler calls for copies, fills
//! and compares it does not write in line, counted by the class of the code
//! that called them (`super::charged`). `PES WHERE` counts the same samples
//! in the caller's class.
//!
//! The image has no record of where a routine ends, but the linker starts
//! each on 16 bytes and fills up to the next with INT3, so [`extent`] finds
//! the end in the code. memcmp compares its last bytes in a function of its
//! own that nothing else calls ([`tail_call`]), which counts as memcmp.
//!
//! A routine's samples are those whose instruction pointer is in it: an
//! overflow in its last instructions can be delivered in the caller, so the
//! shares are slightly low.

use super::{CLASSES, Counts, class_name};
use alloc::{format, string::String};
use stela_engine::machine::engine::step_timing::EXIT_SLOTS;

/// The routines, in the order of their counts.
pub const NAMES: [&str; ROUTINES] = ["memcpy", "memmove", "memset", "memcmp"];
pub const ROUTINES: usize = 4;
pub const MEMCMP: usize = 3;
/// The longest routine [`extent`] looks for the end of.
pub const MAX_BYTES: usize = 512;

const INT3: u8 = 0xcc;
const CALL: u8 = 0xe8;

/// The length of the function at the start of `code`, which starts on 16
/// bytes: up to the first INT3 fill that runs to a 16-byte boundary. `None`
/// when `code` holds no such fill.
pub fn extent(code: &[u8]) -> Option<usize> {
    let (blocks, _) = code.as_chunks::<16>();
    blocks.iter().enumerate().find_map(|(index, block)| {
        let fill = block.iter().rev().take_while(|&&byte| byte == INT3).count();
        (fill != 0).then_some(index * 16 + 16 - fill)
    })
}

/// The entry of the function that `code` calls, as an offset from the start
/// of `code`: the first direct call to a 16-byte boundary outside it.
pub fn tail_call(code: &[u8]) -> Option<i64> {
    code.windows(5).enumerate().find_map(|(at, bytes)| {
        let &[CALL, a, b, c, d] = bytes else {
            return None;
        };
        let target = at as i64 + 5 + i64::from(i32::from_le_bytes([a, b, c, d]));
        let outside = target < 0 || target >= code.len() as i64;
        (target % 16 == 0 && outside).then_some(target)
    })
}

/// Where the routines are: each one's start and length, then the function
/// memcmp compares its last bytes in. A length of 0 is a routine whose end
/// was not found, which takes no samples.
pub struct Routines {
    pub spans: [(u64, u64); ROUTINES + 1],
}

impl Routines {
    /// The routine that holds `rip`.
    pub fn at(&self, rip: u64) -> Option<usize> {
        self.spans
            .iter()
            .position(|&(start, bytes)| rip.wrapping_sub(start) < bytes)
            .map(|span| span.min(MEMCMP))
    }
}

/// `share` of `total` in percent with two decimals.
fn percent(share: u64, total: u64) -> String {
    let parts = (u128::from(share) * 10_000)
        .checked_div(u128::from(total))
        .unwrap_or(0);
    format!("{}.{:02}", parts / 100, parts % 100)
}

/// The shares part of a `PES MEM` line for the routines' counts `memory`,
/// of the instructions and cycles of `counts`, which hold every sample:
/// ` mem=I/C` for all four routines, ` name=I/C` for each, then
/// ` CLASS:name=I/C` for each class of caller whose samples in the routine
/// are at least 0.01% of either, all in percent of the whole.
pub fn memory_shares(
    memory: &[Counts; ROUTINES],
    counts: &Counts,
    exit_names: &[&str; EXIT_SLOTS],
) -> String {
    let sum = |counts: &Counts| [0, 1].map(|at| counts.iter().map(|class| class[at]).sum::<u64>());
    let totals = sum(counts);
    let routines = memory.each_ref().map(sum);
    let all = [0, 1].map(|at| routines.iter().map(|events| events[at]).sum::<u64>());
    // Counter 0 counts cycles, 1 instructions: instructions first.
    let share = |events: [u64; 2]| {
        format!(
            "{}/{}",
            percent(events[1], totals[1]),
            percent(events[0], totals[0])
        )
    };
    let mut line = format!(" mem={}", share(all));
    for (name, &events) in NAMES.iter().zip(&routines) {
        line.push_str(&format!(" {name}={}", share(events)));
    }
    for class in 0..CLASSES {
        for (name, counts) in NAMES.iter().zip(memory) {
            let events = counts[class];
            let shown = [0, 1].map(|at| {
                events[at] != 0 && u128::from(events[at]) * 10_000 >= u128::from(totals[at])
            });
            if shown.contains(&true) {
                line.push_str(&format!(
                    " {}:{name}={}",
                    class_name(class, exit_names),
                    share(events)
                ));
            }
        }
    }
    line
}

#[cfg(test)]
mod tests;
