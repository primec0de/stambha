use super::*;
use crate::host_samples::memory::{MAX_BYTES, extent};
use alloc::{vec, vec::Vec};
use core::arch::asm;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Every size to past twice [`STRING_BYTES`].
const SIZES: core::ops::RangeInclusive<usize> = 0..=1024;
/// Bytes kept around a destination, which no routine may touch.
const GUARD: usize = 72;

/// The tests that choose the string instructions, one at a time.
static CHOICE: Mutex<()> = Mutex::new(());

fn choose(fast: bool) -> MutexGuard<'static, ()> {
    let held = CHOICE.lock().unwrap_or_else(PoisonError::into_inner);
    FAST_STRINGS.store(fast, Relaxed);
    held
}

/// Bytes that repeat at no distance a wrong copy would hide in.
fn pattern(bytes: usize, seed: u32) -> Vec<u8> {
    let mut state = seed | 1;
    (0..bytes)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state >> 11) as u8
        })
        .collect()
}

/// `bytes` bytes that start on 64, in a buffer that holds them.
struct Aligned(Vec<u8>, usize, usize);

impl Aligned {
    fn new(bytes: usize) -> Self {
        let storage = vec![0; bytes + 64];
        let start = storage.as_ptr().align_offset(64);
        Self(storage, start, bytes)
    }

    fn bytes(&mut self) -> &mut [u8] {
        &mut self.0[self.1..self.1 + self.2]
    }
}

/// memcpy at every size, with source and destination at each offset
/// `offsets` gives from 64 bytes, writes its bytes and nothing around them.
fn copies(fast: bool, step: usize) {
    let _held = choose(fast);
    let source = pattern(1024 + 64, 7);
    let mut from = Aligned::new(source.len());
    from.bytes().copy_from_slice(&source);
    let from = from.bytes();
    let mut to = Aligned::new(1024 + 64 + 2 * GUARD);
    let to = to.bytes();
    for bytes in SIZES {
        for source_at in (0..64).step_by(step) {
            for at in (0..64).step_by(step) {
                let start = GUARD + at;
                let window = &mut to[..start + bytes + GUARD];
                window.fill(0xa5);
                let target = window[start..].as_mut_ptr();
                // SAFETY: both ranges are inside their buffers.
                let returned =
                    unsafe { memcpy(target.cast(), from[source_at..].as_ptr().cast(), bytes) };
                assert_eq!(returned.cast(), target);
                assert!(
                    window[start..start + bytes] == from[source_at..source_at + bytes]
                        && window[..start].iter().all(|&byte| byte == 0xa5)
                        && window[start + bytes..].iter().all(|&byte| byte == 0xa5),
                    "{bytes} bytes from {source_at} to {at}, fast {fast}"
                );
            }
        }
    }
}

/// memmove at every size and every distance between source and destination
/// at which they overlap, touch, or are a few bytes apart, with the
/// destination at every `step`th offset from 64 bytes.
fn moves(fast: bool, step: usize) {
    let _held = choose(fast);
    const REACH: usize = 1024 + 8;
    let original = pattern(3 * REACH + 64 + 2 * GUARD, 11);
    let mut area = Aligned::new(original.len());
    let area = area.bytes();
    area.copy_from_slice(&original);
    for bytes in SIZES {
        for at in (0..64).step_by(step) {
            let to = (GUARD + REACH).next_multiple_of(64) + at;
            for from in to - bytes - 8..=to + bytes + 8 {
                let target = area[to..].as_mut_ptr();
                // SAFETY: both ranges are inside `area`.
                let returned =
                    unsafe { memmove(target.cast(), area.as_ptr().add(from).cast(), bytes) };
                assert_eq!(returned.cast(), target);
                let end = to + bytes;
                assert!(
                    area[to..end] == original[from..from + bytes]
                        && area[to - GUARD..to] == original[to - GUARD..to]
                        && area[end..end + GUARD] == original[end..end + GUARD],
                    "{bytes} bytes from {from} to {to}, fast {fast}"
                );
                area[to..end].copy_from_slice(&original[to..end]);
            }
        }
    }
    assert!(area == original, "a byte far from every move changed");
}

#[test]
fn memcpy_copies_every_size_at_every_alignment() {
    copies(true, 3);
    copies(false, 3);
}

#[test]
fn memmove_moves_every_size_at_every_overlap() {
    moves(true, 9);
    moves(false, 9);
}

/// Every pair of offsets from 64 bytes, and every overlap at each, with
/// ERMS: too slow without optimization.
#[test]
#[ignore = "exhaustive: run it with --release after changing a routine"]
fn every_size_overlap_and_alignment_with_erms() {
    copies(true, 1);
    moves(true, 1);
}

/// The same without ERMS.
#[test]
#[ignore = "exhaustive: run it with --release after changing a routine"]
fn every_size_overlap_and_alignment_without_erms() {
    copies(false, 1);
    moves(false, 1);
}

#[test]
fn memset_fills_every_size_at_every_alignment() {
    for fast in [true, false] {
        let _held = choose(fast);
        let mut area = Aligned::new(1024 + 64 + 2 * GUARD);
        let area = area.bytes();
        for bytes in SIZES {
            for at in 0..64 {
                // Only the argument's low byte counts.
                for value in [0, 0x5a, 0x7fff_ff80_u32 as i32, -1] {
                    let start = GUARD + at;
                    let window = &mut area[..start + bytes + GUARD];
                    window.fill(0xa5);
                    let target = window[start..].as_mut_ptr();
                    // SAFETY: the range is inside `area`.
                    let returned = unsafe { memset(target.cast(), value, bytes) };
                    assert_eq!(returned.cast(), target);
                    assert!(
                        window[start..start + bytes]
                            .iter()
                            .all(|&byte| byte == value as u8)
                            && window[..start].iter().all(|&byte| byte == 0xa5)
                            && window[start + bytes..].iter().all(|&byte| byte == 0xa5),
                        "{bytes} bytes of {value:#x} at {at}, fast {fast}"
                    );
                }
            }
        }
    }
}

#[test]
fn memcmp_orders_by_the_first_byte_that_differs() {
    let source = pattern(1024 + 64, 3);
    let mut other = source.clone();
    let order = |one: &[u8], other: &[u8]| {
        assert_eq!(one.len(), other.len());
        // SAFETY: both slices hold that many bytes.
        unsafe { memcmp(one.as_ptr().cast(), other.as_ptr().cast(), one.len()) }.signum()
    };
    for bytes in SIZES {
        for (at, other_at) in [(0, 0), (1, 0), (0, 7), (5, 3), (8, 15)] {
            let one = &source[at..at + bytes];
            let mut copy = Aligned::new(bytes + 16);
            let copy = &mut copy.bytes()[other_at..other_at + bytes];
            copy.copy_from_slice(one);
            assert_eq!(order(one, copy), 0);
            for place in 0..bytes {
                let was = copy[place];
                // A later byte that differs the other way changes nothing,
                // nor does the sign bit.
                for value in [was.wrapping_add(1), was ^ 0x80] {
                    copy[place] = value;
                    let last = copy[bytes - 1];
                    if place + 1 < bytes {
                        copy[bytes - 1] = if value > was { 0 } else { 0xff };
                    }
                    let expected = one.cmp(copy) as i32;
                    assert_eq!(order(one, copy), expected, "{bytes} bytes, at {place}");
                    assert_eq!(order(copy, one), -expected, "{bytes} bytes, at {place}");
                    copy[bytes - 1] = last;
                    copy[place] = was;
                }
            }
        }
    }
    // Past the length nothing counts.
    other[100] ^= 1;
    assert_eq!(order(&source[..100], &other[..100]), 0);
}

/// Two pages with no access around them: a routine that reads or writes one
/// byte outside its ranges faults.
struct Fenced(*mut u8);

const PAGE: usize = 4096;

impl Fenced {
    fn new() -> Self {
        // SAFETY: a fresh anonymous mapping, its middle page made usable.
        unsafe {
            let base = mmap(core::ptr::null_mut(), 3 * PAGE, 0, 0x22, -1, 0);
            assert_ne!(base as isize, -1);
            let page = base.cast::<u8>().add(PAGE);
            assert_eq!(mprotect(page.cast(), PAGE, 3), 0);
            Self(page)
        }
    }

    /// `bytes` bytes at the page's start, or up to its end.
    fn at(&self, end: bool, bytes: usize) -> *mut u8 {
        self.0.wrapping_add(if end { PAGE - bytes } else { 0 })
    }
}

impl Drop for Fenced {
    fn drop(&mut self) {
        // SAFETY: the mapping `new` made, which nothing uses any more.
        unsafe { munmap(self.0.wrapping_sub(PAGE).cast(), 3 * PAGE) };
    }
}

unsafe extern "C" {
    fn mmap(
        at: *mut c_void,
        bytes: usize,
        access: i32,
        flags: i32,
        file: i32,
        from: i64,
    ) -> *mut c_void;
    fn mprotect(at: *mut c_void, bytes: usize, access: i32) -> i32;
    fn munmap(at: *mut c_void, bytes: usize) -> i32;
}

#[test]
#[cfg(target_os = "linux")]
fn no_routine_touches_a_byte_outside_its_ranges() {
    let (one, other) = (Fenced::new(), Fenced::new());
    for fast in [true, false] {
        let _held = choose(fast);
        for bytes in SIZES {
            for (to_end, from_end) in [(false, false), (false, true), (true, false), (true, true)] {
                let (to, from) = (one.at(to_end, bytes), other.at(from_end, bytes));
                // SAFETY: each range is inside its page.
                unsafe {
                    memset(from.cast(), bytes as i32, bytes);
                    memcpy(to.cast(), from.cast(), bytes);
                    assert_eq!(memcmp(to.cast(), from.cast(), bytes), 0);
                    memmove(to.cast(), from.cast(), bytes);
                    assert_eq!(memcmp(to.cast(), from.cast(), bytes), 0);
                }
            }
            // Overlapping, against each fence.
            for (to, from) in [(0, 9), (9, 0)] {
                for base in [one.0, one.at(true, bytes + 9)] {
                    // SAFETY: both ranges are inside the page.
                    unsafe { memmove(base.add(to).cast(), base.add(from).cast(), bytes) };
                }
            }
        }
    }
}

/// What a call leaves: the vector registers, the general registers win64
/// keeps, and the flags.
#[derive(Clone, PartialEq, Debug)]
#[repr(C)]
struct Kept {
    vectors: [[u8; 32]; 16],
    general: [u64; 6],
    flags: u64,
}

/// Calls `routine` with every register the guest or the caller owns loaded
/// from `kept`, then stores them there.
///
/// # Safety
/// `routine`'s own contract for the arguments, and a processor with AVX.
unsafe fn call(routine: usize, arguments: [usize; 3], kept: &mut Kept) {
    // SAFETY: rbx and rbp, which `asm!` cannot name, are saved here, and the
    // stack is aligned with 32 bytes of shadow space for the call.
    unsafe {
        asm!(
            "push rbx",
            "push rbp",
            "push rax",
            "sub rsp, 40",
            "vmovdqu ymm0, [rax]", "vmovdqu ymm1, [rax + 32]",
            "vmovdqu ymm2, [rax + 64]", "vmovdqu ymm3, [rax + 96]",
            "vmovdqu ymm4, [rax + 128]", "vmovdqu ymm5, [rax + 160]",
            "vmovdqu ymm6, [rax + 192]", "vmovdqu ymm7, [rax + 224]",
            "vmovdqu ymm8, [rax + 256]", "vmovdqu ymm9, [rax + 288]",
            "vmovdqu ymm10, [rax + 320]", "vmovdqu ymm11, [rax + 352]",
            "vmovdqu ymm12, [rax + 384]", "vmovdqu ymm13, [rax + 416]",
            "vmovdqu ymm14, [rax + 448]", "vmovdqu ymm15, [rax + 480]",
            "mov rbx, [rax + 512]", "mov rbp, [rax + 520]",
            "mov rsi, [rax + 528]", "mov rdi, [rax + 536]",
            "mov r12, [rax + 544]", "mov r13, [rax + 552]",
            "call r14",
            "mov rax, [rsp + 40]",
            "vmovdqu [rax], ymm0", "vmovdqu [rax + 32], ymm1",
            "vmovdqu [rax + 64], ymm2", "vmovdqu [rax + 96], ymm3",
            "vmovdqu [rax + 128], ymm4", "vmovdqu [rax + 160], ymm5",
            "vmovdqu [rax + 192], ymm6", "vmovdqu [rax + 224], ymm7",
            "vmovdqu [rax + 256], ymm8", "vmovdqu [rax + 288], ymm9",
            "vmovdqu [rax + 320], ymm10", "vmovdqu [rax + 352], ymm11",
            "vmovdqu [rax + 384], ymm12", "vmovdqu [rax + 416], ymm13",
            "vmovdqu [rax + 448], ymm14", "vmovdqu [rax + 480], ymm15",
            "mov [rax + 512], rbx", "mov [rax + 520], rbp",
            "mov [rax + 528], rsi", "mov [rax + 536], rdi",
            "mov [rax + 544], r12", "mov [rax + 552], r13",
            "pushfq",
            "pop [rax + 560]",
            "add rsp, 48",
            "pop rbp",
            "pop rbx",
            "vzeroupper",
            inout("rax") &raw mut *kept => _,
            in("r14") routine,
            inout("rcx") arguments[0] => _,
            inout("rdx") arguments[1] => _,
            inout("r8") arguments[2] => _,
            out("r9") _, out("r10") _, out("r11") _,
            out("r12") _, out("r13") _, out("rsi") _, out("rdi") _,
            out("ymm0") _, out("ymm1") _, out("ymm2") _, out("ymm3") _,
            out("ymm4") _, out("ymm5") _, out("ymm6") _, out("ymm7") _,
            out("ymm8") _, out("ymm9") _, out("ymm10") _, out("ymm11") _,
            out("ymm12") _, out("ymm13") _, out("ymm14") _, out("ymm15") _,
        );
    }
}

#[test]
fn the_guests_vector_registers_and_the_callers_stay() {
    const DIRECTION: u64 = 1 << 10;
    if !std::is_x86_feature_detected!("avx") {
        return;
    }
    let mut area = pattern(4096, 5);
    let base = area.as_mut_ptr() as usize;
    let filled = pattern(512, 9);
    let mut expected = Kept {
        vectors: [[0; 32]; 16],
        general: [1, 2, 3, 4, 5, 6].map(|n: u64| n * 0x0123_4567_89ab_cdef),
        flags: 0,
    };
    for (vector, bytes) in expected.vectors.iter_mut().zip(filled.as_chunks::<32>().0) {
        *vector = *bytes;
    }
    let copy = memcpy as *const () as usize;
    let moved = memmove as *const () as usize;
    let set = memset as *const () as usize;
    let compare = memcmp as *const () as usize;
    for fast in [true, false] {
        let _held = choose(fast);
        for bytes in SIZES {
            for (routine, to, from) in [
                (copy, base + 2048, base),
                (moved, base + 2048, base),
                (moved, base + 100, base),
                (moved, base, base + 100),
                (moved, base, base + 9),
                (set, base, 0x5a),
                (compare, base, base + 2048),
                (compare, base, base),
            ] {
                let mut kept = expected.clone();
                // SAFETY: every range is inside `area`, and AVX was detected.
                unsafe { call(routine, [to, from, bytes], &mut kept) };
                assert_eq!(kept.flags & DIRECTION, 0);
                kept.flags = 0;
                assert!(kept == expected, "{bytes} bytes, fast {fast}: {kept:?}");
            }
        }
    }
}

/// `PES MEM` finds each routine: it starts on 16 bytes and its end is found
/// in reach, before the next one's start.
#[test]
fn the_profile_finds_each_routines_end() {
    let starts = [
        memcpy as *const () as usize,
        memmove as *const () as usize,
        memset as *const () as usize,
        memcmp as *const () as usize,
    ];
    for (index, &start) in starts.iter().enumerate() {
        assert_eq!(start % 16, 0);
        let most = starts.get(index + 1).map_or(MAX_BYTES, |next| next - start);
        assert!(most <= MAX_BYTES);
        // SAFETY: the routines are one run of code, the last one shorter
        // than what is read only by what the linker put after it.
        let code = unsafe { core::slice::from_raw_parts(start as *const u8, most) };
        let found = extent(code).expect("the routine's end");
        assert!(
            index == 3 || most - found <= 16,
            "routine {index}: {found} of {most} bytes"
        );
        // RET, before the INT3.
        assert_eq!(code[found - 1], 0xc3);
    }
}

#[test]
fn erms_is_asked_of_the_processor() {
    let _held = choose(false);
    let erms = detect_fast_strings();
    assert_eq!(FAST_STRINGS.load(Relaxed), erms);
    #[cfg(target_os = "linux")]
    {
        let flags = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        assert_eq!(erms, flags.split_whitespace().any(|flag| flag == "erms"));
    }
}
