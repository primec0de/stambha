//! What pointer authentication costs real code that does not fit the
//! host's caches, run by hand: cycles, instruction cache misses and idle
//! fetch slots per guest instruction on many copies of one call tree. A
//! loop of a few blocks says nothing of code size, which is most of what an
//! inline PAC computation costs a kernel, so the program is a unit of code
//! laid out many times over, each copy translated apart, and every pass
//! calls each copy once, in a shuffled order that is the same every run.
//!
//! `PAC_BENCH_UNIT` names the unit: a position independent image of whole
//! pages whose first word branches to its initialiser and whose second to
//! its run, which returns `PAC_BENCH_RESULT` (decimal) in X0. Both run at
//! EL1 with the IA, IB and DA keys on. `PAC_BENCH_COPIES` (default
//! `1,8,32,128,512`) lists the copies to lay out, and `PAC_BENCH_COLD=1`
//! places PAC terminals' slow paths after the exits (`--pac-cold on`).
//!
//! Pin it, as a run that moves between cores measures the move:
//! `PAC_BENCH_UNIT=unit.bin PAC_BENCH_RESULT=64 taskset -c 2 cargo test -p
//! stela-engine --features test-support --release --test pac_bench --
//! --ignored --nocapture`.
#![cfg(all(
    feature = "test-support",
    feature = "std",
    target_arch = "x86_64",
    target_os = "linux"
))]
use anyhow::{Context as _, Result, ensure};
use stela_compiler::{GuestState, TargetCpu};
use stela_engine::machine::{exception::Pstate, system::Register};
#[path = "support/store_host.rs"]
#[allow(dead_code, reason = "the benchmark uses only part of the host")]
mod store_host;
use store_host::{Mapping, machine};

const PAGE: usize = 4096;
const NOP: u32 = 0xd503_201f;
/// Unit runs a timed value covers, at least, and the values of each size.
const RUNS: usize = 8192;
const VALUES: usize = 10;

/// The events of a timed value: name, `perf_event_attr` type and config.
/// The raw ones are Skylake-family client cores'.
const EVENTS: [(&str, u32, u64); 6] = [
    ("cycles", 0, 0),
    ("instructions", 0, 1),
    ("icache misses", 4, 0x0283),
    ("idle fetch slots", 4, 0x019c),
    ("L2 code misses", 4, 0x2424),
    ("mispredicts", 4, 0x00c5),
];

/// This thread's user-mode event counters, one group.
struct Counters([libc::c_int; EVENTS.len()]);

impl Counters {
    fn new() -> Result<Self> {
        let mut group = [-1; EVENTS.len()];
        for (index, &(name, kind, config)) in EVENTS.iter().enumerate() {
            // perf_event_attr's first version: type and size, config, period,
            // sample type, read format, flags (disabled for the leader,
            // exclude_kernel, exclude_hv), wakeup and breakpoint type, address.
            let flags = u64::from(index == 0) | 1 << 5 | 1 << 6;
            let attributes = [u64::from(kind) | 64 << 32, config, 0, 0, 0, flags, 0, 0];
            // SAFETY: the kernel reads the 64 bytes the size field names.
            group[index] = unsafe {
                libc::syscall(
                    libc::SYS_perf_event_open,
                    attributes.as_ptr(),
                    0,
                    -1,
                    group[0],
                    0,
                )
            } as libc::c_int;
            ensure!(
                group[index] >= 0,
                "count {name}: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(Self(group))
    }

    /// What `run` counts.
    fn count(&self, run: impl FnOnce()) -> Result<[u64; EVENTS.len()]> {
        const ENABLE: libc::c_ulong = 0x2400;
        const DISABLE: libc::c_ulong = 0x2401;
        const RESET: libc::c_ulong = 0x2403;
        const GROUP: libc::c_int = 1;
        // SAFETY: ioctls of an owned group leader.
        unsafe {
            libc::ioctl(self.0[0], RESET, GROUP);
            libc::ioctl(self.0[0], ENABLE, GROUP);
        }
        run();
        // SAFETY: as above.
        unsafe { libc::ioctl(self.0[0], DISABLE, GROUP) };
        let mut counts = [0u64; EVENTS.len()];
        for (count, &fd) in counts.iter_mut().zip(&self.0) {
            // SAFETY: eight bytes into an owned word.
            let read = unsafe { libc::read(fd, (&raw mut *count).cast(), 8) };
            ensure!(read == 8, "read a counter");
        }
        Ok(counts)
    }
}

impl Drop for Counters {
    fn drop(&mut self) {
        for fd in self.0 {
            // SAFETY: owned descriptors.
            unsafe { libc::close(fd) };
        }
    }
}

/// `BL` at `from` to `to`, both offsets in the mapping.
fn call(from: usize, to: usize) -> u32 {
    0x9400_0000 | ((to as i64 - from as i64) >> 2) as u32 & 0x03ff_ffff
}

/// The units' order in a pass: a fixed shuffle.
fn order(copies: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..copies).collect();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for last in (1..copies).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        order.swap(last, (state % (last as u64 + 1)) as usize);
    }
    order
}

/// One size's values, each per guest instruction and in [`EVENTS`]' order,
/// by cycles, and the guest instructions of a unit's run.
fn measure(
    unit: &[u8],
    copies: usize,
    expected: u64,
    counters: &Counters,
) -> Result<(Vec<[f64; EVENTS.len()]>, f64)> {
    // The driver: the initialisers' calls, then a loop over the runs' that
    // sums their results in X27, X28 passes; each part ends at a NOP.
    let driver = (4 * (3 * copies + 4)).next_multiple_of(PAGE);
    let at = |copy: usize| driver + copy * unit.len();
    let mut words = Vec::new();
    for copy in 0..copies {
        words.push(call(4 * words.len(), at(copy)));
    }
    let initialised = words.len();
    words.push(NOP);
    let start = words.len();
    for copy in order(copies) {
        words.push(call(4 * words.len(), at(copy) + 4));
        words.push(0x8b00_037b); // add x27,x27,x0
    }
    words.push(0xd100_079c); // sub x28,x28,#1
    let back = (start as i64 - words.len() as i64) as u32 & 0x7_ffff;
    words.push(0xb500_001c | back << 5); // cbnz x28,start
    let end = words.len();
    words.push(NOP);

    let guard = 16 * PAGE;
    let code = Mapping::sized(at(copies), guard)?;
    let stack = Mapping::new()?;
    for copy in 0..copies {
        ensure!(code.write(code.0 + at(copy) as u64, unit), "lay out a unit");
    }
    let mut machine = machine(&code, &stack, &words, TargetCpu::detect())?;
    machine.set_pac_cold(std::env::var("PAC_BENCH_COLD").is_ok_and(|on| on == "1"));
    machine.host.reserve_code(64 << 20);
    machine.host.privileged(code.0, at(copies));
    machine.cpu.set_pstate(Pstate {
        sp: false,
        daif: 0,
        ..Pstate::reset(1)
    });
    // M, C, I, and the enables of IA, IB and DA.
    let control = 1 | 1 << 2 | 1 << 12 | 1 << 31 | 1 << 30 | 1 << 27;
    for (register, value) in [
        (Register::SCTLR_EL1, control),
        (Register::APIAKeyLo_EL1, 0x1122_3344_5566_7788),
        (Register::APIAKeyHi_EL1, 0x99aa_bbcc_ddee_ff00),
        (Register::APIBKeyLo_EL1, 0x0123_4567_89ab_cdef),
        (Register::APIBKeyHi_EL1, 0xfedc_ba98_7654_3210),
        (Register::APDAKeyLo_EL1, 0x0f1e_2d3c_4b5a_6978),
        (Register::APDAKeyHi_EL1, 0x8796_a5b4_c3d2_e1f0),
    ] {
        machine.cpu.registers.set_raw(register, 0, value);
    }
    let stops = [initialised, end].map(|word| code.0 + 4 * word as u64);
    machine.set_breakpoints(&[machine.host.lower_synchronous(), stops[0], stops[1]]);
    let mut run = |from: u64, passes: u64, stop: u64| -> Result<(u64, u64)> {
        let mut state = GuestState {
            sp: stack.0 + 4 * PAGE as u64,
            ..GuestState::default()
        };
        state.x[28] = passes;
        machine.cpu.state = state;
        machine.cpu.pc = from;
        let retired = machine.cpu.retired;
        machine.run(machine.statistics.blocks + 1_000_000_000);
        ensure!(
            machine.cpu.pc == stop,
            "stopped at offset {:#x}",
            machine.cpu.pc.wrapping_sub(code.0)
        );
        Ok((machine.cpu.retired - retired, machine.cpu.state.x[27]))
    };
    run(code.0, 0, stops[0])?;
    let passes = RUNS.div_ceil(copies) as u64;
    let from = code.0 + 4 * start as u64;
    // Compile, link and promote.
    for _ in 0..4 {
        run(from, passes, stops[1])?;
    }
    let mut values = Vec::new();
    let mut retired = 0;
    for _ in 0..VALUES {
        let mut ran = Ok((0, 0));
        let counts = counters.count(|| ran = run(from, passes, stops[1]))?;
        let (instructions, sum) = ran?;
        ensure!(
            sum == expected * passes * copies as u64,
            "the units returned {sum} in all"
        );
        retired = instructions;
        values.push(counts.map(|count| count as f64 / instructions as f64));
    }
    values.sort_by(|a, b| a[0].total_cmp(&b[0]));
    Ok((values, retired as f64 / (passes * copies as u64) as f64))
}

#[test]
#[ignore = "manual: opt-in"]
fn pointer_authentication_under_cache_pressure() -> Result<()> {
    let path = std::env::var("PAC_BENCH_UNIT").context("PAC_BENCH_UNIT names the unit")?;
    let unit = std::fs::read(&path).with_context(|| format!("reading {path}"))?;
    ensure!(
        !unit.is_empty() && unit.len().is_multiple_of(PAGE),
        "a unit of whole pages"
    );
    let expected = std::env::var("PAC_BENCH_RESULT")
        .context("PAC_BENCH_RESULT is what a run returns")?
        .parse()?;
    let sizes = std::env::var("PAC_BENCH_COPIES").unwrap_or_else(|_| "1,8,32,128,512".into());
    let counters = Counters::new()?;
    eprintln!(
        "pac copies | cycles/insn best, median, worst | host insns/insn | icache misses/1k host | idle fetch slots | L2 code misses/1k host | mispredicts/1k host | insns/run"
    );
    for copies in sizes.split(',') {
        let copies: usize = copies.trim().parse()?;
        ensure!(copies > 0, "at least one copy");
        let (values, per_run) = measure(&unit, copies, expected, &counters)?;
        let median = values[VALUES / 2];
        let rate = |event: usize| 1000.0 * median[event] / median[1];
        eprintln!(
            "pac {copies} | {:.3} {:.3} {:.3} | {:.2} | {:.1} | {:.0}% | {:.1} | {:.2} | {per_run:.0}",
            values[0][0],
            median[0],
            values[VALUES - 1][0],
            median[1],
            rate(2),
            100.0 * median[3] / (4.0 * median[0]),
            rate(4),
            rate(5),
        );
    }
    Ok(())
}
