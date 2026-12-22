//! Pointer authentication, differentially: random programs of signings,
//! authentications, authenticated calls, returns and branches, strips and
//! PACGA, among arithmetic, accesses and side exits, run at EL0 and at EL1,
//! must end the same however native code completes them: through the
//! engine's service alone (the reference, with neither regions nor
//! self-loops), and by the cipher or the memo in line, with an
//! authenticated branch's slow path before the transfer or after the exits
//! (`--pac-cold`), in tier 1 and tier 2. The end is the whole state, the
//! instructions retired, memory and, where a failed authentication faults
//! (FEAT_FPAC), its syndrome and address.
//!
//! Programs change keys while they run, EL1's itself and EL0's through an
//! SVC whose handler writes them, turn key enables off and on, and forge
//! pointers.
#![cfg(all(
    feature = "test-support",
    feature = "std",
    target_arch = "x86_64",
    target_os = "linux"
))]
use anyhow::{Result, ensure};
use stela_compiler::{GuestState, TargetCpu};
use stela_engine::machine::{
    Stop, engine::tier2::Tier2Options, exception::Pstate, system::Register,
};
#[path = "support/store_host.rs"]
#[allow(dead_code, reason = "this test uses only part of the host")]
mod store_host;
use store_host::{Mapping, machine};

const PAGE: u64 = 4096;
/// The vectors' page in the code mapping.
const VECTORS: u64 = 2 * PAGE;
/// The enables of IA, IB, DA and DB in SCTLR_EL1.
const ENABLES: [u64; 4] = [1 << 31, 1 << 30, 1 << 27, 1 << 13];
const NOP: u32 = 0xd503_201f;
const ISB: u32 = 0xd503_3fdf;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u32 {
        ((self.next() >> 32) % n) as u32
    }
}

/// How a run completes PAC instructions.
#[derive(Clone, Copy, Debug)]
struct Mode {
    /// Compile for the host, whose blocks run the cipher where it has
    /// AES-NI; else for the baseline, whose blocks look in the memo.
    native: bool,
    cold: bool,
    tier2: bool,
}
const MODES: [Mode; 6] = {
    const fn mode(native: bool, cold: bool, tier2: bool) -> Mode {
        Mode {
            native,
            cold,
            tier2,
        }
    }
    [
        mode(false, false, false),
        mode(false, true, false),
        mode(true, false, false),
        mode(true, true, false),
        mode(true, false, true),
        mode(true, true, true),
    ]
};

/// A program: X0-X7 pointers, X8 and X10-X13 modifiers, X9 the loop's
/// count, X14 the forging mask, X15 to X17 scratch, X18 the next key, X19
/// the enables a toggle flips, X20 data, X21 SCTLR_EL1, X22 the
/// authentications that succeeded.
struct Program {
    words: Vec<u32>,
    el: u8,
    /// Holds something that may fail to authenticate.
    forges: bool,
    /// Calls to patch: the word and the function.
    calls: Vec<(usize, usize)>,
}

const FUNCTIONS: usize = 4;
const COUNT: u32 = 0x9100_06d6; // add x22,x22,#1

impl Program {
    fn push(&mut self, words: &[u32]) {
        self.words.extend_from_slice(words);
    }
    fn modifier(rng: &mut Rng) -> u32 {
        [8, 10, 11, 12, 13, 31][rng.below(6) as usize]
    }
    fn plain(&mut self, rng: &mut Rng) {
        let (d, n) = (rng.below(8), rng.below(8));
        let word = match rng.below(7) {
            0 => 0x9100_4000 | d << 5 | d,   // add xd,xd,#16
            1 => 0x9100_0400 | 12 << 5 | 12, // add x12,x12,#1
            2 => 0xf940_0000 | (rng.below(64) << 10) | 20 << 5 | 15, // ldr x15,[x20,#]
            3 => 0xf900_0000 | (rng.below(64) << 10) | 20 << 5 | d, // str xd,[x20,#]
            4 => 0x9ac0_3000 | n << 16 | rng.below(8) << 5 | 15, // pacga x15,xn,xm
            5 => 0xdac1_43e0 | rng.below(2) << 10 | 15, // xpaci/xpacd x15
            _ => 0xeb00_001f | n << 16 | d << 5, // cmp xd,xn
        };
        self.push(&[word]);
    }
    fn change_key(&mut self, rng: &mut Rng) {
        match self.el {
            0 => self.push(&[0xd400_0001]), // svc #0
            _ => {
                // msr of a key's low or high half, x18; isb; then the next
                // key, new or the last one again.
                let register = 0xd518_2100 | rng.below(2) << 8 | rng.below(4) << 5;
                self.push(&[register | 18, ISB]);
                self.push(&[[0x9104_4652, 0xd240_0252][rng.below(2) as usize]]);
            }
        }
    }
    /// An if and its else, whose paths join: what makes a block a tier-2
    /// superblock, side exits and all.
    fn ahead(&mut self, rng: &mut Rng) {
        let (d, n) = (rng.below(8), rng.below(8));
        self.push(&[
            0xeb00_001f | n << 16 | d << 5,
            0x5400_0060 | rng.below(14), // b.cond 3f
            0x9100_0400 | 10 << 5 | 10,  // add x10,x10,#1
            0x1400_0002,                 // b 4f
            0x9100_0400 | 13 << 5 | 13,  // 3: add x13,x13,#1; 4:
        ]);
    }
    /// An authenticated branch to the word after it, signed first.
    fn branch(&mut self, rng: &mut Rng, forge: bool) {
        let (key, zero) = (rng.below(2), rng.below(2) == 0);
        self.push(&[0x1000_0090 | u32::from(forge) << 7]); // adr x16
        self.push(&[0xaa0b_03f1]); // mov x17,x11
        self.push(&[match zero {
            true => 0xdac1_23f0 | key << 10,
            false => 0xdac1_0230 | key << 10,
        }]);
        if forge {
            self.push(&[0xca0e_0210]); // eor x16,x16,x14
            // The branch's target moves with it.
            let adr = self.words.len() - 4;
            self.words[adr] = 0x1000_0000 | 5 << 5 | 16;
        }
        self.push(&[match zero {
            true => 0xd61f_081f | key << 10 | 16 << 5,
            false => 0xd71f_0811 | key << 10 | 16 << 5,
        }]);
        if !forge {
            let adr = self.words.len() - 4;
            self.words[adr] = 0x1000_0000 | 4 << 5 | 16;
        }
        self.push(&[COUNT]);
    }
    /// One self-contained step: what it signs it authenticates under the
    /// same key and modifier, unless it forges.
    fn step(&mut self, rng: &mut Rng, inside: bool) {
        let forge = self.forges && rng.below(6) == 0;
        match rng.below(if inside { 6 } else { 10 }) {
            0 | 1 => self.plain(rng),
            2 | 3 => {
                // Sign, perhaps something between, authenticate.
                let (d, m, key) = (rng.below(8), Self::modifier(rng), rng.below(4));
                let zero = if m == 31 { 1 << 13 | 31 << 5 } else { m << 5 };
                let between = rng.below(3);
                self.push(&[0xdac1_0000 | key << 10 | zero | d]);
                if between == 0 {
                    self.push(&[0xf900_0000 | (rng.below(64) << 10) | 20 << 5 | d]);
                }
                if forge {
                    match rng.below(2) {
                        0 => self.push(&[0xca0e_0000 | d << 5 | d]), // eor xd,xd,x14
                        _ => self.change_key(rng),
                    }
                }
                self.push(&[0xdac1_1000 | key << 10 | zero | d, COUNT]);
            }
            4 => self.ahead(rng),
            5 => self.branch(rng, forge),
            6 | 7 => {
                self.calls
                    .push((self.words.len(), rng.below(FUNCTIONS as u64) as usize));
                self.push(&[0x9400_0000]);
            }
            8 => {
                // blraa/blrab x16,x17 of a function: ADR, patched as the
                // call, signs it.
                let key = rng.below(2);
                self.calls
                    .push((self.words.len(), rng.below(FUNCTIONS as u64) as usize));
                self.push(&[0x1000_0010, 0xaa0c_03f1, 0xdac1_0230 | key << 10]);
                if forge {
                    self.push(&[0xca0e_0210]);
                }
                self.push(&[0xd73f_0811 | key << 10 | 16 << 5]);
            }
            _ if self.el == 1 && rng.below(3) == 0 => {
                // Flip enables, sign and authenticate, and flip them back.
                let flip = [0xd538_1011, 0xca13_0231, 0xd518_1011, ISB];
                let (d, key) = (rng.below(8), rng.below(4));
                self.push(&flip);
                self.push(&[
                    0xdac1_0140 | key << 10 | d,
                    0xdac1_1140 | key << 10 | d,
                    COUNT,
                ]);
                self.push(&flip);
            }
            _ => self.change_key(rng),
        }
    }
    fn new(rng: &mut Rng, el: u8) -> Self {
        let mut program = Self {
            words: vec![],
            el,
            forges: rng.below(3) == 0,
            calls: vec![],
        };
        // The engine enters here, at a superblock that ends with an
        // authenticated branch, under whatever keys the last run left.
        program.ahead(rng);
        program.branch(rng, false);
        // The rest runs under the keys and enables it writes itself.
        match el {
            0 => program.push(&[0xd400_0001]),
            _ => {
                program.push(&[0xd518_1015]); // msr sctlr_el1,x21
                for key in 0..8 {
                    program.push(&[0xd518_2100 | (key >> 2) << 8 | (key & 3) << 5 | 18]);
                }
                program.push(&[ISB]);
            }
        }
        let start = program.words.len();
        program.ahead(rng);
        for _ in 0..3 + rng.below(10) {
            program.step(rng, false);
        }
        program.push(&[0xf100_0529]); // subs x9,x9,#1
        let back = (start as i64 - program.words.len() as i64) as u32 & 0x7_ffff;
        program.push(&[0x5400_0001 | back << 5]); // b.ne start
        let to_end = program.words.len();
        program.push(&[NOP]);
        let mut functions = vec![];
        for _ in 0..FUNCTIONS {
            functions.push(program.words.len());
            let ia = rng.below(2) == 0;
            program.push(&[if ia { 0xd503_233f } else { 0xd503_237f }]); // paci[ab]sp
            program.push(&[0xa9bf_7bfd]); // stp x29,x30,[sp,#-16]!
            if rng.below(2) == 0 {
                program.ahead(rng);
            }
            for _ in 0..rng.below(3) {
                program.step(rng, true);
            }
            program.push(&[0xa8c1_7bfd]); // ldp x29,x30,[sp],#16
            if program.forges && rng.below(6) == 0 {
                program.push(&[0xca0e_03de]); // eor x30,x30,x14
            }
            program.push(&[COUNT]);
            match rng.below(4) {
                0 => program.push(&[if ia { 0xd503_23bf } else { 0xd503_23ff }, 0xd65f_03c0]),
                _ => program.push(&[if ia { 0xd65f_0bff } else { 0xd65f_0fff }]),
            }
        }
        for (at, function) in core::mem::take(&mut program.calls) {
            let distance = (functions[function] - at) as u32;
            program.words[at] |= match program.words[at] {
                0x9400_0000 => distance,
                _ => distance << 5,
            };
        }
        // The end, where the run stops, is the image's.
        let distance = (program.words.len() - to_end) as u32;
        program.words[to_end] = 0x1400_0000 | distance;
        program
    }
}

#[derive(Debug, PartialEq)]
struct Outcome {
    stop: Stop,
    pc: u64,
    state: GuestState,
    retired: u64,
    memory: Vec<u8>,
    /// ESR, ELR and SPSR at EL1.
    exception: [u64; 3],
}

/// The runs of a program in one machine: its blocks new, then in slices of
/// a few blocks, which heat what each starts at, then hot.
const PASSES: usize = 3;

/// Run `program` [`PASSES`] times in one machine: the ends, and the exits
/// taken from tier-2 blocks.
fn run(
    code: &Mapping,
    data: &Mapping,
    mode: Option<Mode>,
    program: &Program,
    initial: &GuestState,
    contents: &[u8],
) -> Result<([Outcome; PASSES], u64)> {
    let native = mode.is_some_and(|mode| mode.native);
    let target = if native {
        TargetCpu::detect()
    } else {
        TargetCpu::Baseline
    };
    let mut machine = machine(code, data, &program.words, target)?;
    match mode {
        None => {
            machine.set_regions(false);
            machine.set_self_loops(false);
        }
        Some(mode) => {
            machine.set_pac_cold(mode.cold);
            if mode.tier2 {
                machine.set_tier2(Some(Tier2Options {
                    check: false,
                    threshold: 1,
                    check_every: 1,
                }));
            }
        }
    }
    machine.host.allow_exceptions();
    match program.el {
        0 => machine.host.privileged(code.0 + VECTORS, PAGE as usize),
        _ => machine.host.privileged(code.0, 4 * PAGE as usize),
    }
    let vectors = code.0 + VECTORS;
    for (register, value) in [
        (Register::SCTLR_EL1, initial.x[21]),
        (Register::VBAR_EL1, vectors),
    ] {
        machine.cpu.registers.set_raw(register, 0, value);
    }
    let end = code.0 + 4 * program.words.len() as u64;
    // An exception from EL1, and what the handler does not take from EL0.
    let (from_el1, stop) = (vectors, vectors + 0x400 + 4 * HANDLER_STOP);
    machine.set_breakpoints(&[from_el1, stop, end]);
    let pstate = Pstate {
        el: program.el,
        sp: false,
        daif: 0,
        ..Pstate::reset(program.el)
    };
    let mut ends = vec![];
    for pass in 0..PASSES {
        ensure!(data.write(data.0, contents), "write data");
        for register in [Register::ESR_EL1, Register::ELR_EL1, Register::SPSR_EL1] {
            machine.cpu.registers.set_raw(register, 0, 0);
        }
        machine.cpu.set_pstate(pstate);
        machine.cpu.state = initial.clone();
        machine.cpu.pc = code.0;
        let retired = machine.cpu.retired;
        let slice = if pass == 1 { 3 } else { 200_000 };
        let mut slices = 0;
        let stop = loop {
            let stop = machine.run(machine.statistics.blocks + slice);
            slices += 1;
            if stop != Stop::Budget || slices == 20_000 {
                break stop;
            }
        };
        let register = |register| machine.cpu.registers.get(register, 0);
        ends.push(Outcome {
            stop,
            pc: machine.cpu.pc,
            state: machine.cpu.state.clone(),
            retired: machine.cpu.retired - retired,
            memory: data.read(data.0, 4 * PAGE as usize).expect("readable data"),
            exception: [
                register(Register::ESR_EL1),
                register(Register::ELR_EL1),
                register(Register::SPSR_EL1),
            ],
        });
    }
    let ends = ends.try_into().expect("every pass");
    Ok((ends, machine.statistics.tier2.exits))
}

/// The word of the EL0 handler a run stops at: any exception but an SVC.
const HANDLER_STOP: u64 = 16;

/// The EL0 synchronous handler: an SVC writes every key's low half from
/// X18, IB's and DA's with its complement, steps X18 and returns.
fn handler(again: bool) -> Vec<u32> {
    let mut words = vec![
        0xd538_5211,                                   // mrs x17,esr_el1
        0xd35a_fe31,                                   // lsr x17,x17,#26
        0xf100_563f,                                   // cmp x17,#0x15
        0x5400_0001 | (HANDLER_STOP as u32 - 3) << 5,  // b.ne stop
        0xaa32_03f1,                                   // mvn x17,x18
        0xd518_2112,                                   // msr apiakeylo_el1,x18
        0xd518_2151,                                   // msr apibkeylo_el1,x17
        0xd518_2211,                                   // msr apdakeylo_el1,x17
        0xd518_2252,                                   // msr apdbkeylo_el1,x18
        if again { 0xd240_0252 } else { 0x9104_4652 }, // eor #1 or add #0x111
        0xd69f_03e0,                                   // eret
    ];
    words.resize(HANDLER_STOP as usize + 1, NOP);
    words
}

/// `programs` random programs of `seed` at each EL, in every mode.
fn differential(seed: u64, programs: usize) -> Result<()> {
    let data = Mapping::new()?;
    let code = Mapping::new()?;
    let mut rng = Rng(seed);
    // By EL: programs that ended, that faulted, the authentications counted.
    let mut counts = [[0u64; 3]; 2];
    let mut superblocks = 0;
    for index in 0..programs {
        for el in [0u8, 1] {
            let program = Program::new(&mut rng, el);
            ensure!(
                program.words.len() < 2 * PAGE as usize / 4,
                "short programs"
            );
            let bytes: Vec<u8> = handler(rng.below(2) == 0)
                .iter()
                .flat_map(|word| word.to_le_bytes())
                .collect();
            ensure!(
                code.write(code.0 + VECTORS + 0x400, &bytes),
                "write the handler"
            );
            let mut initial = GuestState {
                x: std::array::from_fn(|_| rng.next()),
                ..GuestState::default()
            };
            for pointer in &mut initial.x[..8] {
                // Canonical pointers of either half, and one in eight not.
                *pointer = match (*pointer >> 60) & 7 {
                    0 => *pointer,
                    1..4 => *pointer | 0xffff_8000_0000_0000,
                    _ => *pointer & 0x0000_7fff_ffff_ffff,
                };
            }
            initial.sp = data.0 + 4 * PAGE;
            initial.x[8] = data.0;
            initial.x[9] = 1 + u64::from(rng.below(6));
            initial.x[14] = 1 << (48 + rng.below(6));
            initial.x[19] = ENABLES.iter().filter(|_| rng.below(2) == 0).sum::<u64>();
            initial.x[20] = data.0;
            // One program in four runs with some key off.
            let off = match rng.below(4) {
                0 => ENABLES[rng.below(4) as usize],
                _ => 0,
            };
            initial.x[21] = (1 | 1 << 2 | 1 << 12 | ENABLES.iter().sum::<u64>()) & !off;
            initial.x[22] = 0;
            let contents: Vec<u8> = (0..4 * PAGE).map(|_| rng.next() as u8).collect();
            let (reference, _) = run(&code, &data, None, &program, &initial, &contents)?;
            let end = code.0 + 4 * program.words.len() as u64;
            for outcome in &reference {
                let faulted = outcome.pc != end;
                // What faults is a failed authentication (FEAT_FPAC), or a
                // branch to where a disabled key let a forged target through.
                ensure!(
                    matches!(outcome.stop, Stop::Breakpoint(_)),
                    "{el} {index}: {:?} at {:#x}",
                    outcome.stop,
                    outcome.pc
                );
                let count = &mut counts[usize::from(el)];
                count[usize::from(faulted)] += 1;
                count[2] += outcome.state.x[22];
            }
            for mode in MODES {
                let (ends, hot) = run(&code, &data, Some(mode), &program, &initial, &contents)?;
                superblocks += u64::from(hot > 0);
                for (pass, (end, expected)) in ends.iter().zip(&reference).enumerate() {
                    ensure!(
                        end == expected,
                        "seed {seed:#x} program {index} EL{el} pass {pass} {mode:?}: {:08x?}\n\
                         {:x?}\nagainst\n{:x?}",
                        program.words,
                        (&end.stop, end.pc, end.retired, &end.state, end.exception),
                        (
                            &expected.stop,
                            expected.pc,
                            expected.retired,
                            &expected.state,
                            expected.exception
                        )
                    );
                }
            }
        }
    }
    eprintln!(
        "pac: {programs} programs at each EL; ended, faulted, authenticated: EL0 {:?} EL1 {:?}; \
         {superblocks} machines left tier-2 blocks",
        counts[0], counts[1]
    );
    for (el, [ended, faulted, authenticated]) in counts.into_iter().enumerate() {
        let programs = programs as u64;
        assert!(ended > programs, "EL{el}: {ended} ended");
        assert!(faulted > programs / 5, "EL{el}: {faulted} faulted");
        assert!(authenticated > 10 * programs, "EL{el}: {authenticated}");
    }
    // Four in six of the machines run tier 1 alone.
    assert!(
        superblocks > programs as u64,
        "{superblocks} machines left tier-2 blocks"
    );
    Ok(())
}

// Four parts, for the test runner to run at once.
#[test]
fn pac_ends_where_the_engine_does_1() -> Result<()> {
    differential(0x5041_4344_4946_4631, 60)
}

#[test]
fn pac_ends_where_the_engine_does_2() -> Result<()> {
    differential(0x1bad_b002_0ddb_a115, 60)
}

#[test]
fn pac_ends_where_the_engine_does_3() -> Result<()> {
    differential(0x7e57_ab1e_c0de_cafe, 60)
}

#[test]
fn pac_ends_where_the_engine_does_4() -> Result<()> {
    differential(0x0123_4567_89ab_cdef, 60)
}
