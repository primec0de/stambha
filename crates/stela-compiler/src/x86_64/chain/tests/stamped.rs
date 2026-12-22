//! Stamped tails against cell tails: for random ITLB, block table, cell and
//! control states, with pages put in, rekeyed and forgotten, cells changed
//! and relinked and contexts switched between runs, a stamped tail takes
//! the same transfer into the same block, or the same exit, as the cell
//! tail of its cell, and leaves the control the same, whatever stamps
//! earlier runs left. Then the same while another thread changes the cell.
use super::super::*;
use super::Controlled;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::AtomicBool;
unsafe extern "C" {
    fn mmap(
        address: *mut c_void,
        bytes: usize,
        protection: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(address: *mut c_void, bytes: usize) -> i32;
}

const PAGE: usize = 4096;
const TAIL: usize = 16;
const PROBES: usize = 1024;
const REGION: usize = 2 * PAGE;
const BLOCKS: usize = 8;
const CONTEXTS: [u64; 3] = [
    5 << LOOKUP_SALT_BITS,
    9 << LOOKUP_SALT_BITS,
    13 << LOOKUP_SALT_BITS,
];
const KEYS: [u64; 2] = [block_key(0x8_0040_0000, 1), block_key(0x8_0040_0000, 2)];

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

struct Pages(*mut u8, usize);
// SAFETY: the mapping is only written before threads run it.
unsafe impl Send for Pages {}
// SAFETY: as above.
unsafe impl Sync for Pages {}
impl Drop for Pages {
    fn drop(&mut self) {
        // SAFETY: our mapping, nothing runs it any more.
        assert_eq!(unsafe { munmap(self.0.cast(), self.1) }, 0);
    }
}
fn pages(bytes: usize) -> Pages {
    // SAFETY: private anonymous memory, unmapped on drop.
    let base = unsafe { mmap(core::ptr::null_mut(), bytes, 7, 0x22, -1, 0) };
    assert_ne!(base as usize, usize::MAX);
    Pages(base.cast(), bytes)
}
fn put(pages: &Pages, offset: usize, bytes: &[u8]) {
    assert!(offset + bytes.len() <= pages.1);
    // SAFETY: inside the mapping; nothing runs it while it is written.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), pages.0.add(offset), bytes.len()) };
}

/// Blocks that return their marker in RAX and 99 in EDX.
fn blocks() -> Pages {
    let blocks = pages(PAGE);
    for block in 0..BLOCKS {
        let mut code = vec![0x48, 0xb8];
        code.extend((0x7700 + block as u64).to_le_bytes());
        code.extend([0xba, 99, 0, 0, 0, 0xc3]);
        put(&blocks, 64 * block, &code);
    }
    blocks
}

fn entry_of(blocks: &Pages, block: usize, pc: u64, key: u64) -> LookupEntry {
    LookupEntry {
        pc,
        key,
        entry: blocks.0 as u64 + 64 * block as u64,
        block: block as u32,
        targets: 0b1111,
    }
}

/// A region with `mov rax, rsi` and a tail at [`TAIL`], the BTYPE 0
/// probes at [`PROBES`].
fn region() -> Pages {
    let region = pages(REGION);
    put(&region, 0, &[0x48, 0x89, 0xf0, 0xe9]);
    put(&region, 4, &((TAIL - 8) as i32).to_le_bytes());
    put(&region, PROBES, &lookup_dispatcher(0).unwrap());
    region
}

/// Run the stub with `control` and its account: what it returned.
fn run(region: &Pages, control: &mut Controlled, target: u64) -> (u64, u64) {
    // SAFETY: the region holds the stub, a tail and probes with the block
    // ABI; they touch the frame's control, the tables and the blocks, which
    // outlive the call.
    let result = control.run(|frame| unsafe {
        crate::x86_64::native::enter_counted(region.0 as *const u8, frame, target, 0)
    });
    (result as u64, (result >> 64) as u64)
}

/// The stamped tail (`Some`, when the cell held an entry at the link) or
/// the cell tail of `site`'s cell, in `region`.
fn tail(
    region: &Pages,
    table: &LookupTable,
    site: u64,
    pc: u64,
    linked: Option<LookupEntry>,
    ran: u32,
) {
    let number = table.site_cell_number(site).unwrap();
    let cell = LookupTable::cell_slot(&table.cells, number) as *const Slot as u64;
    let at = region.0 as u64 + TAIL as u64;
    let probe = region.0 as u64 + (PROBES + CELL_PROBE_ENTRY) as u64;
    let stamping = region.0 as u64 + (PROBES + STAMPING_PROBE_ENTRY) as u64;
    let kind = ExitWord::from(ExitKind::Direct);
    let code = match linked {
        Some(linked) => stamped_tail(
            at,
            cell,
            number,
            pc,
            kind,
            ran,
            linked.block,
            linked.entry,
            stamping,
        )
        .unwrap()
        .to_vec(),
        None => cell_tail(at, cell, pc, kind, ran, probe).unwrap().to_vec(),
    };
    put(region, TAIL, &code);
}

/// Target PCs: two pages in each half.
fn pcs() -> [u64; 4] {
    [
        0x1_8000_0000,
        0x1_8000_1040,
        0xffff_fe00_1234_0010,
        0xffff_fe00_1235_0ff0,
    ]
}

#[test]
fn stamped_tails_transfer_as_their_cell_tails() {
    let pcs = pcs();
    let blocks = blocks();
    let (stamped, plain) = (region(), region());
    let mut table = LookupTable::with_entries(MIN_LOOKUP_ENTRIES);
    let mut itlb = LookupTable::itlb();
    let cells = table.stamped_cells();
    let stamps = table.new_stamps();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for (block, &pc) in pcs.iter().enumerate() {
        itlb.insert(
            itlb.page_slot(pc, CONTEXTS[half(pc)]),
            LookupEntry::page(pc & !0xfff, CONTEXTS[half(pc)], KEYS[0]),
        );
        table.insert(
            table.slot(pc, KEYS[0]),
            entry_of(&blocks, block, pc, KEYS[0]),
        );
    }
    // Each site: its target and the entry its cell held when it was linked.
    let mut sites: Vec<(u64, u64, Option<LookupEntry>)> = Vec::new();
    for (index, &pc) in pcs.iter().enumerate() {
        let site = 0x1000 + index as u64;
        let held = table.find(table.slot(pc, KEYS[0]), pc, KEYS[0]);
        table.link_hot_cell(site, pc, Some(held)).unwrap();
        sites.push((site, pc, Some(held)));
    }
    let mut contexts = [CONTEXTS[0], CONTEXTS[1]];
    let mut keys = alloc::collections::BTreeMap::new();
    for &pc in &pcs {
        keys.insert((pc & !0xfff, CONTEXTS[half(pc)]), KEYS[0]);
    }
    let mut refilled = 0u32;
    let (mut hit, mut entered, mut exited) = (0u32, 0u32, 0u32);
    for trial in 0..200_000u32 {
        match rng.below(12) {
            0..=1 => {
                // A fill, of the key the page last had in the context, or
                // after a TLBI of the page a new one, as page tables change.
                let pc = pcs[rng.below(4) as usize];
                let context = CONTEXTS[rng.below(3) as usize];
                let page = pc & !0xfff;
                let held = keys.entry((page, context)).or_insert(KEYS[0]);
                if rng.below(3) == 0 {
                    itlb.forget_range_where(page..=page, |entry| entry.key == context);
                    *held = KEYS[usize::from(rng.below(2) == 0)];
                }
                itlb.insert(
                    itlb.page_slot(pc, context),
                    LookupEntry::page(page, context, *held),
                );
            }
            2 => {
                let pc = pcs[rng.below(4) as usize] & !0xfff;
                itlb.forget_range_where(pc..=pc, |_| rng.below(2) == 0);
            }
            3 => {
                let pc = pcs[rng.below(4) as usize];
                let key = KEYS[usize::from(rng.below(3) == 0)];
                let entry = entry_of(&blocks, rng.below(BLOCKS as u64) as usize, pc, key);
                table.insert(table.slot(pc, key), entry);
            }
            4 => {
                let frame = key_frame(KEYS[rng.below(2) as usize]);
                table.forget_frames(frame..=frame, |_| rng.below(3) == 0);
            }
            5 => {
                // A relink, with what the table holds now if anything.
                let index = rng.below(sites.len() as u64) as usize;
                let pc = pcs[rng.below(4) as usize];
                let key = KEYS[rng.below(2) as usize];
                let held = table.find(table.slot(pc, key), pc, key);
                let current = (held.pc == pc && held.key == key).then_some(held);
                table.link_hot_cell(sites[index].0, pc, current).unwrap();
                sites[index] = (sites[index].0, pc, current);
            }
            6 => {
                // A context switch in one half.
                let at = rng.below(2) as usize;
                contexts[at] = CONTEXTS[rng.below(3) as usize];
            }
            7 if rng.below(40) == 0 => itlb.clear(),
            _ => {}
        }
        let (site, pc, linked) = sites[rng.below(sites.len() as u64) as usize];
        // A direct exit's target is its site's.
        let target = pc;
        let ran = 1 + rng.below(9) as u32;
        tail(&stamped, &table, site, pc, linked, ran);
        tail(&plain, &table, site, pc, None, ran);
        let mut base = Controlled {
            control: ChainControl {
                block: 7,
                contexts,
                table: table.address(),
                hits: 3,
                itlb: itlb.address(),
                masks: [table.mask(), itlb.mask()],
                salts: contexts.map(|context| itlb.salt(context)),
                stamps,
                cells,
                ..ChainControl::default()
            },
            account: Account::new([0, 1, 2, 5, 9][rng.below(5) as usize]).with_retired(100),
        };
        if rng.below(12) == 0 {
            base.interrupt();
        }
        // SAFETY: the table's stamps, which live.
        let hits = || unsafe { stamp_counts(stamps) }[StampCount::Hits as usize];
        let before = hits();
        let stamped_first = rng.below(2) == 0;
        let (mut a, mut b) = (base, base);
        let (ra, rb) = if stamped_first {
            let ra = run(&stamped, &mut a, target);
            (ra, run(&plain, &mut b, target))
        } else {
            let rb = run(&plain, &mut b, target);
            (run(&stamped, &mut a, target), rb)
        };
        if stamped_first && hits() != before {
            hit += 1;
        }
        // The one difference allowed: the cell probe missed a page this
        // ITLB put out for another (a capacity eviction, not a drop), and
        // the stamped tail entered the cell's block while the page tables
        // still map the page to the cell's key, as a refill would find.
        // A lower-half page is translated in the upper half's context too
        // (`translate`), where an entry of the cell's key may have stamped
        // the cell while the lower half's context took another key since:
        // a TLB holding both (a conflict) may give either.
        let page = pc & !0xfff;
        let candidates = match half(pc) {
            0 => &contexts[..],
            _ => &contexts[1..],
        };
        let translated = candidates.iter().find_map(|&context| {
            let resident = itlb.find(itlb.page_slot(pc, context), page, context);
            (resident.pc == page && resident.key == context).then_some(resident.entry)
        });
        let cell = table.site_cell(site).unwrap();
        let exit = (
            pc,
            u64::from(ExitWord::from(ExitKind::Direct).encoded() | ran << ExitWord::RAN_SHIFT),
        );
        // The stamp names the lower half's context alone, so for a
        // lower-half page it outlives a change of the upper half's: its
        // translation stays good until a TLBI grows the epoch.
        let stamped_in = match half(pc) {
            0 => &CONTEXTS[..],
            _ => &contexts[1..],
        };
        // The cell probe then exits, or takes the table's entry of the key
        // the ITLB holds now, which may be another block or the same one,
        // counted as a table probe's.
        let evicted = translated != Some(cell.key)
            && stamped_in
                .iter()
                .any(|&context| keys.get(&(page, context)) == Some(&cell.key))
            && (rb == exit || rb.1 == 99)
            && linked.is_some_and(|linked| linked.entry == cell.entry)
            && ra == (0x7700 + u64::from(cell.block), 99);
        if evicted {
            refilled += 1;
            continue;
        }
        assert_eq!(
            ra, rb,
            "trial {trial}: target {target:#x} linked {linked:?}"
        );
        // Only the cell probes count and sample their transfers.
        (a.heat, a.sampled, b.heat, b.sampled) = (0, 0, 0, 0);
        assert_eq!(a, b, "trial {trial}: the controls differ");
        if ra.1 == 99 {
            entered += 1;
        } else {
            exited += 1;
        }
    }
    // Stamp hits are few among the changes each trial makes, but there.
    assert!(
        hit > 500 && entered > 10_000 && exited > 10_000,
        "{hit} {entered} {exited} {refilled}"
    );
}

/// A stamped tail's stamp, its drops and its promotion.
#[test]
fn stamps_go_with_drops_contexts_and_cell_changes() {
    let pc = 0xffff_fe00_1234_0010_u64;
    let blocks = blocks();
    let region = region();
    let mut table = LookupTable::with_entries(MIN_LOOKUP_ENTRIES);
    let mut itlb = LookupTable::itlb();
    let cells = table.stamped_cells();
    let stamps = table.new_stamps();
    let context = CONTEXTS[1];
    itlb.insert(
        itlb.page_slot(pc, context),
        LookupEntry::page(pc & !0xfff, context, KEYS[0]),
    );
    let held = entry_of(&blocks, 3, pc, KEYS[0]);
    table.insert(table.slot(pc, KEYS[0]), held);
    table.link_hot_cell(0x1000, pc, Some(held)).unwrap();
    tail(&region, &table, 0x1000, pc, Some(held), 4);
    let mut control = Controlled {
        control: ChainControl {
            contexts: [CONTEXTS[0], context],
            table: table.address(),
            itlb: itlb.address(),
            masks: [table.mask(), itlb.mask()],
            salts: [CONTEXTS[0], context].map(|context| itlb.salt(context)),
            stamps,
            cells,
            ..ChainControl::default()
        },
        account: Account::new(100),
    };
    // SAFETY: the table's stamps, which live.
    let counts = || unsafe { stamp_counts(stamps) };
    let count = |was: [u64; STAMP_COUNTS], count: StampCount| {
        counts()[count as usize] - was[count as usize]
    };
    // A transfer into a block was a stamp's hit or a counted miss that
    // went through the cell probe, which counts it in the control.
    let through = |control: &mut Controlled, _: &LookupTable| {
        let (before, was) = (control.heat, counts());
        let result = run(&region, control, pc);
        let probed = control.heat != before;
        if result.1 == 99 {
            let missed = count(was, StampCount::Epoch)
                + count(was, StampCount::Context)
                + count(was, StampCount::Stopped);
            assert_eq!(count(was, StampCount::Hits), u64::from(!probed));
            assert_eq!(missed, u64::from(probed));
        }
        (result, probed)
    };
    // The first transfer goes through the cell probe and stamps; the next
    // hits the stamp.
    assert_eq!(through(&mut control, &table), ((0x7703, 99), true));
    assert_eq!(through(&mut control, &table), ((0x7703, 99), false));
    assert_eq!(
        (
            control.account.budget(),
            control.account.retired(),
            control.block
        ),
        (98, 8, 3)
    );
    assert_eq!(counts(), [1, 1, 0, 0, 1, 0, 0]);
    // A drop in the half: the probe again, which stamps again.
    itlb.forget_range_where(0..=0, |_| true);
    assert_eq!(through(&mut control, &table), ((0x7703, 99), false));
    itlb.insert(
        itlb.page_slot(pc + 0x1000, context),
        LookupEntry::page((pc + 0x1000) & !0xfff, context, KEYS[0]),
    );
    let next = (pc + 0x1000) & !0xfff;
    itlb.forget_range_where(next..=next, |_| true);
    assert_eq!(through(&mut control, &table), ((0x7703, 99), true));
    assert_eq!(through(&mut control, &table), ((0x7703, 99), false));
    // The page rekeyed: the probe finds no cell entry of the new key and
    // the table none either, so the exit returns.
    itlb.insert(
        itlb.page_slot(pc, context),
        LookupEntry::page(pc & !0xfff, context, KEYS[1]),
    );
    let word = u64::from(ExitWord::from(ExitKind::Direct).encoded() | 4 << ExitWord::RAN_SHIFT);
    assert_eq!(through(&mut control, &table), ((pc, word), false));
    itlb.insert(
        itlb.page_slot(pc, context),
        LookupEntry::page(pc & !0xfff, context, KEYS[0]),
    );
    assert_eq!(through(&mut control, &table), ((0x7703, 99), true));
    assert_eq!(through(&mut control, &table), ((0x7703, 99), false));
    // Another context, where the page has no entry: the probe's exit, and
    // no stamp; back: the stamp of the first still holds.
    control.contexts[1] = CONTEXTS[2];
    control.salts[1] = itlb.salt(CONTEXTS[2]);
    let was = counts();
    assert_eq!(through(&mut control, &table), ((pc, word), false));
    assert_eq!(count(was, StampCount::Context), 1);
    control.contexts[1] = context;
    control.salts[1] = itlb.salt(context);
    assert_eq!(through(&mut control, &table), ((0x7703, 99), false));
    // The cell takes another block of the PC: never the linked one again,
    // and no stamp while the cell differs from the link.
    table.insert(table.slot(pc, KEYS[0]), entry_of(&blocks, 5, pc, KEYS[0]));
    let was = counts();
    assert_eq!(through(&mut control, &table), ((0x7705, 99), true));
    assert_eq!(through(&mut control, &table), ((0x7705, 99), true));
    assert_eq!(count(was, StampCount::Changed), 2);
    assert_eq!(count(was, StampCount::Restamped), 0);
    // The table taking the entry the cell holds again changes nothing, so
    // the stamp holds.
    table.link_hot_cell(0x1000, pc, Some(held)).unwrap();
    table.insert(table.slot(pc, KEYS[0]), held);
    tail(&region, &table, 0x1000, pc, Some(held), 4);
    let was = counts();
    assert_eq!(run(&region, &mut control, pc), (0x7703, 99));
    table.insert(table.slot(pc, KEYS[0]), held);
    assert_eq!(run(&region, &mut control, pc), (0x7703, 99));
    assert_eq!(count(was, StampCount::Restamped), 1);
    assert_eq!(count(was, StampCount::Hits), 1);
    // No budget, then a pending interruption: the probe's exit, nothing
    // spent or counted.
    control.account = control.account.with_budget(0);
    let was = (counts(), control.account);
    assert_eq!(run(&region, &mut control, pc), (pc, word));
    assert_eq!(count(was.0, StampCount::Stopped), 1);
    assert_eq!(control.account, was.1);
    control.account = control.account.with_budget(10);
    control.interrupt();
    let was = (counts(), control.account);
    assert_eq!(run(&region, &mut control, pc), (pc, word));
    assert_eq!(count(was.0, StampCount::Stopped), 1);
    assert_eq!(control.account, was.1);
    control.acknowledge();
    // A cell past the stamped ones: one transfer in CELL_SAMPLE names its
    // cell, which names the exit's link.
    let address = table.link_cell(0x1000, pc, Some(held));
    let number = table.site_cell_number(0x1000).unwrap();
    assert!(number as usize >= STAMPED_CELLS);
    tail(&region, &table, 0x1000, pc, None, 4);
    control.account = control.account.with_budget(1000);
    control.heat = 0;
    control.sampled = 0;
    let link = CellLink {
        site: 0x1000,
        pc,
        retired: 4,
        word: ExitKind::Direct.into(),
        btype: 0,
    };
    table.note_link(number, link);
    for _ in 1..CELL_SAMPLE {
        assert_eq!(run(&region, &mut control, pc), (0x7703, 99));
    }
    assert_eq!(control.sampled, 0);
    assert_eq!(run(&region, &mut control, pc), (0x7703, 99));
    assert_eq!(control.sampled, address);
    assert_eq!(control.heat, u64::from(CELL_SAMPLE));
    assert_eq!(table.sampled_link(control.sampled), Some((number, link)));
}

/// While another thread retires and relinks the cell's block, a thread
/// running the stamped tail never enters a block after the change it has
/// seen: the cell's `live` word and the stamps go before the change ends.
/// A run that raced the change may also leave to the engine, its target,
/// word and account as the exit left them: a probe that finds the cell
/// empty or torn goes to the table, whose entry the next change may be
/// writing.
#[test]
fn a_cell_changed_on_another_core_ends_its_stamps_there() {
    let pc = 0x1_8000_0040_u64;
    let blocks = blocks();
    let region = region();
    let mut table = LookupTable::with_entries(MIN_LOOKUP_ENTRIES);
    let mut itlb = LookupTable::itlb();
    let cells = table.stamped_cells();
    let stamps = table.new_stamps();
    let context = CONTEXTS[0];
    itlb.insert(
        itlb.page_slot(pc, context),
        LookupEntry::page(pc & !0xfff, context, KEYS[0]),
    );
    let held = entry_of(&blocks, 1, pc, KEYS[0]);
    table.insert(table.slot(pc, KEYS[0]), held);
    table.link_hot_cell(0x1000, pc, Some(held)).unwrap();
    tail(&region, &table, 0x1000, pc, Some(held), 2);
    let (address, mask) = (table.address(), table.mask());
    let changed = AtomicBool::new(false);
    let done = AtomicBool::new(false);
    let finished = AtomicBool::new(false);
    let table = std::sync::Mutex::new(table);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for round in 0..2000u32 {
                if finished.load(Ordering::SeqCst) {
                    break;
                }
                let mut guard = table.lock().unwrap();
                // Retire block 1: the table and cell take block 2.
                let slot = guard.slot(pc, KEYS[0]);
                guard.insert(slot, entry_of(&blocks, 2, pc, KEYS[0]));
                changed.store(true, Ordering::SeqCst);
                drop(guard);
                while changed.load(Ordering::SeqCst) && !finished.load(Ordering::SeqCst) {
                    std::hint::spin_loop();
                }
                let mut guard = table.lock().unwrap();
                // Back to block 1, relinked as a new link would be.
                guard.insert(slot, held);
                guard.link_hot_cell(0x1000, pc, Some(held)).unwrap();
                let _ = round;
            }
            done.store(true, Ordering::SeqCst);
        });
        let mut control = Controlled {
            control: ChainControl {
                contexts: [context, CONTEXTS[1]],
                table: address,
                itlb: itlb.address(),
                masks: [mask, itlb.mask()],
                salts: [context, CONTEXTS[1]].map(|context| itlb.salt(context)),
                stamps,
                cells,
                ..ChainControl::default()
            },
            account: Account::default(),
        };
        // The writer stops waiting once this thread leaves, a failed
        // assertion included.
        struct Leaving<'a>(&'a AtomicBool);
        impl Drop for Leaving<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let _leaving = Leaving(&finished);
        let ran = 2;
        let left = (
            pc,
            u64::from(ExitWord::from(ExitKind::Direct).encoded() | ran << ExitWord::RAN_SHIFT),
        );
        let mut after = 0u32;
        while !done.load(Ordering::SeqCst) {
            // Relinks give a new cell number: the stamped tail follows.
            {
                let table = table.lock().unwrap();
                tail(&region, &table, 0x1000, pc, Some(held), ran);
            }
            let seen = changed.load(Ordering::SeqCst);
            control.account = Account::new(MAX_BUDGET);
            let result = run(&region, &mut control, pc);
            if seen {
                assert_eq!(result, (0x7702, 99), "a stale stamp entered block 1");
                after += 1;
                changed.store(false, Ordering::SeqCst);
            } else {
                let entered = result == (0x7701, 99) || result == (0x7702, 99);
                let unspent = control.account == Account::new(MAX_BUDGET);
                assert!(
                    entered || (result == left && unspent),
                    "{result:x?}, account {:?}",
                    control.account
                );
            }
        }
        assert!(after > 100, "{after}");
    });
}

/// What [`stall`]'s call runs: the other PE's work.
struct Meanwhile<'a>(&'a mut dyn FnMut());
extern "sysv64" fn meanwhile(work: *mut Meanwhile<'_>) {
    // SAFETY: `stall`'s caller keeps `work` while the region runs.
    (unsafe { &mut *work }.0)();
}

/// Have the stamping cell probe in `region` call `work` once it reaches the
/// `nth` `instruction` in it, between two instructions, as if this PE
/// stalled there while another ran `work`. The instruction moves to the
/// call's code, so it names nothing relative to its place.
fn stall(region: &Pages, instruction: [u8; 7], nth: usize, work: &mut Meanwhile<'_>) {
    const CALL: usize = PAGE + PAGE / 2;
    // The stamping cell probe ends the dispatcher.
    let dispatcher = lookup_dispatcher(0).unwrap();
    let probe = &dispatcher[STAMPING_PROBE_ENTRY..];
    let at = probe
        .windows(instruction.len())
        .enumerate()
        .filter(|(_, bytes)| *bytes == instruction)
        .map(|(at, _)| PROBES + STAMPING_PROBE_ENTRY + at)
        .nth(nth)
        .expect("the instruction in the probe");
    let jump = |from: usize, to: usize| {
        let mut jump = [0xe9, 0, 0, 0, 0];
        jump[1..].copy_from_slice(&(to as i32 - from as i32 - 5).to_le_bytes());
        jump
    };
    // push rax, rcx, rdx, rsi, rdi, r8, r9, r10, r11, rbp; mov rbp, rsp;
    // and rsp, -16; mov rdi, work; mov rax, meanwhile; call rax;
    // mov rsp, rbp; pops.
    let mut code = vec![
        0x50, 0x51, 0x52, 0x56, 0x57, 0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53, 0x55,
    ];
    code.extend([0x48, 0x89, 0xe5, 0x48, 0x83, 0xe4, 0xf0, 0x48, 0xbf]);
    code.extend((work as *mut Meanwhile<'_> as u64).to_le_bytes());
    code.extend([0x48, 0xb8]);
    code.extend((meanwhile as *const () as u64).to_le_bytes());
    code.extend([0xff, 0xd0, 0x48, 0x89, 0xec, 0x5d]);
    code.extend([
        0x41, 0x5b, 0x41, 0x5a, 0x41, 0x59, 0x41, 0x58, 0x5f, 0x5e, 0x5a, 0x59, 0x58,
    ]);
    code.extend(instruction);
    code.extend(jump(CALL + code.len(), at + instruction.len()));
    put(region, CALL, &code);
    put(region, at, &jump(at, CALL));
}

/// A PE stalled in the stamping cell probe, past its check of the cell,
/// while another releases the cell and links another exit, stamps no cell
/// that exit's tail names: this PE never translated its target, so the
/// transfer there leaves to the engine. A released cell that another exit
/// took at once would hold the first target's stamp, by which the tail
/// entered its block unchecked.
#[test]
fn a_cell_released_under_a_stalled_probe_vouches_for_no_other_exit() {
    let (old, new) = (0x1_8000_0040_u64, 0x1_8000_3040_u64);
    // The end of the probe's check of the cell, `test r11d, META_BUSY`, and
    // its two reads of the `live` word, `cmp dword [rdx + CELL_LIVE], 0`.
    let [busy, word] = [META_BUSY, CELL_LIVE as u32].map(u32::to_le_bytes);
    let checked = [0x41, 0xf7, 0xc3, busy[0], busy[1], busy[2], busy[3]];
    let live = [0x83, 0xba, word[0], word[1], word[2], word[3], 0];
    for (instruction, nth) in [(checked, 0), (live, 0), (live, 1)] {
        let blocks = blocks();
        let region = region();
        let mut table = LookupTable::with_entries(MIN_LOOKUP_ENTRIES);
        let mut itlb = LookupTable::itlb();
        let cells = table.stamped_cells();
        let stamps = table.new_stamps();
        let context = CONTEXTS[0];
        // This PE translates the first exit's target alone.
        itlb.insert(
            itlb.page_slot(old, context),
            LookupEntry::page(old & !0xfff, context, KEYS[0]),
        );
        let first = entry_of(&blocks, 1, old, KEYS[0]);
        let second = entry_of(&blocks, 2, new, KEYS[1]);
        table.insert(table.slot(old, KEYS[0]), first);
        table.insert(table.slot(new, KEYS[1]), second);
        table.link_hot_cell(0x1000, old, Some(first)).unwrap();
        tail(&region, &table, 0x1000, old, Some(first), 2);
        let mut control = Controlled {
            control: ChainControl {
                contexts: [context, CONTEXTS[1]],
                table: table.address(),
                itlb: itlb.address(),
                masks: [table.mask(), itlb.mask()],
                salts: [context, CONTEXTS[1]].map(|context| itlb.salt(context)),
                stamps,
                cells,
                ..ChainControl::default()
            },
            account: Account::new(MAX_BUDGET),
        };
        let mut calls = 0;
        let mut relink = || {
            calls += 1;
            table.release_cells(0x1000..=0x1000);
            table.link_hot_cell(0x2000, new, Some(second)).unwrap();
        };
        let mut work = Meanwhile(&mut relink);
        stall(&region, instruction, nth, &mut work);
        assert_eq!(run(&region, &mut control, old), (0x7701, 99));
        assert_eq!(calls, 1, "the probe stalled");
        // The new exit's transfer, with its own word and nothing spent.
        put(
            &region,
            PROBES,
            &lookup_dispatcher(0).expect("the probes, whole again"),
        );
        tail(&region, &table, 0x2000, new, Some(second), 3);
        control.account = Account::new(MAX_BUDGET);
        let word = ExitWord::from(ExitKind::Direct).encoded() | 3 << ExitWord::RAN_SHIFT;
        assert_eq!(
            run(&region, &mut control, new),
            (new, u64::from(word)),
            "entered a block this PE never translated, stalled at {nth} of {instruction:x?}"
        );
        assert_eq!(control.account, Account::new(MAX_BUDGET));
        // Once this PE translates it, the transfer enters its block.
        itlb.insert(
            itlb.page_slot(new, context),
            LookupEntry::page(new & !0xfff, context, KEYS[1]),
        );
        assert_eq!(run(&region, &mut control, new), (0x7702, 99));
    }
}

/// A PE stalled in the stamping cell probe while another changes the
/// cell's entry to a block of another key stamps it for neither: the cell
/// is not live again before that PE's grace, whatever tail its exit has, so
/// the transfer goes by this PE's own translation, as a cell probe's does. Live again
/// at once, the cell would hold the first entry's stamp, by which the tail
/// entered the second's block unchecked.
#[test]
fn a_cell_changed_under_a_stalled_probe_is_not_live_before_a_grace() {
    let pc = 0x1_8000_0040_u64;
    // The stalls of `a_cell_released_under_a_stalled_probe_vouches_for_no_other_exit`.
    let [busy, word] = [META_BUSY, CELL_LIVE as u32].map(u32::to_le_bytes);
    let checked = [0x41, 0xf7, 0xc3, busy[0], busy[1], busy[2], busy[3]];
    let live = [0x83, 0xba, word[0], word[1], word[2], word[3], 0];
    for (instruction, nth) in [(checked, 0), (live, 0), (live, 1)] {
        let blocks = blocks();
        let region = region();
        let mut table = LookupTable::with_entries(MIN_LOOKUP_ENTRIES);
        let mut itlb = LookupTable::itlb();
        let cells = table.stamped_cells();
        let stamps = table.new_stamps();
        let context = CONTEXTS[0];
        // This PE translates the page to the first entry's key.
        itlb.insert(
            itlb.page_slot(pc, context),
            LookupEntry::page(pc & !0xfff, context, KEYS[0]),
        );
        let first = entry_of(&blocks, 1, pc, KEYS[0]);
        let second = entry_of(&blocks, 2, pc, KEYS[1]);
        table.insert(table.slot(pc, KEYS[0]), first);
        table.link_hot_cell(0x1000, pc, Some(first)).unwrap();
        let number = table.site_cell_number(0x1000).unwrap();
        table.note_stamped(number);
        tail(&region, &table, 0x1000, pc, Some(first), 2);
        let mut control = Controlled {
            control: ChainControl {
                contexts: [context, CONTEXTS[1]],
                table: table.address(),
                itlb: itlb.address(),
                masks: [table.mask(), itlb.mask()],
                salts: [context, CONTEXTS[1]].map(|context| itlb.salt(context)),
                stamps,
                cells,
                ..ChainControl::default()
            },
            account: Account::new(MAX_BUDGET),
        };
        let mut revived = None;
        let mut change = || {
            table.insert(table.slot(pc, KEYS[1]), second);
            assert_eq!(table.site_cell(0x1000), Some(second));
            revived = Some(table.revive_stamped(number, second));
        };
        let mut work = Meanwhile(&mut change);
        stall(&region, instruction, nth, &mut work);
        assert_eq!(run(&region, &mut control, pc), (0x7701, 99));
        let revived = revived.expect("the probe stalled");
        // The exit's transfer by a tail of the second entry.
        put(
            &region,
            PROBES,
            &lookup_dispatcher(0).expect("the probes, whole again"),
        );
        tail(&region, &table, 0x1000, pc, Some(second), 3);
        control.account = Account::new(MAX_BUDGET);
        // Through the table: the block of the key this PE translates to.
        assert_eq!(
            run(&region, &mut control, pc),
            (0x7701, 99),
            "entered a block of another key, stalled at {nth} of {instruction:x?}"
        );
        assert!(!revived, "live again before a grace");
        // After the grace it is live, and still vouches for no key this PE
        // does not translate to.
        let era = table.end_change_era().expect("a change");
        assert!(!table.revive_stamped(number, second));
        table.settle_changes(era);
        assert!(table.revive_stamped(number, second));
        control.account = Account::new(MAX_BUDGET);
        assert_eq!(run(&region, &mut control, pc), (0x7701, 99));
        itlb.insert(
            itlb.page_slot(pc, context),
            LookupEntry::page(pc & !0xfff, context, KEYS[1]),
        );
        assert_eq!(run(&region, &mut control, pc), (0x7702, 99));
    }
}

/// Each change of a stamped cell waits for a grace of its own: one that
/// changes again, back to the entry it held even, is not live by an
/// earlier change's grace.
#[test]
fn a_cell_that_changes_again_waits_again() {
    let pc = 0x1_8000_0040_u64;
    let blocks = blocks();
    let mut table = LookupTable::with_entries(MIN_LOOKUP_ENTRIES);
    table.stamped_cells();
    let [first, second] = [0, 1].map(|at| entry_of(&blocks, at + 1, pc, KEYS[at]));
    table.link_hot_cell(0x1000, pc, Some(first)).unwrap();
    let number = table.site_cell_number(0x1000).unwrap();
    table.note_stamped(number);
    let change = |table: &mut LookupTable, entry: LookupEntry| {
        table.insert(table.slot(pc, entry.key), entry);
        assert_eq!(table.site_cell(0x1000), Some(entry));
        assert!(!table.stamped_live(number));
    };
    change(&mut table, second);
    let earlier = table.end_change_era().expect("a change");
    assert_eq!(table.end_change_era(), None, "no change since");
    change(&mut table, first);
    change(&mut table, second);
    table.settle_changes(earlier);
    assert!(!table.change_settled(number) && !table.revive_stamped(number, second));
    let later = table.end_change_era().expect("a change");
    table.settle_changes(later);
    assert!(table.revive_stamped(number, second) && table.stamped_live(number));
}

/// Every stamped cell's tail fits, whatever its number's displacement, the
/// instructions it ran and how far its block is.
#[test]
fn stamped_tails_fit_for_every_cell_number() {
    let max_ran = (1 << (u32::BITS - ExitWord::RAN_SHIFT)) - 1;
    for number in [0, 1, 7, 8, 255, 4096, STAMPED_CELLS as u32 - 1] {
        for (ran, entry) in [(1, 0x1_0400), (max_ran, 0x7000_0000)] {
            let tail = stamped_tail(
                0x1_0000,
                0x2_0000,
                number,
                0x3000,
                ExitKind::Direct,
                ran,
                7,
                entry,
                0x1_0800,
            );
            assert!(tail.is_some(), "cell {number} ran {ran}");
        }
    }
}
