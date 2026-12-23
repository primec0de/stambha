use super::super::Step;
use super::super::chip::{Advertiser, Chip};
use super::super::tests::{chip, complete, events, packet, status};
use super::super::{Bridge, Cause, DEADLINE as SLOW, LAST_DEADLINE, RESTARTS};
use super::*;
use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

const ADDRESS: [u8; 6] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x02];
const SECOND: u64 = FREQUENCY_HZ;
const MASK: u16 = 0x0c01;

fn reset() -> Vec<u8> {
    packet(RESET, &[])
}

fn mask() -> Vec<u8> {
    packet(MASK, &[0xff; 8])
}

fn answered(opcode: u16) -> Vec<u8> {
    complete(opcode, 1, 0, &[])
}

/// A bridge whose start-up's reset the controller answered.
fn started() -> Bridge {
    let mut bridge = Bridge::new(ADDRESS);
    chip(bridge.command(&reset(), 0));
    assert_eq!(
        events(bridge.chip_event(&answered(RESET), 0)),
        [answered(RESET)]
    );
    bridge
}

/// Has the controller refuse a command at `now`: the bridge falls back
/// with no answer owed.
fn refuse(bridge: &mut Bridge, now: u64) {
    chip(bridge.command(&mask(), now));
    let answer = events(bridge.chip_event(&complete(MASK, 1, 0x0c, &[]), now));
    assert_eq!(answer, [answered(MASK)]);
    assert_eq!(bridge.fallen().unwrap().cause, Cause::Refused(0x0c));
}

/// The guest's reset at `now` goes to the controller, which answers it 22
/// ms later.
fn lend(bridge: &mut Bridge, now: u64) {
    assert_eq!(chip(bridge.command(&reset(), now)), reset());
    let later = now + 22 * SECOND / 1000;
    let answer = events(bridge.chip_event(&answered(RESET), later));
    assert_eq!(answer, [answered(RESET)]);
    assert_eq!(bridge.fallen(), None);
}

/// The guest's reset at `now` is the shadow's.
fn modeled(bridge: &mut Bridge, now: u64) {
    assert_eq!(events(bridge.command(&reset(), now)), [answered(RESET)]);
    assert!(bridge.fallen().is_some());
}

/// The guest's reset at `now` goes to the controller, which never answers.
fn stall(bridge: &mut Bridge, now: u64) {
    chip(bridge.command(&reset(), now));
    assert!(events(bridge.advance(now + DEADLINE - 1)).is_empty());
    let answer = events(bridge.advance(now + DEADLINE));
    assert_eq!(answer, [answered(RESET)]);
    assert!(bridge.fallen().is_some());
}

fn notes(bridge: &mut Bridge) -> Vec<String> {
    let notes = bridge.take_notes().into_iter().map(|n| n.to_string());
    notes.filter(|n| n.starts_with("re-lend")).collect()
}

#[test]
fn a_new_sessions_reset_lends_the_controller_again() {
    let mut bridge = started();
    refuse(&mut bridge, SECOND);
    events(bridge.command(&mask(), 2 * SECOND));
    assert!(!bridge.forwards());
    // The guest waits for the reset's answer, and its next command with it.
    assert_eq!(chip(bridge.command(&reset(), 11 * SECOND)), reset());
    assert!(bridge.forwards() && bridge.fallen().is_some());
    assert!(bridge.command(&mask(), 11 * SECOND).is_empty());
    // What the controller had for the old session reaches nobody.
    for stale in [
        vec![0x01, 1, 0],
        vec![0x10, 1, 0x42],
        vec![0xff, 1, 0],
        answered(MASK),
        complete(0, 1, 0, &[])[..5].to_vec(),
    ] {
        assert!(
            bridge.chip_event(&stale, 11 * SECOND).is_empty(),
            "{stale:02x?}"
        );
    }
    assert!(!bridge.chip_acl(&[1, 0x20, 0, 0]));
    let steps = bridge.chip_event(&answered(RESET), 11 * SECOND + SECOND / 2);
    let [Step::Guest(answer), Step::Chip(next)] = &steps[..] else {
        panic!("the reset's answer and the next command: {steps:02x?}");
    };
    assert_eq!((answer, next.opcode()), (&answered(RESET), MASK));
    assert_eq!(bridge.fallen(), None);
    // Events pass again.
    events(bridge.chip_event(&answered(MASK), 12 * SECOND));
    assert_eq!(
        events(bridge.chip_event(&[0x01, 1, 0], 12 * SECOND)),
        [vec![1, 1, 0]]
    );
    let counters = bridge.counters();
    assert_eq!(
        (
            counters.fallbacks,
            counters.relends,
            counters.returns,
            counters.attempts
        ),
        (1, 1, 1, 1)
    );
    assert_eq!((counters.modeled, counters.modeled_resets), (1, 0));
    assert_eq!(
        notes(&mut bridge),
        [
            "re-lend: attempt 1 of 3: the guest's HCI Reset goes to the controller 10 s after \
             the model took over",
            "re-lend: attempt 1 of 3: the controller answered the HCI Reset in 500 ms, status \
             0x00: it is lent again"
        ]
    );
}

#[test]
fn a_reset_too_early_is_the_models_and_takes_no_attempt() {
    let mut bridge = started();
    refuse(&mut bridge, SECOND);
    modeled(&mut bridge, 2 * SECOND);
    modeled(&mut bridge, SECOND + WAITS[0] - 1);
    let counters = bridge.counters();
    assert_eq!((counters.attempts, counters.modeled_resets), (0, 2));
    assert!(notes(&mut bridge).is_empty());
    // The early ones moved nothing: the first eligible one lends.
    lend(&mut bridge, SECOND + WAITS[0]);
    assert_eq!(bridge.counters().attempts, 1);
}

/// Control Center's off is a reset that ends the session, its on the next
/// session's: one attempt at most, whichever of them is eligible.
#[test]
fn turning_bluetooth_off_and_on_takes_one_attempt() {
    // Both eligible: the first lends, the second is the lent controller's.
    let mut bridge = started();
    refuse(&mut bridge, 0);
    lend(&mut bridge, 20 * SECOND);
    assert_eq!(chip(bridge.command(&reset(), 25 * SECOND)), reset());
    events(bridge.chip_event(&answered(RESET), 25 * SECOND));
    chip(bridge.command(&mask(), 25 * SECOND));
    let counters = bridge.counters();
    assert_eq!((counters.attempts, counters.relends), (1, 1));
    assert_eq!((counters.restarts, counters.late_restarts), (0, 0));
    // The on while the off's reset is unanswered waits for it.
    let mut bridge = started();
    refuse(&mut bridge, 0);
    chip(bridge.command(&reset(), 20 * SECOND));
    assert!(bridge.command(&reset(), 21 * SECOND).is_empty());
    let steps = bridge.chip_event(&answered(RESET), 22 * SECOND);
    assert!(matches!(&steps[..], [Step::Guest(_), Step::Chip(c)] if c.opcode() == RESET));
    assert_eq!(bridge.counters().attempts, 1);
    // The off's attempt fails: the on is the model's, waiting or later.
    let mut bridge = started();
    refuse(&mut bridge, 0);
    chip(bridge.command(&reset(), 20 * SECOND));
    assert!(bridge.command(&reset(), 21 * SECOND).is_empty());
    let answers = events(bridge.advance(20 * SECOND + DEADLINE));
    assert_eq!(answers, [answered(RESET), answered(RESET)]);
    modeled(&mut bridge, 30 * SECOND);
    assert_eq!(bridge.counters().attempts, 1);
    // The off too early, the on eligible.
    let mut bridge = started();
    refuse(&mut bridge, 0);
    modeled(&mut bridge, 9 * SECOND);
    lend(&mut bridge, 12 * SECOND);
    assert_eq!(bridge.counters().attempts, 1);
}

#[test]
fn a_failed_attempt_leaves_the_model_and_the_attempts_run_out() {
    let mut bridge = started();
    refuse(&mut bridge, 0);
    let mut now = 0;
    for (attempt, wait) in WAITS.into_iter().enumerate() {
        modeled(&mut bridge, now + wait - 1);
        now += wait;
        if attempt == 1 {
            // Refused: at once, and the commands that waited are answered.
            chip(bridge.command(&reset(), now));
            assert!(bridge.command(&mask(), now).is_empty());
            let answers = events(bridge.chip_event(&complete(RESET, 1, 0x03, &[]), now));
            assert_eq!(answers, [answered(RESET), answered(MASK)]);
        } else {
            stall(&mut bridge, now);
            now += DEADLINE;
            // The late answer changes nothing.
            assert!(bridge.chip_event(&answered(RESET), now).is_empty());
        }
        assert_eq!(bridge.counters().attempts, attempt + 1);
    }
    modeled(&mut bridge, now + 100_000 * SECOND);
    assert_eq!(bridge.counters().returns, 4);
    // The first cause stays the one the log names.
    assert_eq!(bridge.fallen().unwrap().cause, Cause::Refused(0x0c));
    let notes = notes(&mut bridge);
    assert_eq!(notes.len(), 6);
    assert_eq!(
        notes[1],
        "re-lend: attempt 1 of 3 failed in 5000 ms, 5000 ms after its HCI Reset was sent: no \
         answer to 0x0c03; the model stays the guest's controller"
    );
    assert_eq!(
        notes[3],
        "re-lend: attempt 2 of 3 failed in 0 ms, 0 ms after its HCI Reset was sent: status 0x03 \
         where the model succeeds; the model stays the guest's controller"
    );
}

#[test]
fn ten_minutes_lent_with_no_fallback_give_every_attempt_back() {
    for (lent_for, attempts) in [(RESTORED - 1, 1), (RESTORED, 0)] {
        let mut bridge = started();
        refuse(&mut bridge, 0);
        chip(bridge.command(&reset(), 10 * SECOND));
        events(bridge.chip_event(&answered(RESET), 10 * SECOND));
        let now = 10 * SECOND + lent_for;
        refuse(&mut bridge, now);
        assert_eq!(bridge.counters().attempts, attempts);
        modeled(&mut bridge, now + WAITS[attempts] - 1);
        lend(&mut bridge, now + WAITS[attempts]);
    }
    // The model's own time gives nothing back.
    let mut bridge = started();
    refuse(&mut bridge, 0);
    stall(&mut bridge, 10 * SECOND);
    stall(&mut bridge, 2 * RESTORED);
    assert_eq!(bridge.counters().attempts, 2);
}

/// The bridge falls back at an HCI Reset the controller left unanswered:
/// its late answer, whenever it comes, is not the new reset's.
#[test]
fn a_stale_answer_is_never_the_new_resets() {
    let fallen = || {
        let mut bridge = started();
        chip(bridge.command(&reset(), 0));
        bridge.advance(SLOW);
        events(bridge.advance(LAST_DEADLINE));
        assert_eq!(bridge.fallen().unwrap().cause, Cause::Timeout);
        bridge
    };
    let now = LAST_DEADLINE + WAITS[0];
    let marker = packet(READ_BD_ADDR, &[]);
    let address = complete(READ_BD_ADDR, 1, 0, &[1, 2, 3, 4, 5, 6]);
    // It comes after the new session's reset: a read went first, whose
    // answer says every older one came.
    let mut bridge = fallen();
    assert_eq!(chip(bridge.command(&reset(), now)), marker);
    assert!(bridge.chip_event(&answered(RESET), now).is_empty());
    assert!(bridge.fallen().is_some());
    assert_eq!(chip(bridge.chip_event(&address, now)), reset());
    assert!(bridge.fallen().is_some());
    assert_eq!(
        events(bridge.chip_event(&answered(RESET), now + SECOND)),
        [answered(RESET)]
    );
    assert_eq!(bridge.fallen(), None);
    assert!(notes(&mut bridge)[0].ends_with(", 0x1009 before it, as an older reset is unanswered"));
    // It never comes: the same.
    let mut bridge = fallen();
    chip(bridge.command(&reset(), now));
    chip(bridge.chip_event(&address, now));
    events(bridge.chip_event(&answered(RESET), now));
    assert_eq!(bridge.fallen(), None);
    // It came while the bridge was fallen: the reset goes first.
    let mut bridge = fallen();
    assert!(
        bridge
            .chip_event(&answered(RESET), LAST_DEADLINE + 1)
            .is_empty()
    );
    lend(&mut bridge, now);
    // The marker and the reset have five seconds between them, and an
    // attempt's own late answer is stale for the next.
    let mut bridge = fallen();
    chip(bridge.command(&reset(), now));
    chip(bridge.chip_event(&address, now + 3 * SECOND));
    assert_eq!(events(bridge.advance(now + DEADLINE)), [answered(RESET)]);
    let again = now + DEADLINE + WAITS[1];
    assert_eq!(chip(bridge.command(&reset(), again)), marker);
    assert!(bridge.chip_event(&answered(RESET), again).is_empty());
    chip(bridge.chip_event(&address, again));
    events(bridge.chip_event(&answered(RESET), again));
    assert_eq!(bridge.fallen(), None);
    // The read itself is owed an answer: another marks.
    let mut bridge = started();
    chip(bridge.command(&marker, 0));
    bridge.advance(SLOW);
    events(bridge.advance(LAST_DEADLINE));
    stall(&mut bridge, now);
    let again = now + DEADLINE + WAITS[1];
    let other = packet(READ_BUFFER_SIZE, &[]);
    assert_eq!(chip(bridge.command(&reset(), again)), other);
    assert!(bridge.chip_event(&address, again).is_empty());
    assert!(bridge.chip_event(&answered(RESET), again).is_empty());
    let buffers = complete(READ_BUFFER_SIZE, 1, 0, &[0xfd, 3, 0, 4, 0, 0, 0]);
    assert_eq!(chip(bridge.chip_event(&buffers, again)), reset());
}

/// Every cause but a failed transport lends again, and another command's stale
/// answer is not the awaited reset's.
#[test]
fn each_cause_but_a_failed_transport_lends_again() {
    type Fall = fn(&mut Bridge);
    let causes: [(Fall, Cause); 5] = [
        (
            |b| {
                chip(b.command(&mask(), 0));
                b.advance(SLOW);
                b.advance(LAST_DEADLINE);
            },
            Cause::Timeout,
        ),
        (|b| refuse(b, 0), Cause::Refused(0x0c)),
        (
            |b| {
                chip(b.command(&mask(), 0));
                b.chip_event(&status(MASK, 1, 0), 0);
            },
            Cause::Malformed,
        ),
        (
            |b| {
                b.chip_event(&[0x10, 1, 0x42], 0);
            },
            Cause::HardwareError(0x42),
        ),
        (
            |b| {
                events(b.command(&packet(0x200b, &[0, 0x10, 0, 0x10, 0, 0, 0]), 0));
                chip(b.command(&packet(0x200c, &[1, 0]), 0));
                b.chip_event(&complete(0x200b, 1, 0x12, &[]), 0);
            },
            Cause::ScanRefused {
                step: 0x200b,
                status: 0x12,
            },
        ),
    ];
    for (fall, cause) in causes {
        let mut bridge = started();
        fall(&mut bridge);
        assert_eq!(bridge.fallen().map(|f| f.cause), Some(cause));
        let now = 20 * SECOND;
        chip(bridge.command(&reset(), now));
        assert!(bridge.chip_event(&answered(MASK), now).is_empty());
        events(bridge.chip_event(&answered(RESET), now));
        assert_eq!(bridge.fallen(), None, "{cause:?}");
    }
    let mut bridge = started();
    events(bridge.chip_failed(0));
    modeled(&mut bridge, 1000 * SECOND);
    // The transport fails while the bridge is fallen, or during an attempt.
    let mut bridge = started();
    refuse(&mut bridge, 0);
    assert!(bridge.chip_failed(SECOND).is_empty());
    modeled(&mut bridge, 1000 * SECOND);
    let mut bridge = started();
    refuse(&mut bridge, 0);
    chip(bridge.command(&reset(), 10 * SECOND));
    assert_eq!(events(bridge.chip_failed(11 * SECOND)), [answered(RESET)]);
    modeled(&mut bridge, 1000 * SECOND);
    assert_eq!(bridge.counters().attempts, 1);
}

/// bluetoothd rejecting the bring-up twice: one attempt, after a minute,
/// whose session's restarts are counted anew.
#[test]
fn restarted_lends_again_once_after_a_minute() {
    /// Sessions of a reset and a command from `now`, until the bridge falls.
    fn restart(bridge: &mut Bridge, now: u64) -> u64 {
        for restarts in 0.. {
            let steps = bridge.command(&mask(), now);
            if bridge.fallen().is_some() {
                assert_eq!(bridge.fallen().unwrap().cause, Cause::Restarted);
                return restarts;
            }
            chip(steps);
            events(bridge.chip_event(&answered(MASK), now));
            chip(bridge.command(&reset(), now));
            events(bridge.chip_event(&answered(RESET), now));
        }
        unreachable!()
    }
    let mut bridge = started();
    assert_eq!(restart(&mut bridge, 0), RESTARTS);
    modeled(&mut bridge, WAITS[0]);
    modeled(&mut bridge, RESTARTED_WAIT - 1);
    lend(&mut bridge, RESTARTED_WAIT);
    assert_eq!(bridge.counters().restarts, 0);
    let now = RESTARTED_WAIT + SECOND;
    assert_eq!(restart(&mut bridge, now), RESTARTS);
    modeled(&mut bridge, now + 100_000 * SECOND);
    assert_eq!(bridge.counters().attempts, 1);
}

/// A guest that resets its function while the reset is unanswered gave up
/// on it: the attempt failed, and its late answer is nobody's.
#[test]
fn a_guest_bus_reset_ends_the_attempt() {
    for bus in [Bridge::reset, Bridge::resync] {
        let mut bridge = started();
        refuse(&mut bridge, 0);
        chip(bridge.command(&reset(), 10 * SECOND));
        bridge.advance(14 * SECOND);
        bus(&mut bridge);
        assert!(!bridge.forwards() && !bridge.busy());
        assert!(notes(&mut bridge)[1].contains("4000 ms after its HCI Reset was sent: the guest"));
        modeled(&mut bridge, 15 * SECOND);
        assert!(bridge.chip_event(&answered(RESET), 15 * SECOND).is_empty());
        lend(&mut bridge, 14 * SECOND + WAITS[1]);
        assert_eq!(bridge.counters().attempts, 2);
    }
}

/// The scripted controller serves the new session whole: its connections
/// and scan are the new session's alone.
#[test]
fn the_new_session_scans_on_the_controller_again() {
    let mut bridge = started();
    let mut controller = Chip::new();
    controller.advertisers = vec![Advertiser::new(1, "mouse")];
    refuse(&mut bridge, 0);
    let mut run = |bridge: &mut Bridge, command: &[u8], now: u64| {
        let mut steps = bridge.command(command, now);
        let mut answers = Vec::new();
        while !steps.is_empty() {
            let mut next = Vec::new();
            for step in steps {
                match step {
                    Step::Guest(event) => answers.push(event),
                    Step::Chip(command) => {
                        for event in controller.command(command.bytes()) {
                            next.extend(bridge.chip_event(&event, now));
                        }
                    }
                    Step::ChipAcl(data) => panic!("{data:02x?}"),
                }
            }
            steps = next;
        }
        answers
    };
    let now = 10 * SECOND;
    run(&mut bridge, &reset(), now);
    assert_eq!(bridge.fallen(), None);
    run(
        &mut bridge,
        &packet(0x200b, &[0, 0x10, 0, 0x10, 0, 0, 0]),
        now,
    );
    run(&mut bridge, &packet(0x200c, &[1, 0]), now);
    assert_eq!(bridge.fallen(), None);
    assert!(bridge.counters().le_scan.is_some());
}

/// `--bluetooth-fallback-at`: the fallback it forces, a command in flight or
/// not, is a Timeout's, once, and the next eligible reset lends again.
#[test]
fn a_forced_fallback_is_a_timeouts_and_lends_again() {
    let mut bridge = started();
    assert!(events(bridge.force_fallback(SECOND).unwrap()).is_empty());
    assert_eq!(bridge.fallen().unwrap().cause, Cause::Timeout);
    assert_eq!(bridge.force_fallback(SECOND), None);
    modeled(&mut bridge, 2 * SECOND);
    lend(&mut bridge, SECOND + WAITS[0]);
    // The guest gets the command in flight's answer from the shadow.
    let mut bridge = started();
    chip(bridge.command(&mask(), 0));
    let answer = events(bridge.force_fallback(SECOND).unwrap());
    assert_eq!(answer, [answered(MASK)]);
    assert!(bridge.chip_event(&answered(MASK), SECOND).is_empty());
    lend(&mut bridge, SECOND + WAITS[0]);
    assert_eq!(bridge.force_fallback(20 * SECOND).map(events), Some(vec![]));
}
