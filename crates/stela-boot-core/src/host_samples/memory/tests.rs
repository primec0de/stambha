use super::super::{EXITS, FETCH, HOST, SAMPLED, SCHEDULE};
use super::*;
use alloc::{vec, vec::Vec};

/// `body`, then INT3 up to the next 16-byte boundary.
fn filled(mut body: Vec<u8>) -> Vec<u8> {
    body.resize(body.len().next_multiple_of(16), INT3);
    body
}

#[test]
fn a_routine_ends_where_its_fill_starts() {
    let next = [0x56; 32];
    for bytes in (1..80usize).filter(|bytes| bytes % 16 != 0) {
        let mut code = filled(vec![0x90; bytes]);
        code.extend(next);
        assert_eq!(extent(&code), Some(bytes));
    }
    // An INT3 byte inside a block (an immediate) is no fill.
    let mut body = vec![0x90; 40];
    body[7] = INT3;
    assert_eq!(extent(&filled(body)), Some(40));
    // No fill in reach, and no whole block.
    assert_eq!(extent(&[0x90; 64]), None);
    assert_eq!(extent(&[INT3; 15]), None);
}

#[test]
fn the_function_memcmp_calls_is_found_by_its_call() {
    let call = |at: usize, target: i64, bytes: usize| {
        let mut code = vec![0x90; bytes];
        code[at] = CALL;
        let relative = (target - at as i64 - 5) as i32;
        code[at + 1..at + 5].copy_from_slice(&relative.to_le_bytes());
        code
    };
    assert_eq!(tail_call(&call(106, 0xddd0, 209)), Some(0xddd0));
    assert_eq!(tail_call(&call(106, -0x4000, 209)), Some(-0x4000));
    // The end of the code still holds a whole call.
    assert_eq!(tail_call(&call(204, 0x100, 209)), Some(0x100));
    // Not a function's start, and a target inside the code.
    assert_eq!(tail_call(&call(106, 0xddd4, 209)), None);
    assert_eq!(tail_call(&call(106, 32, 209)), None);
    assert_eq!(tail_call(&[0x90; 209]), None);
}

#[test]
fn addresses_take_the_routine_that_holds_them() {
    let routines = Routines {
        spans: [
            (0x1000, 53),
            (0x1040, 121),
            (0x10c0, 0),
            (0xf20, 209),
            (0x9000, 396),
        ],
    };
    for (rip, expected) in [
        (0xfff, None),
        (0x1000, Some(0)),
        (0x1034, Some(0)),
        (0x1035, None),
        (0x1040, Some(1)),
        // A routine whose end was not found takes nothing.
        (0x10c0, None),
        (0xf20, Some(MEMCMP)),
        // The function memcmp calls.
        (0x9000, Some(MEMCMP)),
        (0x918b, Some(MEMCMP)),
        (0x918c, None),
    ] {
        assert_eq!(routines.at(rip), expected, "{rip:#x}");
    }
}

#[test]
fn lines_show_each_routine_by_its_caller() {
    let exit_names = ["e"; EXIT_SLOTS];
    // Cycles, instructions.
    let mut counts: Counts = [[0; SAMPLED]; CLASSES];
    counts[SCHEDULE] = [40_000, 10_000];
    counts[FETCH] = [60_000, 90_000];
    let mut memory = [[[0; SAMPLED]; CLASSES]; ROUTINES];
    memory[0][FETCH] = [1_500, 300];
    memory[0][EXITS + 2] = [250, 0];
    memory[2][SCHEDULE] = [10, 9];
    memory[MEMCMP][HOST] = [9, 10];
    // Under 0.01% of both: in the totals alone.
    memory[1][HOST] = [9, 9];
    assert_eq!(
        memory_shares(&memory, &counts, &exit_names),
        " mem=0.32/1.77 memcpy=0.30/1.75 memmove=0.00/0.00 memset=0.00/0.01 \
         memcmp=0.01/0.00 sch:memset=0.00/0.01 fetch:memcpy=0.30/1.50 \
         x:e:memcpy=0.00/0.25 host:memcmp=0.01/0.00"
    );
    assert_eq!(
        memory_shares(
            &[[[0; SAMPLED]; CLASSES]; ROUTINES],
            &[[0; SAMPLED]; CLASSES],
            &exit_names
        ),
        " mem=0.00/0.00 memcpy=0.00/0.00 memmove=0.00/0.00 memset=0.00/0.00 \
         memcmp=0.00/0.00"
    );
}
