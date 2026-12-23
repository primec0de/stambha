//! stela.efi's memcpy, memmove, memset and memcmp, which the compiler calls
//! for copies, fills and compares it does not write in line, in place of
//! `compiler_builtins`' three string instructions a call. On an i5-8350U
//! those cost about 190 cycles for any size to 256 bytes, and more
//! backwards, because each string instruction starts slowly.
//!
//! - Up to 32 bytes, every load comes before every store, so one path serves
//!   any overlap. Up to [`STRING_BYTES`] a loop moves 32 bytes a turn.
//! - From [`STRING_BYTES`] one `rep movsb` or `rep stosb` does it all on a
//!   processor with Enhanced REP MOVSB/STOSB (ERMS, CPUID.7.0:EBX bit 9:
//!   Intel's optimization manual 3.7.6). Without it, and until
//!   [`detect_fast_strings`] has asked, `rep movsq` or `rep stosq` does, and
//!   the last 8 bytes on their own.
//! - memmove loops from the end when the destination starts inside the source
//!   (a string instruction with the direction flag set moves an element at a
//!   time), and forwards when it starts less than 64 bytes before it, which
//!   the string instructions' fast path does not take.
//!
//! They use general registers alone. The guest's vector registers stay live
//! in the processor's while the engine runs, so no routine here may name an
//! xmm, ymm or zmm register.
//!
//! Each routine starts on 16 bytes and ends in INT3, as `PES MEM` finds it
//! (`host_samples::memory`). The UEFI image gives them their C names, which
//! `compiler_builtins`' weak ones give way to; elsewhere they have names of
//! their own and the tests call them, in the image's calling convention.
use core::{
    arch::{global_asm, x86_64::__cpuid_count},
    ffi::c_void,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};

/// The size from which one string instruction copies or fills.
pub const STRING_BYTES: usize = 384;

/// Whether `rep movsb` and `rep stosb` are fast here.
static FAST_STRINGS: AtomicBool = AtomicBool::new(false);

/// Lets the routines use `rep movsb` and `rep stosb` where the processor has
/// ERMS. A processor whose fast strings are switched off
/// (IA32_MISC_ENABLE bit 0) does not enumerate it. Each copy of the image
/// that runs has to ask.
pub fn detect_fast_strings() -> bool {
    const FEATURES: u32 = 7;
    const ERMS: u32 = 1 << 9;
    let erms = __cpuid_count(0, 0).eax >= FEATURES && __cpuid_count(FEATURES, 0).ebx & ERMS != 0;
    FAST_STRINGS.store(erms, Relaxed);
    erms
}

#[cfg(target_os = "uefi")]
macro_rules! name {
    ($name:literal) => {
        $name
    };
}
#[cfg(not(target_os = "uefi"))]
macro_rules! name {
    ($name:literal) => {
        concat!("stela_", $name)
    };
}

/// A routine's start: its symbol, on 16 bytes.
macro_rules! start {
    ($name:literal) => {
        concat!(
            ".p2align 4, 0xcc\n",
            ".globl ",
            name!($name),
            "\n",
            name!($name),
            ":\n"
        )
    };
}

/// Copies the `r8` bytes, at most 32, at `rdx` to `rcx`, and returns.
macro_rules! copy_short {
    () => {
        "
        cmp r8d, 16
        jb 21f
        mov r9, [rdx]
        mov r10, [rdx + 8]
        mov r11, [rdx + r8 - 16]
        mov rdx, [rdx + r8 - 8]
        mov [rcx], r9
        mov [rcx + 8], r10
        mov [rcx + r8 - 16], r11
        mov [rcx + r8 - 8], rdx
        ret
    21:
        cmp r8d, 8
        jb 22f
        mov r9, [rdx]
        mov r10, [rdx + r8 - 8]
        mov [rcx], r9
        mov [rcx + r8 - 8], r10
        ret
    22:
        cmp r8d, 4
        jb 23f
        mov r9d, [rdx]
        mov r10d, [rdx + r8 - 4]
        mov [rcx], r9d
        mov [rcx + r8 - 4], r10d
        ret
    23:
        cmp r8d, 2
        jb 24f
        movzx r9d, word ptr [rdx]
        movzx r10d, word ptr [rdx + r8 - 2]
        mov [rcx], r9w
        mov [rcx + r8 - 2], r10w
        ret
    24:
        test r8d, r8d
        je 25f
        movzx r9d, byte ptr [rdx]
        mov [rcx], r9b
    25:
        ret
        "
    };
}

/// Copies the `r8` bytes at `rdx` to `rcx`, which `rax` holds too, upwards
/// with string instructions, and returns.
macro_rules! copy_string {
    () => {
        "
        mov r10, rsi
        mov r11, rdi
        mov rsi, rdx
        mov rdi, rcx
        cmp byte ptr [rip + {fast}], 0
        je 31f
        mov rcx, r8
        rep movsb
        mov rsi, r10
        mov rdi, r11
        ret
    31:
        mov r9, [rdx + r8 - 8]
        lea rcx, [r8 - 1]
        shr rcx, 3
        rep movsq
        mov [rax + r8 - 8], r9
        mov rsi, r10
        mov rdi, r11
        ret
        "
    };
}

global_asm!(
    ".text",
    // memcpy(rcx: to, rdx: from, r8: bytes) -> rax: to
    start!("memcpy"),
    "
        mov rax, rcx
        cmp r8, 32
        ja 11f
    ",
    copy_short!(),
    "
        .p2align 4
    11:
        cmp r8, {string}
        jae 13f
        mov r9, [rdx + r8 - 32]
        mov r10, [rdx + r8 - 24]
        mov [rcx + r8 - 32], r9
        mov [rcx + r8 - 24], r10
        mov r9, [rdx + r8 - 16]
        mov r10, [rdx + r8 - 8]
        mov [rcx + r8 - 16], r9
        mov [rcx + r8 - 8], r10
        sub r8, 32
        .p2align 4
    12:
        mov r9, [rdx]
        mov r10, [rdx + 8]
        mov [rcx], r9
        mov [rcx + 8], r10
        mov r9, [rdx + 16]
        mov r10, [rdx + 24]
        mov [rcx + 16], r9
        mov [rcx + 24], r10
        add rdx, 32
        add rcx, 32
        sub r8, 32
        ja 12b
        ret
    13:
    ",
    copy_string!(),
    "int3",
    // memmove(rcx: to, rdx: from, r8: bytes) -> rax: to
    start!("memmove"),
    "
        mov rax, rcx
        cmp r8, 32
        ja 11f
    10:
    ",
    copy_short!(),
    "
        .p2align 4
    11:
        mov r9, rcx
        sub r9, rdx
        cmp r9, r8
        jb 14f
        cmp r8, {string}
        jae 13f
    15:
        sub r8, 32
        .p2align 4
    12:
        mov r9, [rdx]
        mov r10, [rdx + 8]
        mov [rcx], r9
        mov [rcx + 8], r10
        mov r9, [rdx + 16]
        mov r10, [rdx + 24]
        mov [rcx + 16], r9
        mov [rcx + 24], r10
        add rdx, 32
        add rcx, 32
        sub r8, 32
        ja 12b
        add r8, 32
        jmp 10b
        .p2align 4
    14:
        mov r9, [rdx + r8 - 8]
        mov r10, [rdx + r8 - 16]
        mov [rcx + r8 - 8], r9
        mov [rcx + r8 - 16], r10
        mov r9, [rdx + r8 - 24]
        mov r10, [rdx + r8 - 32]
        mov [rcx + r8 - 24], r9
        mov [rcx + r8 - 32], r10
        sub r8, 32
        cmp r8, 32
        ja 14b
        jmp 10b
    13:
        neg r9
        cmp r9, 64
        jb 15b
    ",
    copy_string!(),
    "int3",
    // memset(rcx: to, dl: byte, r8: bytes) -> rax: to
    start!("memset"),
    "
        mov rax, rcx
        movzx edx, dl
        movabs r9, 0x0101010101010101
        imul r9, rdx
        cmp r8, 32
        ja 11f
        cmp r8d, 16
        jb 21f
        mov [rcx], r9
        mov [rcx + 8], r9
        mov [rcx + r8 - 16], r9
        mov [rcx + r8 - 8], r9
        ret
    21:
        cmp r8d, 8
        jb 22f
        mov [rcx], r9
        mov [rcx + r8 - 8], r9
        ret
    22:
        cmp r8d, 4
        jb 23f
        mov [rcx], r9d
        mov [rcx + r8 - 4], r9d
        ret
    23:
        cmp r8d, 2
        jb 24f
        mov [rcx], r9w
        mov [rcx + r8 - 2], r9w
        ret
    24:
        test r8d, r8d
        je 25f
        mov [rcx], r9b
    25:
        ret
        .p2align 4
    11:
        cmp r8, {string}
        jae 13f
        mov [rcx + r8 - 32], r9
        mov [rcx + r8 - 24], r9
        mov [rcx + r8 - 16], r9
        mov [rcx + r8 - 8], r9
        sub r8, 32
        .p2align 4
    12:
        mov [rcx], r9
        mov [rcx + 8], r9
        mov [rcx + 16], r9
        mov [rcx + 24], r9
        add rcx, 32
        sub r8, 32
        ja 12b
        ret
    13:
        mov r10, rax
        mov r11, rdi
        mov rdi, rcx
        mov rax, r9
        cmp byte ptr [rip + {fast}], 0
        je 31f
        mov rcx, r8
        rep stosb
        mov rdi, r11
        mov rax, r10
        ret
    31:
        mov [rcx + r8 - 8], r9
        lea rcx, [r8 - 1]
        shr rcx, 3
        rep stosq
        mov rdi, r11
        mov rax, r10
        ret
        int3
    ",
    // memcmp(rcx: one, rdx: other, r8: bytes) -> eax: the order of the first
    // bytes that differ, as unsigned
    start!("memcmp"),
    "
        cmp r8, 8
        jb 21f
        sub r8, 8
        xor r9d, r9d
        .p2align 4
    12:
        mov rax, [rcx + r9]
        mov r10, [rdx + r9]
        cmp rax, r10
        jne 13f
        add r9, 8
        cmp r9, r8
        jb 12b
        mov rax, [rcx + r8]
        mov r10, [rdx + r8]
        cmp rax, r10
        jne 13f
        xor eax, eax
        ret
    13:
        bswap rax
        bswap r10
        cmp rax, r10
        sbb eax, eax
        or eax, 1
        ret
    21:
        cmp r8d, 4
        jb 22f
        mov eax, [rcx]
        mov r9d, [rcx + r8 - 4]
        shl r9, 32
        or rax, r9
        mov r10d, [rdx]
        mov r11d, [rdx + r8 - 4]
        shl r11, 32
        or r10, r11
        cmp rax, r10
        jne 13b
        xor eax, eax
        ret
    22:
        test r8d, r8d
        je 23f
        movzx eax, byte ptr [rcx]
        movzx r10d, byte ptr [rdx]
        sub eax, r10d
        jne 24f
        mov r9d, r8d
        shr r9d, 1
        movzx eax, byte ptr [rcx + r9]
        movzx r10d, byte ptr [rdx + r9]
        sub eax, r10d
        jne 24f
        movzx eax, byte ptr [rcx + r8 - 1]
        movzx r10d, byte ptr [rdx + r8 - 1]
        sub eax, r10d
    24:
        ret
    23:
        xor eax, eax
        ret
        int3
        .p2align 4, 0xcc
    ",
    fast = sym FAST_STRINGS,
    string = const STRING_BYTES,
);

/// The routines, in the calling convention `abi`: win64, which is the C one
/// on the UEFI target.
macro_rules! declare {
    ($abi:literal) => {
        unsafe extern $abi {
            #[cfg_attr(not(target_os = "uefi"), link_name = "stela_memcpy")]
            pub fn memcpy(to: *mut c_void, from: *const c_void, bytes: usize) -> *mut c_void;
            #[cfg_attr(not(target_os = "uefi"), link_name = "stela_memmove")]
            pub fn memmove(to: *mut c_void, from: *const c_void, bytes: usize) -> *mut c_void;
            #[cfg_attr(not(target_os = "uefi"), link_name = "stela_memset")]
            pub fn memset(to: *mut c_void, byte: i32, bytes: usize) -> *mut c_void;
            #[cfg_attr(not(target_os = "uefi"), link_name = "stela_memcmp")]
            pub fn memcmp(one: *const c_void, other: *const c_void, bytes: usize) -> i32;
        }
    };
}
#[cfg(target_os = "uefi")]
declare!("C");
#[cfg(not(target_os = "uefi"))]
declare!("win64");

#[cfg(test)]
mod tests;
