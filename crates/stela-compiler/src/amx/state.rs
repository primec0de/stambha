//! The AMX register file: eight X rows, eight Y rows and a 64-row Z grid of
//! 64 bytes each (corsix/amx `RegisterFile.md`). Native kernels address it by
//! these fixed byte offsets.

/// Bytes per X, Y or Z row.
pub const ROW_BYTES: usize = 64;
pub const X_ROWS: usize = 8;
pub const Y_ROWS: usize = 8;
pub const Z_ROWS: usize = 64;
/// X and Y are each a 512-byte circular buffer.
pub const POOL_BYTES: usize = X_ROWS * ROW_BYTES;
pub const X_OFFSET: usize = 0;
pub const Y_OFFSET: usize = X_OFFSET + POOL_BYTES;
pub const Z_OFFSET: usize = Y_OFFSET + POOL_BYTES;
pub const REGISTER_BYTES: usize = Z_OFFSET + Z_ROWS * ROW_BYTES;

/// One thread's live AMX registers. Disabled state has no register file.
#[repr(C, align(128))]
#[derive(Clone, PartialEq, Eq)]
pub struct AmxRegisters {
    pub x: [[u8; ROW_BYTES]; X_ROWS],
    pub y: [[u8; ROW_BYTES]; Y_ROWS],
    pub z: [[u8; ROW_BYTES]; Z_ROWS],
}

impl AmxRegisters {
    /// The state `set` establishes.
    pub const fn zeroed() -> Self {
        Self {
            x: [[0; ROW_BYTES]; X_ROWS],
            y: [[0; ROW_BYTES]; Y_ROWS],
            z: [[0; ROW_BYTES]; Z_ROWS],
        }
    }

    /// The 64 X bytes at a pool byte offset, wrapping at 512 (`load_xy_reg`).
    pub fn x_operand(&self, offset: u64) -> [u8; ROW_BYTES] {
        pool_row(&self.x, offset)
    }

    /// The 64 Y bytes at a pool byte offset, wrapping at 512.
    pub fn y_operand(&self, offset: u64) -> [u8; ROW_BYTES] {
        pool_row(&self.y, offset)
    }

    pub fn as_bytes(&self) -> &[u8; REGISTER_BYTES] {
        // SAFETY: repr(C) with only u8 arrays: no padding, and the size is
        // REGISTER_BYTES (checked below).
        unsafe { &*(self as *const Self).cast() }
    }

    pub fn as_bytes_mut(&mut self) -> &mut [u8; REGISTER_BYTES] {
        // SAFETY: as above; every byte pattern is a valid register file.
        unsafe { &mut *(self as *mut Self).cast() }
    }
}

impl core::fmt::Debug for AmxRegisters {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AmxRegisters").finish_non_exhaustive()
    }
}

/// The 64 bytes at `offset` in a 512-byte circular pool. A row that does not
/// wrap, as most do not, is one copy of a fixed size, which compiles to
/// moves in line: a copy of a length known only at run time calls `memcpy`,
/// whose string instructions on the UEFI target take over a hundred cycles
/// even for no bytes. A row that wraps is read byte by byte, for the same
/// reason.
pub(crate) fn pool_row(pool: &[[u8; ROW_BYTES]; 8], offset: u64) -> [u8; ROW_BYTES] {
    match pool_row_in_place(pool, offset) {
        Some(row) => *row,
        None => {
            let flat = pool.as_flattened();
            let start = offset as usize % POOL_BYTES;
            core::array::from_fn(|byte| flat[(start + byte) % POOL_BYTES])
        }
    }
}

/// [`pool_row`] where it lies in the pool; `None` where it wraps.
pub(crate) fn pool_row_in_place(
    pool: &[[u8; ROW_BYTES]; 8],
    offset: u64,
) -> Option<&[u8; ROW_BYTES]> {
    pool.as_flattened()[offset as usize % POOL_BYTES..].first_chunk()
}

const _: () = assert!(size_of::<AmxRegisters>() == REGISTER_BYTES);
const _: () = assert!(core::mem::offset_of!(AmxRegisters, y) == Y_OFFSET);
const _: () = assert!(core::mem::offset_of!(AmxRegisters, z) == Z_OFFSET);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_view_follows_the_published_layout() {
        let mut registers = AmxRegisters::zeroed();
        registers.x[7][63] = 1;
        registers.y[0][0] = 2;
        registers.z[63][63] = 3;
        let bytes = registers.as_bytes();
        assert_eq!(bytes.len(), 5 * 1024);
        assert_eq!(bytes[POOL_BYTES - 1], 1);
        assert_eq!(bytes[Y_OFFSET], 2);
        assert_eq!(bytes[REGISTER_BYTES - 1], 3);
        registers.as_bytes_mut()[Z_OFFSET] = 4;
        assert_eq!(registers.z[0][0], 4);
        // Operands wrap around the 512-byte pools.
        let x = registers.x_operand(POOL_BYTES as u64 - 1);
        assert_eq!((x[0], x[1]), (1, 0));
        assert_eq!(registers.y_operand(POOL_BYTES as u64 - 64)[0], 0);
        assert_eq!(registers.y_operand(POOL_BYTES as u64 - 63)[63], 2);
    }

    /// Every offset of both pools, and offsets past them, which wrap: byte
    /// `i` of the operand is byte `(offset + i) % 512` of its own pool.
    #[test]
    fn operands_read_every_offset_of_their_pool() {
        let mut registers = AmxRegisters::zeroed();
        // Period 251, a prime, so no two rows and no wrap look alike.
        let x = |byte: usize| (byte % 251) as u8;
        let y = |byte: usize| !x(byte);
        for byte in 0..POOL_BYTES {
            registers.x.as_flattened_mut()[byte] = x(byte);
            registers.y.as_flattened_mut()[byte] = y(byte);
        }
        for offset in (0..2 * POOL_BYTES as u64).chain([u64::MAX - 511, u64::MAX]) {
            let start = (offset % POOL_BYTES as u64) as usize;
            let (row_x, row_y) = (registers.x_operand(offset), registers.y_operand(offset));
            for byte in 0..ROW_BYTES {
                let at = (start + byte) & 0x1ff;
                assert_eq!(row_x[byte], x(at), "x byte {byte} at offset {offset}");
                assert_eq!(row_y[byte], y(at), "y byte {byte} at offset {offset}");
            }
        }
    }
}
