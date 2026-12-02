//! All shared bytes in the exported concurrent profile must be accessed via
//! this runtime. Ordinary shared racing C accesses and MMIO are outside it.
use std::sync::{
    atomic::{fence, Ordering},
    Mutex,
};
static ATOMIC_MEMORY: Mutex<()> = Mutex::new(());
#[repr(C)]
pub struct AtomicOutcome {
    pub old: u64,
    pub error: u32,
    pub reserved: u32,
}
/// Perform one little-endian indivisible RMW, including unaligned/split regions.
/// # Safety
/// `positions` addresses width/8 readable pointer slots. Each slot points to a
/// valid writable byte for this call. All concurrent accesses to those bytes
/// must use this runtime; no racing ordinary C/Rust accesses are permitted.
#[no_mangle]
pub unsafe extern "C" fn lithosphere_atomic_v1(
    operation: u32,
    width: u32,
    positions: *const *mut u8,
    operand: u64,
    expected: u64,
) -> AtomicOutcome {
    let bad = || AtomicOutcome {
        old: 0,
        error: 1,
        reserved: 0,
    };
    if operation > 2 || !matches!(width, 8 | 16 | 32 | 64) || positions.is_null() {
        return bad();
    }
    let count = (width / 8) as usize;
    let mask = u64::MAX >> (64 - width);
    if (operand | expected) & !mask != 0 {
        return bad();
    }
    let mut pointers = [std::ptr::null_mut(); 8];
    for (i, p) in pointers.iter_mut().enumerate().take(count) {
        *p = unsafe { *positions.add(i) };
        if p.is_null() {
            return bad();
        }
    }
    let _guard = ATOMIC_MEMORY.lock().unwrap_or_else(|e| e.into_inner());
    fence(Ordering::SeqCst);
    let mut old = 0;
    for (i, p) in pointers.iter().enumerate().take(count) {
        old |= u64::from(unsafe { p.read_volatile() }) << (8 * i);
    }
    let next = match operation {
        0 => operand,
        1 => old.wrapping_add(operand) & mask,
        _ => {
            if old == expected {
                operand
            } else {
                old
            }
        }
    };
    // CMPXCHG requires a write cycle even on failed comparison.
    for (i, p) in pointers.iter().enumerate().take(count) {
        unsafe { p.write_volatile((next >> (8 * i)) as u8) };
    }
    fence(Ordering::SeqCst);
    AtomicOutcome {
        old,
        error: 0,
        reserved: 0,
    }
}
/// Named fence kind remains visible. The portable atomic-only concurrent
/// profile conservatively uses a full barrier; it does not simulate x86 TSO.
#[no_mangle]
pub extern "C" fn lithosphere_fence_v1(kind: u32) -> u32 {
    if kind > 2 {
        return 1;
    }
    fence(Ordering::SeqCst);
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::UnsafeCell,
        sync::{Arc, Barrier},
    };
    struct Shared(UnsafeCell<[u8; 32]>);
    // Tests only access this buffer through the serialized runtime while threads
    // run, and inspect it only after every join. No aliased Rust references.
    unsafe impl Sync for Shared {}
    fn call(
        cell: &Shared,
        offset: usize,
        op: u32,
        width: u32,
        operand: u64,
        expected: u64,
    ) -> AtomicOutcome {
        let base = cell.0.get().cast::<u8>();
        let pointers = std::array::from_fn::<_, 8, _>(|i| base.wrapping_add(offset + i));
        unsafe { lithosphere_atomic_v1(op, width, pointers.as_ptr(), operand, expected) }
    }
    #[test]
    fn selectors_widths_and_cmpxchg_write_cycle_have_explicit_results() {
        let cell = Shared(UnsafeCell::new([0; 32]));
        for width in [8, 16, 32, 64] {
            let mask = u64::MAX >> (64 - width);
            assert_eq!(call(&cell, 1, 0, width, mask, 0).error, 0);
            assert_eq!(call(&cell, 1, 1, width, 1, 0).old, mask);
            assert_eq!(call(&cell, 1, 2, width, 7, 1).old, 0); // failed CAS
            assert_eq!(call(&cell, 1, 2, width, 7, 0).old, 0);
            assert_eq!(call(&cell, 1, 0, width, 0, 0).old, 7);
        }
        let null = std::ptr::null();
        assert_eq!(unsafe { lithosphere_atomic_v1(0, 64, null, 0, 0) }.error, 1);
        assert_eq!(call(&cell, 0, 3, 64, 0, 0).error, 1);
        assert_eq!(call(&cell, 0, 0, 24, 0, 0).error, 1);
        assert_eq!(call(&cell, 0, 0, 8, 256, 0).error, 1);
        assert_eq!(lithosphere_fence_v1(3), 1);
    }
    #[test]
    fn concurrent_unaligned_fetch_add_is_linearizable() {
        let cell = Arc::new(Shared(UnsafeCell::new([0; 32])));
        let mut threads = vec![];
        for _ in 0..4 {
            let cell = cell.clone();
            threads.push(std::thread::spawn(move || {
                (0..512)
                    .map(|_| {
                        let r = call(&cell, 1, 1, 64, 1, 0);
                        assert_eq!(r.error, 0);
                        r.old
                    })
                    .collect::<Vec<_>>()
            }));
        }
        let mut old: Vec<_> = threads
            .into_iter()
            .flat_map(|t| t.join().unwrap())
            .collect();
        old.sort_unstable();
        assert_eq!(old, (0..2048).collect::<Vec<_>>());
        assert_eq!(call(&cell, 1, 0, 64, 0, 0).old, 2048);
    }
    #[test]
    fn locked_exchange_store_buffer_litmus_forbids_both_zero() {
        for _ in 0..64 {
            let cell = Arc::new(Shared(UnsafeCell::new([0; 32])));
            let gate = Arc::new(Barrier::new(2));
            let mut threads = vec![];
            for (first, second) in [(0, 8), (8, 0)] {
                let c = cell.clone();
                let g = gate.clone();
                threads.push(std::thread::spawn(move || {
                    g.wait();
                    call(&c, first, 0, 64, 1, 0);
                    assert_eq!(lithosphere_fence_v1(2), 0);
                    call(&c, second, 0, 64, 0, 0).old
                }));
            }
            let values: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
            assert_ne!(values, [0, 0]);
        }
    }
}
