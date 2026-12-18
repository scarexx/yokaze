//! Focused profile of the real smoltcp UDP payload -> External datagram
//! conversion. No sockets, VPN or settings. Build with awg_count_alloc for
//! counts and without it for time, so allocation instrumentation is not timed.

use bytes::Bytes;
use std::{hint::black_box, time::Instant};

#[cfg(awg_count_alloc)]
mod count {
    use std::{
        alloc::{GlobalAlloc, Layout, System},
        cell::Cell,
    };

    thread_local! { static ACTIVE: Cell<Option<(u64, u64)>> = const { Cell::new(None) }; }

    fn record(size: usize) {
        let _ = ACTIVE.try_with(|active| {
            if let Some((calls, bytes)) = active.get() {
                active.set(Some((calls + 1, bytes + size as u64)));
            }
        });
    }

    struct Counting;
    // Same system allocator: thread-local counters do not allocate themselves.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let ptr = unsafe { System.alloc(layout) };
            if !ptr.is_null() {
                record(layout.size());
            }
            ptr
        }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            let ptr = unsafe { System.alloc_zeroed(layout) };
            if !ptr.is_null() {
                record(layout.size());
            }
            ptr
        }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            let ptr = unsafe { System.realloc(ptr, layout, new_size) };
            if !ptr.is_null() {
                record(new_size);
            }
            ptr
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[global_allocator]
    static ALLOC: Counting = Counting;

    pub fn start() {
        ACTIVE.set(Some((0, 0)));
    }
    pub fn end() -> (u64, u64) {
        ACTIVE.replace(None).unwrap()
    }
}

#[cfg(not(awg_count_alloc))]
mod count {
    pub fn start() {}
    pub fn end() -> (u64, u64) {
        (0, 0)
    }
}

#[cfg(windows)]
fn cpu_cycles() -> Option<u64> {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentThread() -> *mut c_void;
        fn QueryThreadCycleTime(thread: *mut c_void, cycles: *mut u64) -> i32;
    }
    let mut value = 0;
    // Read current thread counters only, no mutation or privilege request.
    let ok = unsafe { QueryThreadCycleTime(GetCurrentThread(), &mut value) };
    (ok != 0).then_some(value)
}
#[cfg(not(windows))]
fn cpu_cycles() -> Option<u64> {
    None
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Variant {
    BorrowAndCopy,
    TransferOwned,
}

impl Variant {
    fn label(self) -> &'static str {
        match self {
            Self::BorrowAndCopy => "copy",
            Self::TransferOwned => "owned",
        }
    }

    #[inline(never)]
    fn payload(self, bytes: Bytes) -> Vec<u8> {
        match self {
            Self::BorrowAndCopy => bytes.to_vec(),
            Self::TransferOwned if bytes.is_empty() => Vec::new(),
            Self::TransferOwned => bytes.into(),
        }
    }
}

fn exercise(variant: Variant, data: &[u8], repeats: usize) -> (usize, u128, Option<u64>, u64, u64) {
    let mut same_backing = 0;
    let cycles_before = cpu_cycles();
    let start = Instant::now();
    count::start();
    for _ in 0..repeats {
        // Same producer as QueueDrops::deliver after a permit.
        let original = Bytes::copy_from_slice(black_box(data));
        let address = original.as_ptr();
        let output = variant.payload(original);
        same_backing += usize::from(output.as_ptr() == address);
        black_box(output);
    }
    let (calls, bytes) = count::end();
    let elapsed = start.elapsed().as_nanos();
    let cycles = cpu_cycles()
        .zip(cycles_before)
        .map(|(after, before)| after - before);
    (same_backing, elapsed, cycles, calls, bytes)
}

fn check_payload(variant: Variant, data: &[u8]) {
    assert_eq!(variant.payload(Bytes::copy_from_slice(data)), data);
    let owner = Bytes::copy_from_slice(b"outside-visible-payload");
    let mut converted = variant.payload(owner.slice(8..15));
    assert_eq!(converted, b"visible");
    converted[0] = b'V';
    assert_eq!(&owner[8..15], b"visible");
}

fn main() {
    let count = cfg!(awg_count_alloc);
    let reps = if count { 4 } else { 8 };
    let n = if count { 100_000 } else { 600_000 };
    println!(
        "mode,size,pair,order,variant,ops,wall_ns,thread_cycles,alloc_calls,allocator_bytes,same_backing"
    );
    for size in [0, 64, 128, 512, 1200, 1372] {
        let data = (0..size).map(|n| (n % 251) as u8).collect::<Vec<_>>();
        for variant in [Variant::BorrowAndCopy, Variant::TransferOwned] {
            check_payload(variant, &data);
            black_box(exercise(variant, &data, 20_000));
        }
        for pair in 0..reps {
            let order = if pair % 2 == 0 {
                [Variant::BorrowAndCopy, Variant::TransferOwned]
            } else {
                [Variant::TransferOwned, Variant::BorrowAndCopy]
            };
            for (position, variant) in order.into_iter().enumerate() {
                let (same_backing, elapsed, cycles, calls, bytes) = exercise(variant, &data, n);
                if count && size > 0 {
                    let expected = if variant == Variant::BorrowAndCopy {
                        2
                    } else {
                        1
                    };
                    assert_eq!(calls, n as u64 * expected);
                    assert_eq!(bytes, calls * size as u64);
                    assert_eq!(same_backing, if expected == 2 { 0 } else { n });
                } else if count {
                    assert_eq!((calls, bytes), (0, 0));
                }
                let cycles = cycles.map(|value| value.to_string()).unwrap_or_default();
                let (calls, bytes) = if count {
                    (calls.to_string(), bytes.to_string())
                } else {
                    (String::new(), String::new())
                };
                println!(
                    "{},{size},{},{},{},{n},{elapsed},{cycles},{calls},{bytes},{same_backing}",
                    if count { "allocations" } else { "timing" },
                    pair + 1,
                    position + 1,
                    variant.label(),
                );
            }
        }
    }
}
