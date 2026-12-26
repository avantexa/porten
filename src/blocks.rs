//! Keeps freed blocks of memory per worker, to hand them out again.
//!
//! A request takes a handful of blocks larger than a kilobyte, of the same
//! sizes every time: the room a head is read into, the room for its lines,
//! the state of its handling, and over TLS and HTTP/2 the buffers of those.
//! The C library keeps small blocks per thread and hands them out again in
//! a few instructions, but only up to 1,032 bytes with glibc before 2.42,
//! and not at all with others. A larger block is found and put back by its
//! slow path every time, which also tidies the small blocks freed since:
//! measured, a tenth of what a request over HTTP/1.1 costs the proxy. And
//! it pays only when nearly every such block is spared that path: handing
//! out again seven in ten gained nothing.
//!
//! So a worker keeps such blocks when they are freed, and the next request
//! gets them back. A block is only ever handed out for the size and
//! alignment it was made with, so nothing is rounded up, and a block that
//! lives long costs what it did.
//!
//! What a worker keeps is bounded: [`SIZES`] sizes, [`BLOCKS`] blocks and
//! [`BYTES`] bytes of each, [`HELD`] bytes in all. It is also what the
//! worker needs: once a [`TURN`], the blocks that were never needed since
//! the last one are returned to the C library, and a size that nobody asked
//! for gives up its place. So a worker with nothing to do holds nothing
//! after two turns, and one that serves a steady load holds as many blocks
//! as its requests in flight rise and fall by. When the proxy hands memory
//! back to the system, every worker returns all it keeps first
//! ([`returned`]), and a thread that ends does too.
//!
//! Only the threads that serve connections keep anything ([`open`]): on any
//! other, and until then, every block comes from the C library and goes back
//! to it.
//!
//! The C library remains the allocator: every block is its own. What it
//! would notice and this does not: a block freed twice is only caught while
//! it is still kept by the thread that frees it again.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::UnsafeCell;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::runtime::Handle;

/// The smallest block kept. glibc keeps what is smaller by itself.
const SMALLEST: usize = 1033;

/// The largest block kept: a TLS record or a piece of a body and what is
/// around it, and far from the size the C library asks the system for by
/// itself. What is larger is rare enough to be left to it.
const LARGEST: usize = 32 * 1024;

/// How many sizes a worker keeps blocks of.
const SIZES: usize = 16;

/// How many blocks of one size it keeps at the most: so many requests may
/// end before the next ones begin without a block going the slow way,
const BLOCKS: usize = 32;

/// how many bytes of one size (sixteen blocks of 16 KiB, eight of 32),
const BYTES: usize = 256 * 1024;

/// and how many bytes in all: twice what HAProxy lets a thread keep of its
/// own objects, for at most two turns after they were last needed.
const HELD: usize = 1024 * 1024;

/// How often what was not needed is returned. The tests do not wait as long.
const TURN: Duration = Duration::from_millis(if cfg!(test) { 50 } else { 1000 });

/// How long all the workers together are waited for when they are asked to
/// return what they keep: a busy one does it a little later.
const WAIT: Duration = Duration::from_secs(1);

// A size and an alignment are told by one number, and a count by a byte.
const _: () = assert!(LARGEST <= 0xffff && BLOCKS <= u8::MAX as usize && SIZES <= 32);

/// A size and an alignment as one number, which is never zero.
fn key(size: usize, align: usize) -> u32 {
    (align.trailing_zeros() + 1) << 16 | size as u32
}

fn size_of(key: u32) -> usize {
    (key & 0xffff) as usize
}

fn align_of(key: u32) -> usize {
    1 << ((key >> 16) - 1)
}

/// What a thread keeps. It only moves pointers about: it never reads or
/// frees what they point to.
struct Shelf {
    /// Whether this thread keeps anything.
    open: bool,
    /// The size and alignment kept at each place, zero where none is.
    keys: [u32; SIZES],
    /// How many blocks are held at each place,
    count: [u8; SIZES],
    /// and the fewest that were held since the last turn: so many were
    /// never needed.
    least: [u8; SIZES],
    /// The places a block was asked for at since the last turn, a bit each.
    asked: u32,
    /// The bytes of all the blocks held.
    bytes: usize,
    /// The blocks, the last kept of a place the last of its row.
    held: [[*mut u8; BLOCKS]; SIZES],
}

/// What became of a block offered to the shelf.
#[derive(Debug, PartialEq, Eq)]
enum Offered {
    Kept,
    /// There is no place for it: it goes back to the C library.
    Refused,
    /// It is on the shelf already, so it was freed twice.
    Twice,
}

/// Blocks of one size that left the shelf, for the caller to free.
struct Gone {
    key: u32,
    held: [*mut u8; BLOCKS],
    count: usize,
}

impl Shelf {
    const fn new() -> Self {
        Self {
            open: false,
            keys: [0; SIZES],
            count: [0; SIZES],
            least: [0; SIZES],
            asked: 0,
            bytes: 0,
            held: [[std::ptr::null_mut(); BLOCKS]; SIZES],
        }
    }

    /// Where blocks of this size and alignment are kept; with zero, a place
    /// that is free. Every place is compared, without a branch for each:
    /// this runs for every block of a kept size that is made or freed.
    fn place(&self, key: u32) -> Option<usize> {
        let mut found = 0u32;
        for (at, &kept) in self.keys.iter().enumerate() {
            found |= u32::from(kept == key) << at;
        }
        (found != 0).then(|| found.trailing_zeros() as usize)
    }

    /// A kept block of this size and alignment, if there is one.
    fn take(&mut self, size: usize, align: usize) -> Option<*mut u8> {
        if !self.open {
            return None;
        }
        let at = self.place(key(size, align))?;
        // Asked for, whether or not there is one: the size is in use.
        self.asked |= 1 << at;
        let left = self.count[at].checked_sub(1)?;
        self.count[at] = left;
        self.least[at] = self.least[at].min(left);
        self.bytes -= size;
        Some(self.held[at][usize::from(left)])
    }

    /// Keeps a freed block, where there is a place for it.
    fn keep(&mut self, block: *mut u8, size: usize, align: usize) -> Offered {
        if !self.open {
            return Offered::Refused;
        }
        let key = key(size, align);
        let at = match self.place(key) {
            Some(at) => at,
            // A size not kept yet takes a place that is free. One whose
            // blocks are all out for the moment is not: it is the sizes in
            // use that have none to spare.
            None => {
                let Some(free) = self.place(0) else {
                    return Offered::Refused;
                };
                self.keys[free] = key;
                free
            }
        };
        let count = usize::from(self.count[at]);
        if self.held[at][..count].contains(&block) {
            return Offered::Twice;
        }
        if count == BLOCKS || (count + 1) * size > BYTES || self.bytes + size > HELD {
            return Offered::Refused;
        }
        self.held[at][count] = block;
        self.count[at] += 1;
        self.bytes += size;
        Offered::Kept
    }

    /// Once a turn, for every place: the blocks of it that were never
    /// needed since the last turn. A place nobody asked at, and that holds
    /// nothing, is free again.
    fn spare(&mut self, at: usize) -> Gone {
        let (count, spare) = (usize::from(self.count[at]), usize::from(self.least[at]));
        let mut gone = Gone {
            key: self.keys[at],
            held: [std::ptr::null_mut(); BLOCKS],
            count: spare,
        };
        // The ones at the bottom: those above them came and went.
        gone.held[..spare].copy_from_slice(&self.held[at][..spare]);
        self.held[at].copy_within(spare..count, 0);
        let left = (count - spare) as u8;
        self.count[at] = left;
        self.least[at] = left;
        self.bytes -= spare * size_of(gone.key);
        if left == 0 && self.asked & (1 << at) == 0 {
            self.keys[at] = 0;
        }
        self.asked &= !(1 << at);
        gone
    }

    /// Every block of a place, which is free after it.
    fn all(&mut self, at: usize) -> Gone {
        let count = usize::from(self.count[at]);
        let gone = Gone {
            key: self.keys[at],
            held: self.held[at],
            count,
        };
        self.bytes -= count * size_of(gone.key);
        self.keys[at] = 0;
        self.count[at] = 0;
        self.least[at] = 0;
        self.asked &= !(1 << at);
        gone
    }
}

/// A thread's shelf, which is emptied when the thread ends.
struct Held(UnsafeCell<Shelf>);

impl Drop for Held {
    fn drop(&mut self) {
        for at in 0..SIZES {
            free(self.0.get_mut().all(at));
        }
    }
}

thread_local! {
    // Made without allocating, as it must be: it is first touched inside an
    // allocation.
    static SHELF: Held = const { Held(UnsafeCell::new(Shelf::new())) };
}

/// Runs `with` on this thread's shelf. `None` on a thread that is ending,
/// whose shelf is gone: its blocks then come from and go to the C library.
#[allow(unsafe_code)]
fn shelf<T>(with: impl FnOnce(&mut Shelf) -> T) -> Option<T> {
    // SAFETY: the shelf belongs to this thread, and nothing called on it
    // allocates, frees or comes back here, so this is the only reference to
    // it for as long as `with` runs.
    (SHELF.try_with(|held| with(unsafe { &mut *held.0.get() }))).ok()
}

/// Returns blocks that left the shelf to the C library.
#[allow(unsafe_code)]
fn free(gone: Gone) {
    for &block in &gone.held[..gone.count] {
        #[cfg(test)]
        tests::freed(block, size_of(gone.key));
        // SAFETY: the block came from `System` with this size and alignment,
        // the only ones it is kept under, and is in nobody's hands.
        unsafe {
            let layout = Layout::from_size_align_unchecked(size_of(gone.key), align_of(gone.key));
            System.dealloc(block, layout);
        }
    }
}

/// The workers that keep blocks, to ask them all to return them.
static WORKERS: Mutex<Vec<Handle>> = Mutex::new(Vec::new());

/// From now on, this thread keeps freed blocks. For a thread that serves
/// connections, which takes and frees the same sizes for every request;
/// `worker` is the runtime that this thread, and only this thread, runs.
pub fn open(worker: &Handle) {
    if !keeping() {
        return;
    }
    worker.spawn(async {
        let mut turn = tokio::time::interval(TURN);
        turn.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            turn.tick().await;
            turned();
        }
    });
    WORKERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(worker.clone());
}

/// Whether this thread keeps blocks.
#[cfg(test)]
pub(crate) fn kept_here() -> bool {
    shelf(|shelf| shelf.open).unwrap_or(false)
}

/// Has this thread keep blocks. Says whether that is new.
fn keeping() -> bool {
    shelf(|shelf| !std::mem::replace(&mut shelf.open, true)).unwrap_or(false)
}

/// A turn of this thread: what it did not need since the last goes back.
fn turned() {
    for at in 0..SIZES {
        if let Some(gone) = shelf(|shelf| shelf.spare(at)) {
            free(gone);
        }
    }
}

/// This thread returns every block it keeps.
fn emptied() {
    for at in 0..SIZES {
        if let Some(gone) = shelf(|shelf| shelf.all(at)) {
            free(gone);
        }
    }
}

/// Has every worker return the blocks it keeps, and waits for that, though
/// not for long for a worker that is busy: before memory is handed back to
/// the system, which can only take what the C library holds.
pub async fn returned() {
    let workers = WORKERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let asked: Vec<_> = workers
        .iter()
        .map(|worker| worker.spawn(async { emptied() }))
        .collect();
    // One wait for them all. A worker whose runtime has ended has returned
    // its blocks by itself.
    let until = tokio::time::Instant::now() + WAIT;
    for one in asked {
        let _ = tokio::time::timeout_at(until, one).await;
    }
}

fn kept_size(size: usize) -> bool {
    (SMALLEST..=LARGEST).contains(&size)
}

/// Whether the C library made this block with at least `size` bytes. A
/// block freed as larger than it is breaks the allocator's rules, and the C
/// library never minded, since it does not look at the size it is told:
/// here the block would be handed out as that size. Such a block is not
/// kept.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn as_large(block: *mut u8, size: usize) -> bool {
    // SAFETY: the block is the C library's own and in use: it is being
    // freed. The function reads the library's note of it and changes nothing.
    unsafe { libc::malloc_usable_size(block.cast()) >= size }
}

/// Other systems are not asked: the proxy is run on Linux.
#[cfg(not(target_os = "linux"))]
fn as_large(_: *mut u8, _: usize) -> bool {
    true
}

/// Offers a block that is being freed to this thread's shelf.
fn offer(block: *mut u8, layout: Layout) -> Offered {
    let offered = |shelf: &mut Shelf| {
        // A thread that keeps nothing does not pay for the question.
        if !shelf.open || !as_large(block, layout.size()) {
            return Offered::Refused;
        }
        shelf.keep(block, layout.size(), layout.align())
    };
    shelf(offered).unwrap_or(Offered::Refused)
}

/// The allocator: the system's, with the shelf in front of it.
pub struct Kept;

#[allow(unsafe_code)]
// SAFETY: a block handed out is either the system's own for this layout, or
// one the system made for the same size and alignment and that was freed
// since; one that is kept is in nobody's hands. Nothing here unwinds.
unsafe impl GlobalAlloc for Kept {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if kept_size(layout.size())
            && let Some(Some(block)) = shelf(|shelf| shelf.take(layout.size(), layout.align()))
        {
            return block;
        }
        // SAFETY: the caller's.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if kept_size(layout.size())
            && let Some(Some(block)) = shelf(|shelf| shelf.take(layout.size(), layout.align()))
        {
            // SAFETY: the block is of this size.
            unsafe { std::ptr::write_bytes(block, 0, layout.size()) };
            return block;
        }
        // SAFETY: the caller's.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if kept_size(layout.size()) {
            match offer(block, layout) {
                Offered::Kept => return,
                Offered::Refused => {}
                // What the C library does with a block freed twice.
                Offered::Twice => std::process::abort(),
            }
        }
        // SAFETY: the caller's.
        unsafe { System.dealloc(block, layout) }
    }

    unsafe fn realloc(&self, block: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // Growing into a size that is kept: into a kept block, where there
        // is one. The C library would look for room the slow way.
        if kept_size(new_size)
            && new_size > layout.size()
            && let Some(Some(to)) = shelf(|shelf| shelf.take(new_size, layout.align()))
        {
            // SAFETY: both blocks are at least as large as the old one, and
            // they are two blocks; the old one is the caller's to free.
            unsafe {
                std::ptr::copy_nonoverlapping(block, to, layout.size());
                self.dealloc(block, layout);
            }
            return to;
        }
        // SAFETY: the caller's. A block from the shelf is the system's too.
        unsafe { System.realloc(block, layout, new_size) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pointers to tell apart: the shelf never looks at what they point to.
    fn block(n: usize) -> *mut u8 {
        std::ptr::without_provenance_mut(n * 64)
    }

    fn shelf_open() -> Shelf {
        Shelf {
            open: true,
            ..Shelf::new()
        }
    }

    /// Whether this thread's shelf holds the block.
    fn holds(block: *const u8) -> bool {
        let block = block.cast_mut();
        let held = |shelf: &mut Shelf| {
            (0..SIZES).any(|at| shelf.held[at][..usize::from(shelf.count[at])].contains(&block))
        };
        shelf(held).expect("the thread has not ended")
    }

    /// The blocks that `free` returned to the C library, with their sizes:
    /// what tells a block that went back from one that was lost.
    static FREED: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());

    pub(super) fn freed(block: *mut u8, size: usize) {
        FREED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((block.addr(), size));
    }

    /// Whether a block of a size that only the asking test uses went back.
    fn went_back(block: *const u8, size: usize) -> bool {
        FREED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&(block.addr(), size))
    }

    #[test]
    fn a_size_and_an_alignment_are_told_by_one_number() {
        for (size, align) in [
            (SMALLEST, 1),
            (4096, 8),
            (4096, 16),
            (LARGEST, 4096),
            (8360, 1 << 20),
        ] {
            let key = key(size, align);
            assert_ne!(key, 0);
            assert_eq!((size_of(key), align_of(key)), (size, align));
        }
        assert_ne!(key(4096, 8), key(4096, 16));
    }

    #[test]
    fn a_thread_keeps_nothing_until_it_is_told_to() {
        let mut shelf = Shelf::new();
        assert_eq!(shelf.keep(block(1), 4096, 8), Offered::Refused);
        assert_eq!(shelf.take(4096, 8), None);
        assert_eq!((shelf.bytes, shelf.keys), (0, [0; SIZES]));
        // And through the allocator, on a thread of its own.
        std::thread::spawn(|| {
            let first = Vec::<u8>::with_capacity(4096);
            let at = first.as_ptr();
            drop(first);
            assert!(!holds(at));
            assert!(keeping());
            assert!(!keeping(), "it did already");
            let second = Vec::<u8>::with_capacity(4096);
            let at = second.as_ptr();
            drop(second);
            assert!(holds(at));
        })
        .join()
        .expect("the thread ends");
    }

    #[test]
    fn a_kept_block_is_handed_out_for_its_size_and_alignment_only() {
        let mut shelf = shelf_open();
        assert_eq!(shelf.keep(block(1), 4096, 8), Offered::Kept);
        assert_eq!(shelf.take(4096, 16), None);
        assert_eq!(shelf.take(4097, 8), None);
        assert_eq!(shelf.take(4096, 8), Some(block(1)));
        assert_eq!(shelf.take(4096, 8), None);
    }

    #[test]
    fn the_last_kept_is_the_first_handed_out() {
        let mut shelf = shelf_open();
        for n in 1..=3 {
            assert_eq!(shelf.keep(block(n), 2496, 8), Offered::Kept);
        }
        assert_eq!(shelf.take(2496, 8), Some(block(3)));
        assert_eq!(shelf.take(2496, 8), Some(block(2)));
        assert_eq!(shelf.take(2496, 8), Some(block(1)));
    }

    #[test]
    fn so_many_blocks_and_bytes_of_a_size_and_no_more() {
        let mut shelf = shelf_open();
        for n in 1..=BLOCKS {
            assert_eq!(shelf.keep(block(n), 2496, 8), Offered::Kept, "{n}");
        }
        assert_eq!(shelf.keep(block(99), 2496, 8), Offered::Refused);
        // Of a larger size, as many as its bytes allow.
        for (size, fit) in [(16621, BYTES / 16621), (LARGEST, BYTES / LARGEST)] {
            assert!(fit < BLOCKS);
            for n in 0..fit {
                assert_eq!(
                    shelf.keep(block(size + n), size, 1),
                    Offered::Kept,
                    "{size} {n}"
                );
            }
            assert_eq!(
                shelf.keep(block(size + fit), size, 1),
                Offered::Refused,
                "{size}"
            );
        }
        assert_eq!(shelf.bytes, BLOCKS * 2496 + 15 * 16621 + 8 * LARGEST);
    }

    #[test]
    fn so_many_bytes_in_all_and_no_more() {
        let mut shelf = shelf_open();
        // Sizes of 30 KiB and a little, as many blocks of each as one size
        // may hold, until the next would be past the bound.
        let size = |n: usize| 30 * 1024 + n / 8;
        let within = HELD / size(0);
        assert!(within / 8 < SIZES);
        for n in 0..within {
            assert_eq!(shelf.keep(block(n + 1), size(n), 8), Offered::Kept, "{n}");
        }
        assert_eq!(shelf.keep(block(900), size(within), 8), Offered::Refused);
        assert!(shelf.bytes <= HELD && shelf.bytes + size(within) > HELD);
        // A small one still fits, and one taken makes room for the large.
        assert_eq!(shelf.keep(block(901), 2048, 8), Offered::Kept);
        assert_eq!(shelf.take(size(0), 8), Some(block(8)));
        assert_eq!(shelf.keep(block(900), size(within), 8), Offered::Kept);
        assert!(shelf.bytes <= HELD);
    }

    /// Everything a turn gives up, as (size, blocks).
    fn turn(shelf: &mut Shelf) -> Vec<(usize, Vec<*mut u8>)> {
        let gone = (0..SIZES).map(|at| shelf.spare(at));
        let gone = gone.filter(|gone| gone.count > 0);
        gone.map(|gone| (size_of(gone.key), gone.held[..gone.count].to_vec()))
            .collect()
    }

    #[test]
    fn so_many_sizes_and_no_more_until_one_is_no_longer_asked_for() {
        let mut shelf = shelf_open();
        for n in 0..SIZES {
            assert_eq!(shelf.keep(block(n + 1), 2000 + n, 8), Offered::Kept);
        }
        assert_eq!(shelf.keep(block(50), 3000, 8), Offered::Refused);
        // A size whose blocks are all out keeps its place: it is in use.
        assert_eq!(shelf.take(2000, 8), Some(block(1)));
        assert_eq!(shelf.keep(block(50), 3000, 8), Offered::Refused);
        assert_eq!(shelf.keep(block(1), 2000, 8), Offered::Kept);
        assert_eq!(shelf.take(2000, 8), Some(block(1)));
        // Through a turn in which it was asked for, too,
        assert_eq!(turn(&mut shelf), []);
        assert_eq!(shelf.keep(block(50), 3000, 8), Offered::Refused);
        // and no longer after one in which it was not: the others, which
        // nobody asked for either, have gone with their blocks.
        let gone = turn(&mut shelf);
        assert_eq!(gone.len(), SIZES - 1);
        assert_eq!(shelf.keys, [0; SIZES]);
        assert_eq!(shelf.keep(block(50), 3000, 8), Offered::Kept);
        assert_eq!(shelf.bytes, 3000);
    }

    #[test]
    fn a_block_kept_twice_is_told() {
        let mut shelf = shelf_open();
        assert_eq!(shelf.keep(block(1), 4096, 8), Offered::Kept);
        assert_eq!(shelf.keep(block(2), 4096, 8), Offered::Kept);
        assert_eq!(shelf.keep(block(1), 4096, 8), Offered::Twice);
        assert_eq!(shelf.bytes, 2 * 4096);
        // Handed out and freed again, it is kept again.
        assert_eq!(shelf.take(4096, 8), Some(block(2)));
        assert_eq!(shelf.take(4096, 8), Some(block(1)));
        assert_eq!(shelf.keep(block(1), 4096, 8), Offered::Kept);
    }

    #[test]
    fn the_blocks_that_were_never_needed_are_given_up() {
        let mut shelf = shelf_open();
        for n in 1..=4 {
            assert_eq!(shelf.keep(block(n), 4096, 8), Offered::Kept);
        }
        assert_eq!(turn(&mut shelf), [], "they have only just come");
        // Two of the four go out and come back: the other two never moved.
        assert_eq!(shelf.take(4096, 8), Some(block(4)));
        assert_eq!(shelf.take(4096, 8), Some(block(3)));
        assert_eq!(shelf.keep(block(3), 4096, 8), Offered::Kept);
        assert_eq!(shelf.keep(block(4), 4096, 8), Offered::Kept);
        assert_eq!(turn(&mut shelf), [(4096, vec![block(1), block(2)])]);
        assert_eq!(shelf.bytes, 2 * 4096);
        // What is left is what moved, in its order, and it stays while it
        // moves.
        assert_eq!(shelf.take(4096, 8), Some(block(4)));
        assert_eq!(shelf.take(4096, 8), Some(block(3)));
        assert_eq!(shelf.take(4096, 8), None);
        assert_eq!(shelf.keep(block(3), 4096, 8), Offered::Kept);
        assert_eq!(shelf.keep(block(4), 4096, 8), Offered::Kept);
        assert_eq!(turn(&mut shelf), []);
        assert_eq!(shelf.bytes, 2 * 4096);
    }

    #[test]
    fn a_size_nobody_asks_for_loses_its_blocks_and_its_place() {
        let mut shelf = shelf_open();
        assert_eq!(shelf.keep(block(1), 8360, 8), Offered::Kept);
        assert_eq!(shelf.keep(block(2), 8360, 8), Offered::Kept);
        assert_eq!(shelf.keep(block(3), 4096, 8), Offered::Kept);
        assert_eq!(turn(&mut shelf), []);
        // One of the two sizes is in use through the next turn.
        assert_eq!(shelf.take(4096, 8), Some(block(3)));
        assert_eq!(shelf.keep(block(3), 4096, 8), Offered::Kept);
        assert_eq!(turn(&mut shelf), [(8360, vec![block(1), block(2)])]);
        assert_eq!(shelf.bytes, 4096);
        assert_eq!(shelf.keys.iter().filter(|&&key| key != 0).count(), 1);
        assert_eq!(shelf.take(8360, 8), None);
        assert_eq!(shelf.take(4096, 8), Some(block(3)));
    }

    #[test]
    fn a_size_asked_for_in_vain_keeps_its_place_for_a_turn() {
        let mut shelf = shelf_open();
        assert_eq!(shelf.keep(block(1), 4096, 8), Offered::Kept);
        assert_eq!(shelf.take(4096, 8), Some(block(1)));
        assert_eq!(shelf.take(4096, 8), None);
        assert_eq!(turn(&mut shelf), []);
        assert_eq!(shelf.place(key(4096, 8)), Some(0));
        // A whole turn without anyone asking, and the place is free.
        assert_eq!(turn(&mut shelf), []);
        assert_eq!(shelf.keys, [0; SIZES]);
    }

    #[test]
    fn everything_is_handed_over_at_the_end() {
        let mut shelf = shelf_open();
        assert_eq!(shelf.keep(block(1), 4096, 8), Offered::Kept);
        assert_eq!(shelf.keep(block(2), 2496, 8), Offered::Kept);
        assert_eq!(shelf.keep(block(3), 2496, 8), Offered::Kept);
        assert_eq!(shelf.take(2496, 8), Some(block(3)));
        assert_eq!(shelf.keep(block(3), 2496, 8), Offered::Kept);
        let gone = (0..SIZES)
            .map(|at| shelf.all(at))
            .filter(|gone| gone.count > 0);
        let mut gone: Vec<_> = gone
            .map(|gone| (size_of(gone.key), gone.held[..gone.count].to_vec()))
            .collect();
        gone.sort_unstable();
        assert_eq!(
            gone,
            [(2496, vec![block(2), block(3)]), (4096, vec![block(1)])]
        );
        assert_eq!(
            (shelf.bytes, shelf.keys, shelf.count, shelf.asked),
            (0, [0; SIZES], [0; SIZES], 0)
        );
    }

    /// Through the allocator itself: a test's thread has its own shelf.
    #[test]
    fn a_freed_block_comes_back_and_a_small_or_huge_one_does_not_stay() {
        assert!(keeping());
        for size in [SMALLEST, 4096, LARGEST] {
            let first = Vec::<u8>::with_capacity(size);
            let at = first.as_ptr();
            drop(first);
            assert!(holds(at), "{size}");
            let again = Vec::<u8>::with_capacity(size);
            assert_eq!(again.as_ptr(), at, "{size}");
        }
        for size in [SMALLEST - 1, LARGEST + 1] {
            let other = Vec::<u8>::with_capacity(size);
            let at = other.as_ptr();
            drop(other);
            assert!(!holds(at), "{size}");
        }
    }

    #[test]
    fn a_kept_block_is_cleared_when_zeroes_are_asked_for() {
        assert!(keeping());
        let mut dirty = vec![0xa5u8; 5000];
        dirty[4999] = 1;
        let at = dirty.as_ptr();
        drop(dirty);
        let clean = vec![0u8; 5000];
        assert_eq!(clean.as_ptr(), at, "the kept block");
        assert!(clean.iter().all(|&byte| byte == 0));
    }

    #[test]
    fn a_vector_grows_into_a_kept_block_with_what_it_held() {
        assert!(keeping());
        let spare = Vec::<u8>::with_capacity(2080);
        let at = spare.as_ptr();
        drop(spare);
        let mut grows = Vec::<u8>::with_capacity(1040);
        grows.extend((0..1040u32).map(|n| n as u8));
        let was = grows.as_ptr();
        grows.reserve_exact(2080 - 1040);
        assert_eq!(grows.as_ptr(), at, "the kept block");
        assert!(grows.iter().enumerate().all(|(n, &byte)| byte == n as u8));
        // And the block it left is kept in its turn.
        assert!(holds(was));
    }

    #[test]
    fn a_vector_that_shrinks_leaves_the_kept_blocks_alone() {
        assert!(keeping());
        let spare = Vec::<u8>::with_capacity(2000);
        let at = spare.as_ptr();
        drop(spare);
        // A kept block of the smaller size is not for it: what it holds
        // would not fit.
        let mut shrinks: Vec<u8> = (0..4000u32).map(|n| n as u8).collect();
        shrinks.truncate(2000);
        shrinks.shrink_to_fit();
        assert_eq!(shrinks.capacity(), 2000);
        assert_ne!(shrinks.as_ptr(), at);
        assert!(holds(at));
        assert!(shrinks.iter().enumerate().all(|(n, &byte)| byte == n as u8));
    }

    #[test]
    #[allow(unsafe_code)]
    fn a_block_of_another_alignment_is_not_handed_out() {
        assert!(keeping());
        let plain = Vec::<u8>::with_capacity(4096);
        let at = plain.as_ptr();
        drop(plain);
        for align in [64, 4096] {
            let (small, large) = (
                Layout::from_size_align(2048, align).expect("a layout"),
                Layout::from_size_align(4096, align).expect("a layout"),
            );
            // SAFETY: blocks made, grown and freed with their own layouts.
            unsafe {
                // Made anew, and grown, beside the kept block of that size.
                let made = std::alloc::alloc(large);
                assert!(made.addr().is_multiple_of(align) && made.cast_const() != at);
                let grows = std::alloc::alloc(small);
                grows.write_bytes(0x5a, 2048);
                let grown = std::alloc::realloc(grows, small, 4096);
                assert!(grown.addr().is_multiple_of(align) && grown.cast_const() != at);
                assert!((0..2048).all(|n| grown.add(n).read() == 0x5a));
                assert!(holds(at));
                // Freed, it comes back for its own alignment.
                std::alloc::dealloc(made, large);
                assert!(holds(made));
                let again = std::alloc::alloc_zeroed(large);
                assert_eq!(again, made);
                assert!((0..4096).all(|n| again.add(n).read() == 0));
                std::alloc::dealloc(again, large);
                std::alloc::dealloc(grown, large);
            }
        }
        assert!(holds(at));
    }

    #[test]
    #[allow(unsafe_code)]
    fn a_block_freed_twice_is_told() {
        assert!(keeping());
        let layout = Layout::from_size_align(4096, 8).expect("a layout");
        // SAFETY: a block of the system's, offered where the allocator
        // would, taken off the shelf again and freed once.
        unsafe {
            let made = System.alloc(layout);
            assert_eq!(offer(made, layout), Offered::Kept);
            assert_eq!(offer(made, layout), Offered::Twice);
            assert_eq!(shelf(|shelf| shelf.take(4096, 8)), Some(Some(made)));
            System.dealloc(made, layout);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[allow(unsafe_code)]
    fn a_block_freed_as_larger_than_it_is_does_not_stay() {
        assert!(keeping());
        let (is, said) = (
            Layout::from_size_align(2048, 8).expect("a layout"),
            Layout::from_size_align(8192, 8).expect("a layout"),
        );
        // SAFETY: a block of the system's, freed once.
        unsafe {
            let made = System.alloc(is);
            assert_eq!(offer(made, said), Offered::Refused);
            assert!(!holds(made));
            assert_eq!(offer(made, is), Offered::Kept);
            assert_eq!(shelf(|shelf| shelf.take(2048, 8)), Some(Some(made)));
            System.dealloc(made, is);
        }
    }

    #[test]
    fn a_turn_returns_what_was_not_needed_to_the_c_library() {
        assert!(keeping());
        // Sizes that no other test frees, so that what went back is told.
        let (idle, busy) = (7001, 7002);
        let (one, two) = (
            Vec::<u8>::with_capacity(idle),
            Vec::<u8>::with_capacity(idle),
        );
        let (first, second) = (one.as_ptr(), two.as_ptr());
        drop((one, two));
        let moves = Vec::<u8>::with_capacity(busy);
        let moving = moves.as_ptr();
        drop(moves);
        turned();
        assert!(
            holds(first) && holds(second) && holds(moving),
            "they have only just come"
        );
        drop(Vec::<u8>::with_capacity(busy));
        turned();
        assert!(!holds(first) && !holds(second));
        assert!(went_back(first, idle) && went_back(second, idle));
        assert!(holds(moving) && !went_back(moving, busy));
    }

    #[test]
    fn a_turn_reaches_every_size() {
        assert!(keeping());
        // As many sizes as there are places, each with a block nobody asks for.
        let blocks: Vec<(*const u8, usize)> = (0..SIZES)
            .map(|n| {
                let made = Vec::<u8>::with_capacity(7301 + n);
                (made.as_ptr(), 7301 + n)
            })
            .collect();
        assert!(blocks.iter().all(|&(block, _)| holds(block)));
        turned();
        turned();
        for (block, size) in blocks {
            assert!(!holds(block) && went_back(block, size), "{size}");
        }
    }

    #[test]
    fn a_thread_that_ends_returns_what_it_kept() {
        // A block of every size its shelf has a place for, one made here.
        let from_here = Vec::<u8>::with_capacity(7101);
        let mut blocks = vec![(from_here.as_ptr().addr(), 7101)];
        let ended = std::thread::spawn(move || {
            assert!(keeping());
            drop(from_here);
            for size in 7102..7101 + SIZES {
                let made = Vec::<u8>::with_capacity(size);
                blocks.push((made.as_ptr().addr(), size));
            }
            assert_eq!(blocks.len(), SIZES);
            blocks
        });
        for (block, size) in ended.join().expect("the thread ends") {
            assert!(
                went_back(std::ptr::without_provenance(block), size),
                "{size}"
            );
        }
    }

    /// A worker as the proxy has them: a thread that runs a runtime of its
    /// own and is opened before it runs anything. Gives the runtime, and
    /// what ends the worker when it is dropped.
    fn worker() -> (Handle, tokio::sync::oneshot::Sender<()>) {
        let (ends, ended) = tokio::sync::oneshot::channel::<()>();
        let (made, runtime) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut runtime = tokio::runtime::Builder::new_current_thread();
            let runtime = runtime.enable_all().build().expect("a runtime");
            open(runtime.handle());
            made.send(runtime.handle().clone()).expect("the test waits");
            let _ = runtime.block_on(ended);
        });
        (runtime.recv().expect("the worker starts"), ends)
    }

    /// One test with workers at a time: one asks them all to return what
    /// they keep, the other's included.
    static WITH_WORKERS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn a_worker_returns_what_it_did_not_need_by_itself() {
        let _alone = WITH_WORKERS.lock().await;
        let (worker, _ends) = worker();
        let kept = worker.spawn(async {
            let made = Vec::<u8>::with_capacity(7021);
            let at = made.as_ptr().addr();
            drop(made);
            assert!(holds(std::ptr::without_provenance(at)));
            at
        });
        let kept = std::ptr::without_provenance(kept.await.expect("the worker runs"));
        // Within two turns and a little: the test's machine may be busy.
        for _ in 0..400 {
            if went_back(kept, 7021) {
                return;
            }
            tokio::time::sleep(TURN / 10).await;
        }
        panic!("the block is still kept after forty turns");
    }

    #[tokio::test]
    async fn every_worker_returns_what_it_keeps_when_asked() {
        let _alone = WITH_WORKERS.lock().await;
        let workers = [worker(), worker()];
        let mut kept = Vec::new();
        for (n, (worker, _)) in workers.iter().enumerate() {
            // A block of every size a shelf has a place for.
            let made = worker.spawn(async move {
                let sizes = (0..SIZES).map(|at| 7201 + n * SIZES + at);
                let made: Vec<(usize, usize)> = sizes
                    .map(|size| {
                        let made = Vec::<u8>::with_capacity(size);
                        (made.as_ptr().addr(), size)
                    })
                    .collect();
                for &(block, _) in &made {
                    assert!(holds(std::ptr::without_provenance(block)));
                }
                made
            });
            kept.extend(made.await.expect("the worker runs"));
        }
        assert_eq!(kept.len(), 2 * SIZES);
        // At once, and not a turn or two later.
        returned().await;
        for (block, size) in kept {
            assert!(
                went_back(std::ptr::without_provenance(block), size),
                "{size}"
            );
        }
        // One that has ended is no obstacle.
        drop(workers);
        returned().await;
    }

    #[tokio::test]
    async fn handing_memory_back_has_the_workers_return_what_they_keep() {
        let _alone = WITH_WORKERS.lock().await;
        let (worker, _ends) = worker();
        // A block that is needed again and again, so that no turn gives it
        // up: it goes back only when the worker is asked.
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let (first, kept) = tokio::sync::oneshot::channel();
        let needed = worker.spawn(async move {
            let mut first = Some(first);
            let mut stopped = std::pin::pin!(stopped);
            loop {
                let made = Vec::<u8>::with_capacity(7041);
                let at = made.as_ptr().addr();
                drop(made);
                if let Some(first) = first.take() {
                    let _ = first.send(at);
                }
                let pause = tokio::time::sleep(TURN / 10);
                tokio::select! { _ = &mut stopped => return, () = pause => {} }
            }
        });
        let kept = std::ptr::without_provenance(kept.await.expect("the worker runs"));
        crate::memory::hand_back("a test");
        for _ in 0..500 {
            if went_back(kept, 7041) {
                let _ = stop.send(());
                needed.await.expect("the worker runs");
                return;
            }
            tokio::time::sleep(TURN / 10).await;
        }
        panic!("the block was not returned before memory was handed back");
    }

    /// Numbers that look random and are the same in every run.
    struct Dice(u64);

    impl Dice {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }
    }

    /// The shelf against a plain list of what it should hold, through a
    /// long run of takes, keeps, turns and emptyings: no block is on it
    /// twice or both on it and out, none is lost, and its bounds hold.
    #[test]
    fn a_long_run_loses_no_block_and_keeps_within_its_bounds() {
        for seed in 1..=12u64 {
            let mut dice = Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            // More sizes than places in some runs, and two alignments.
            let sizes: Vec<(usize, usize)> = (0..3 + dice.below(30))
                .map(|n| (SMALLEST + 517 * n + dice.below(64), [8, 64][dice.below(2)]))
                .collect();
            let mut shelf = shelf_open();
            // What is out, and what the shelf should hold, as (block, size, alignment).
            let (mut out, mut held) = (Vec::new(), Vec::<(*mut u8, usize, usize)>::new());
            let mut made = 0;
            for _ in 0..20_000 {
                match dice.below(100) {
                    // A block is asked for: the last kept of its size, or a new one.
                    0..=44 => {
                        let (size, align) = sizes[dice.below(sizes.len())];
                        let last = held.iter().rposition(|&(_, s, a)| (s, a) == (size, align));
                        let taken = shelf.take(size, align);
                        assert_eq!(taken, last.map(|at| held.remove(at).0));
                        made += 1;
                        out.push((taken.unwrap_or(block(made)), size, align));
                    }
                    // One that is out is freed,
                    45..=92 if !out.is_empty() => {
                        let (block, size, align) = out.swap_remove(dice.below(out.len()));
                        match shelf.keep(block, size, align) {
                            Offered::Kept => held.push((block, size, align)),
                            Offered::Refused => {}
                            Offered::Twice => panic!("it was out"),
                        }
                    }
                    // or one that is kept is freed again.
                    93..=94 if !held.is_empty() => {
                        let (block, size, align) = held[dice.below(held.len())];
                        assert_eq!(shelf.keep(block, size, align), Offered::Twice);
                    }
                    95..=98 => {
                        for at in 0..SIZES {
                            let gone = shelf.spare(at);
                            for block in &gone.held[..gone.count] {
                                let was = held.iter().position(|(kept, ..)| kept == block);
                                let (_, size, align) = held.remove(was.expect("it was kept"));
                                assert_eq!(key(size, align), gone.key);
                            }
                        }
                    }
                    _ if dice.below(20) == 0 => {
                        let gone: usize = (0..SIZES).map(|at| shelf.all(at).count).sum();
                        assert_eq!(gone, held.len());
                        held.clear();
                        assert_eq!((shelf.keys, shelf.asked), ([0; SIZES], 0));
                    }
                    _ => {}
                }
                assert_eq!(
                    shelf.bytes,
                    held.iter().map(|&(_, size, _)| size).sum::<usize>()
                );
                assert!(shelf.bytes <= HELD);
                for at in 0..SIZES {
                    let (key, count) = (shelf.keys[at], usize::from(shelf.count[at]));
                    assert!(usize::from(shelf.least[at]) <= count && count <= BLOCKS);
                    assert!(count * size_of(key) <= BYTES);
                    assert!(key != 0 || (count == 0 && shelf.asked & (1 << at) == 0));
                    assert!(
                        key == 0 || shelf.keys.iter().filter(|&&other| other == key).count() == 1
                    );
                    let here = held
                        .iter()
                        .filter(|&&(_, s, a)| key != 0 && super::key(s, a) == key);
                    assert!(
                        here.map(|&(block, ..)| block)
                            .eq(shelf.held[at][..count].iter().copied())
                    );
                }
            }
        }
    }

    /// A block in the hands of the test below, filled with its mark.
    struct Mine {
        at: usize,
        layout: Layout,
        mark: u8,
    }

    #[allow(unsafe_code)]
    impl Mine {
        fn make(dice: &mut Dice) -> Self {
            let sizes = [
                100,
                SMALLEST - 1,
                SMALLEST,
                1040,
                2080,
                2496,
                4096,
                8360,
                16384,
                LARGEST,
                LARGEST + 1,
            ];
            let size = if dice.below(5) == 0 {
                1 + dice.below(40_000)
            } else {
                sizes[dice.below(sizes.len())]
            };
            let align = if dice.below(4) == 0 {
                [1, 16, 64, 4096][dice.below(4)]
            } else {
                8
            };
            let layout = Layout::from_size_align(size, align).expect("a layout");
            let zeroed = dice.below(3) == 0;
            // SAFETY: a layout with a size.
            let at = unsafe {
                if zeroed {
                    std::alloc::alloc_zeroed(layout)
                } else {
                    std::alloc::alloc(layout)
                }
            };
            assert!(!at.is_null() && at.addr().is_multiple_of(align));
            let mine = Self {
                at: at.addr(),
                layout,
                mark: 1 + dice.below(250) as u8,
            };
            assert!(
                !zeroed || mine.bytes(size).iter().all(|&byte| byte == 0),
                "zeroes were asked for"
            );
            mine.fill();
            mine
        }

        fn bytes(&self, upto: usize) -> &[u8] {
            // SAFETY: the block is this long and filled, or zeroed.
            unsafe { std::slice::from_raw_parts(std::ptr::with_exposed_provenance(self.at), upto) }
        }

        fn fill(&self) {
            // SAFETY: the block is this long and ours.
            unsafe {
                std::ptr::with_exposed_provenance_mut::<u8>(self.at)
                    .write_bytes(self.mark, self.layout.size())
            }
        }

        fn check(&self, upto: usize) {
            let wrong = self.bytes(upto).iter().position(|&byte| byte != self.mark);
            assert_eq!(
                wrong, None,
                "a block of {:?} was written to by another",
                self.layout
            );
        }

        fn resize(&mut self, to: usize) {
            self.check(self.layout.size());
            // SAFETY: the block's own layout, and a size above zero.
            let at = unsafe {
                std::alloc::realloc(
                    std::ptr::with_exposed_provenance_mut(self.at),
                    self.layout,
                    to,
                )
            };
            assert!(!at.is_null() && at.addr().is_multiple_of(self.layout.align()));
            let kept = self.layout.size().min(to);
            self.at = at.addr();
            self.layout = Layout::from_size_align(to, self.layout.align()).expect("a layout");
            self.check(kept);
            self.fill();
        }

        fn free(self) {
            self.check(self.layout.size());
            // SAFETY: the block's own layout; it is not used after.
            unsafe {
                let at = std::ptr::with_exposed_provenance_mut::<u8>(self.at);
                at.write_bytes(0xee, self.layout.size());
                std::alloc::dealloc(at, self.layout);
            }
        }
    }

    /// The allocator under threads that make, grow, shrink and free blocks
    /// of every kind, pass them to each other and have their turns: every
    /// block holds what its owner wrote, to the end.
    #[test]
    fn blocks_hold_what_their_owners_wrote() {
        const THREADS: usize = 4;
        let (to, from): (Vec<_>, Vec<_>) = (0..THREADS)
            .map(|_| std::sync::mpsc::channel::<Mine>())
            .unzip();
        let threads: Vec<_> = (from.into_iter().enumerate())
            .map(|(n, from)| {
                let to = to.clone();
                std::thread::spawn(move || {
                    // One thread of the four keeps nothing.
                    assert!(n == 3 || keeping());
                    let mut dice = Dice(0x9e37_79b9_7f4a_7c15u64.wrapping_mul(n as u64 + 1));
                    let mut mine: Vec<Mine> = Vec::new();
                    for _ in 0..60_000 {
                        mine.extend(from.try_iter());
                        match dice.below(100) {
                            0..=39 if mine.len() < 200 => mine.push(Mine::make(&mut dice)),
                            40..=69 if !mine.is_empty() => {
                                mine.swap_remove(dice.below(mine.len())).free()
                            }
                            70..=84 if !mine.is_empty() => {
                                let at = dice.below(mine.len());
                                let to =
                                    [1040, 2080, 4096, 8360, 1 + dice.below(40_000)][dice.below(5)];
                                mine[at].resize(to);
                            }
                            85..=92 if !mine.is_empty() => {
                                let passed = mine.swap_remove(dice.below(mine.len()));
                                if let Err(back) = to[dice.below(THREADS)].send(passed) {
                                    mine.push(back.0);
                                }
                            }
                            93 => turned(),
                            94 if dice.below(50) == 0 => emptied(),
                            // What a request does: a size comes and goes.
                            _ => drop(Vec::<u8>::with_capacity([2496, 4096, 8360][dice.below(3)])),
                        }
                    }
                    mine.into_iter().for_each(Mine::free);
                    // What the others still pass is theirs no more.
                    from.try_iter().for_each(Mine::free);
                })
            })
            .collect();
        drop(to);
        for thread in threads {
            thread.join().expect("the thread ends in order");
        }
    }
}
