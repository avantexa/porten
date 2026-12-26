//! Hands memory back to the system once a crowd of connections has left.
//!
//! What the proxy frees is not returned to the system by itself. The C
//! library, which allocates for it, gives back only what is free at the very
//! top of its heap, and a few small pieces still in use among the freed ones
//! pin all the rest. After a storm of reconnecting WebSockets the proxy then
//! holds ten times what it uses: memory that counts against its limit, and
//! that it can be killed for.
//!
//! So when the open connections have fallen a long way and stayed there, the
//! C library is asked to return what is free. Only then: a proxy whose
//! connections come and go at a steady level reuses its memory, and returning
//! it would only make the system hand it out again.
//!
//! This only works with pages of the ordinary size. Where the system backs
//! memory with huge pages of 2 MiB by itself, it fills what was returned
//! with them again: a crowd then takes a huge page wherever it touches a
//! byte, and the pages that were handed back in part stay counted in full.
//! Measured so, the proxy held more after each crowd than it would have
//! without handing anything back. So the proxy turns huge pages off for
//! itself, as Redis does for the same reason.

use std::time::Instant;

/// How many files connections must have given up for the memory they leave
/// behind to be worth returning. A proxied connection holds two.
const WORTH: usize = 256;

/// For how many seconds the connections must have stayed low. Shorter dips
/// are filled again before the memory is missed.
const SETTLED: u32 = 5;

/// Watches the open connections fall.
#[derive(Default)]
pub struct Ebb {
    /// The most files connections held since memory was last handed back.
    peak: usize,
    /// For how many seconds they have held less than half of that.
    low: u32,
}

impl Ebb {
    /// To be called once a second with the files that connections hold.
    /// Says whether so many of them have gone, and stayed away, that the
    /// memory they used should be handed back now.
    pub fn second(&mut self, open: usize) -> bool {
        self.peak = self.peak.max(open);
        if open > self.peak / 2 || self.peak - open < WORTH {
            self.low = 0;
            return false;
        }
        self.low += 1;
        if self.low < SETTLED {
            return false;
        }
        // From here on, a fall is one from where the connections are now.
        self.peak = open;
        self.low = 0;
        true
    }
}

/// Has the system back the proxy's memory with pages of the ordinary size
/// only, which is what handing memory back relies on. To be called before
/// any thread is started. A system that will not have it is left as it is.
pub fn small_pages() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    if let Err(e) = nix::sys::prctl::set_thp_disable(true) {
        log::debug!("transparent huge pages stay as the system has them: {e}");
    }
}

/// Hands the memory the proxy has freed back to the system, away from the
/// threads that serve requests, and says in the log what came of it, and
/// `why` it was done.
pub fn hand_back(why: &str) {
    let why = why.to_string();
    tokio::spawn(async move {
        // What the workers keep for their next requests is free as well,
        // and the C library can only return what it holds itself.
        crate::blocks::returned().await;
        tokio::task::spawn_blocking(move || {
            let before = resident();
            let began = Instant::now();
            if !trim() {
                return;
            }
            let took = began.elapsed();
            if let (Some(before), Some(after)) = (before, resident()) {
                log::info!(
                    "{why}: handed {} MiB of memory back to the system in {} ms, {} MiB still held",
                    before.saturating_sub(after) / 1024,
                    took.as_millis(),
                    after / 1024
                );
            }
        });
    });
}

/// Asks the C library to return to the system all the memory that is free.
/// Says whether any was returned.
///
/// This is the only `unsafe` in the proxy, and it is so only because every
/// call out of Rust is. The function takes a number and no pointer, may be
/// called from any thread at any time, and moves nothing that is in use.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[allow(unsafe_code)]
fn trim() -> bool {
    // SAFETY: `malloc_trim` has no conditions to meet; see above.
    unsafe { libc::malloc_trim(0) != 0 }
}

/// Other C libraries either return memory by themselves or have no way to
/// be asked.
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn trim() -> bool {
    false
}

/// The memory the process holds, in KiB, where the system says.
fn resident() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find_map(|l| l.strip_prefix("VmRSS:"))?;
    line.split_whitespace().next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Feeds the count of each second, and returns the seconds, counted from
    /// one, at which memory was handed back.
    fn handed_back(ebb: &mut Ebb, counts: impl IntoIterator<Item = usize>) -> Vec<usize> {
        let counts = counts.into_iter().enumerate();
        counts
            .filter_map(|(at, open)| ebb.second(open).then_some(at + 1))
            .collect()
    }

    #[test]
    fn memory_is_handed_back_after_a_crowd_has_left() {
        let mut ebb = Ebb::default();
        // 1,700 WebSockets come, stay, and leave within a second.
        let crowd = [0, 1200, 3400, 3400, 3400, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        // Once, five seconds after they left, and not again.
        assert_eq!(handed_back(&mut ebb, crowd), [10]);
        // The next crowd is treated like the first.
        assert_eq!(handed_back(&mut ebb, crowd), [10]);
    }

    #[test]
    fn a_steady_level_is_left_alone() {
        let mut ebb = Ebb::default();
        // Never under half of the most there was.
        let steady = (0..600).map(|second| 2000 + (second * 37) % 1500);
        assert!(handed_back(&mut ebb, steady).is_empty());
        // Nor is a fall that is too small to matter, however far it goes.
        let mut ebb = Ebb::default();
        let few = [200, 200, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(handed_back(&mut ebb, few).is_empty());
    }

    #[test]
    fn a_short_dip_is_left_alone() {
        let mut ebb = Ebb::default();
        // Low for four seconds, back, and low for four again.
        let dips = [3000, 100, 100, 100, 100, 2800, 100, 100, 100, 100, 2900];
        assert!(handed_back(&mut ebb, dips).is_empty());
        // Then low for good.
        assert_eq!(handed_back(&mut ebb, [100; 8]), [5]);
    }

    #[test]
    fn a_long_fall_hands_back_in_a_few_steps() {
        let mut ebb = Ebb::default();
        // A drain: 100 files fewer every second, from 6,000 down to none.
        let drain = (0..=60).map(|second| 6000 - second * 100);
        // First when half have been gone for a while, then from there.
        assert_eq!(handed_back(&mut ebb, drain), [35, 52, 61]);
    }

    /// The call itself, where there is one to make: memory freed in the
    /// middle of the heap stays with the process until it is asked for.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn freed_memory_goes_back_to_the_system() {
        const PIECE: usize = 64 * 1024;
        // 64 MiB in pieces the size of the proxy's buffers. Every second
        // one stays in use, so each freed one lies between two that are
        // not. Memory freed at the end of a heap goes back by itself, before
        // anything is asked, and where threads share a heap a small piece
        // allocated after a large one does not always lie behind it.
        let mut kept = Vec::new();
        let mut freed = Vec::new();
        for _ in 0..512 {
            freed.push(vec![1u8; PIECE]);
            kept.push(vec![1u8; PIECE]);
        }
        drop(freed);
        let before = resident().unwrap();
        assert!(trim());
        let after = resident().unwrap();
        // Other tests allocate meanwhile, so not all 32 MiB show.
        assert!(before >= after + 16 * 1024, "{before} KiB, then {after}");
        drop(kept);
    }
}
