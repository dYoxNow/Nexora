//! A single private Windows allocation per live key or password field.
//! VirtualLock works on pages, so the region must never share a heap page.
use anyhow::{Context, Result, bail};
use std::ops::{Deref, DerefMut};
use std::ptr::{self, NonNull};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualLock,
    VirtualUnlock,
};
use zeroize::Zeroize;

pub(crate) struct Locked<const N: usize>(NonNull<[u8; N]>);

// SAFETY: the unique owner can change threads. Only &mut exposes a writable
// slice. The allocation belongs to the process, never to a particular thread.
unsafe impl<const N: usize> Send for Locked<N> {}

impl<const N: usize> Locked<N> {
    pub(crate) fn new() -> Result<Self> {
        const { assert!(N > 0 && N <= 4096) }
        // SAFETY: Windows reserves a fresh, zero-initialized, non-executable
        // region with at least N bytes. A null result is never dereferenced.
        let raw = unsafe { VirtualAlloc(ptr::null(), N, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) };
        let page =
            NonNull::new(raw.cast::<[u8; N]>()).context("Brak pamięci dla bufora chronionego.")?;
        // SAFETY: the whole requested range was just committed and is still empty.
        if unsafe { VirtualLock(raw, N) } == 0 {
            // SAFETY: release the original reservation, with no live references.
            unsafe { VirtualFree(raw, 0, MEM_RELEASE) };
            bail!("System nie przyznał chronionej pamięci. Zamknij zbędne programy i ponów próbę.");
        }
        Ok(Self(page))
    }
}

impl<const N: usize> Deref for Locked<N> {
    type Target = [u8; N];

    fn deref(&self) -> &Self::Target {
        // SAFETY: this reference cannot outlive the region or overlap a writer.
        unsafe { self.0.as_ref() }
    }
}

impl<const N: usize> DerefMut for Locked<N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: the owner is borrowed exclusively for this slice's lifetime.
        unsafe { self.0.as_mut() }
    }
}

impl<const N: usize> Drop for Locked<N> {
    fn drop(&mut self) {
        self.deref_mut().zeroize();
        let raw = self.0.as_ptr().cast();
        // SAFETY: this address is the original page-aligned reservation. Its
        // contents have been cleared. No references survive the owner's drop.
        unsafe {
            VirtualUnlock(raw, N);
            VirtualFree(raw, 0, MEM_RELEASE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_buffers_are_in_separate_regions_and_can_move_between_threads() {
        let first = Locked::<64>::new().unwrap();
        let mut other = Locked::<1024>::new().unwrap();
        assert_ne!(
            first.as_ptr() as usize / 4096,
            other.as_ptr() as usize / 4096
        );
        assert!(first.iter().chain(other.iter()).all(|b| *b == 0));
        other.fill(42);
        std::thread::spawn(move || {
            assert!(other.iter().all(|b| *b == 42));
        })
        .join()
        .unwrap();
        assert!(first.iter().all(|b| *b == 0));
    }
}
