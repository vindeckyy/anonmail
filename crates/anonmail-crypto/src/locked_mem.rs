use crate::{CryptoError, PURB_LEN};
use core::fmt;
use core::ptr::NonNull;
use zeroize::Zeroize;

// Dedicated anonymous page-aligned slab memory excluded from core dumps, wiped on fork,
// and locked in RAM where permitted.
pub struct LockedEpochSlab {
    ptr: NonNull<u8>,
    num_slots: usize,
    alloc_len: usize,
    mlocked: bool,
    core_dump_excluded: bool,
    wipe_on_fork: bool,
}

// Safety: LockedEpochSlab exclusively owns its anonymous mapping with no shared interior aliasing.
unsafe impl Send for LockedEpochSlab {}
unsafe impl Sync for LockedEpochSlab {}

impl fmt::Debug for LockedEpochSlab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedEpochSlab")
            .field("num_slots", &self.num_slots)
            .field("alloc_len", &self.alloc_len)
            .field("mlocked", &self.mlocked)
            .field("core_dump_excluded", &self.core_dump_excluded)
            .field("wipe_on_fork", &self.wipe_on_fork)
            .finish()
    }
}

impl LockedEpochSlab {
    pub fn page_size() -> usize {
        os_mem::page_size()
    }

    pub fn new(num_slots: usize) -> Self {
        Self::try_new(num_slots).expect("anonymous page-aligned slab allocation failed")
    }

    pub fn try_new(num_slots: usize) -> Result<Self, CryptoError> {
        Self::allocate(num_slots, false)
    }

    // Fails closed if the OS refuses to pin the slab in physical RAM (or exclude it from core
    // dumps on platforms supporting per-mapping dump exclusion).
    pub fn new_strict(num_slots: usize) -> Result<Self, CryptoError> {
        Self::allocate(num_slots, true)
    }

    fn allocate(num_slots: usize, strict_mlock: bool) -> Result<Self, CryptoError> {
        if num_slots == 0 {
            return Ok(Self {
                ptr: NonNull::dangling(),
                num_slots: 0,
                alloc_len: 0,
                mlocked: false,
                core_dump_excluded: false,
                wipe_on_fork: false,
            });
        }

        let byte_len = num_slots
            .checked_mul(PURB_LEN)
            .ok_or(CryptoError::MemoryAllocation)?;
        let page = os_mem::page_size();
        let alloc_len = byte_len
            .checked_next_multiple_of(page)
            .ok_or(CryptoError::MemoryAllocation)?;
        if alloc_len > isize::MAX as usize {
            return Err(CryptoError::MemoryAllocation);
        }

        // Safety: alloc_len is non-zero, <= isize::MAX, and page-aligned.
        let raw_ptr = unsafe { os_mem::alloc_anonymous(alloc_len) }?;
        let ptr = NonNull::new(raw_ptr).ok_or(CryptoError::MemoryAllocation)?;

        // Apply core-dump exclusion and fork-wipe unconditionally even if RLIMIT_MEMLOCK denies mlock.
        let core_dump_excluded = unsafe { os_mem::exclude_core_dump(ptr.as_ptr(), alloc_len) };
        let wipe_on_fork = unsafe { os_mem::wipe_on_fork(ptr.as_ptr(), alloc_len) };
        let mlocked = unsafe { os_mem::lock(ptr.as_ptr(), alloc_len) };

        let strict_failed = strict_mlock
            && (!mlocked || (os_mem::SUPPORTS_CORE_DUMP_EXCLUSION && !core_dump_excluded));
        if strict_failed {
            // Unmap the virgin zero-filled mapping directly without faulting physical pages via zeroize.
            unsafe {
                if mlocked {
                    os_mem::unlock(ptr.as_ptr(), alloc_len);
                }
                os_mem::free_anonymous(ptr.as_ptr(), alloc_len);
            }
            return Err(CryptoError::MemoryLockFailed);
        }

        Ok(Self {
            ptr,
            num_slots,
            alloc_len,
            mlocked,
            core_dump_excluded,
            wipe_on_fork,
        })
    }

    pub fn is_mlocked(&self) -> bool {
        self.mlocked
    }

    pub fn is_core_dump_excluded(&self) -> bool {
        self.core_dump_excluded
    }

    pub fn is_wipe_on_fork(&self) -> bool {
        self.wipe_on_fork
    }

    pub fn as_ptr(&self) -> *const u8 {
        self.ptr.as_ptr()
    }

    pub fn is_page_aligned(&self) -> bool {
        if self.alloc_len == 0 {
            return true;
        }
        (self.ptr.as_ptr() as usize).is_multiple_of(Self::page_size())
    }

    pub fn slots(&self) -> &[[u8; PURB_LEN]] {
        if self.num_slots == 0 {
            return &[];
        }
        // Safety: ptr is valid, initialized, page-aligned, and alloc_len <= isize::MAX.
        unsafe {
            core::slice::from_raw_parts(self.ptr.as_ptr().cast::<[u8; PURB_LEN]>(), self.num_slots)
        }
    }

    pub fn slots_mut(&mut self) -> &mut [[u8; PURB_LEN]] {
        if self.num_slots == 0 {
            return &mut [];
        }
        // Safety: &mut self grants exclusive access to the initialized anonymous mapping.
        unsafe {
            core::slice::from_raw_parts_mut(
                self.ptr.as_ptr().cast::<[u8; PURB_LEN]>(),
                self.num_slots,
            )
        }
    }

    pub fn xor_in_slab(&mut self, other: &[[u8; PURB_LEN]]) -> Result<(), CryptoError> {
        if self.num_slots != other.len() {
            return Err(CryptoError::SlabLengthMismatch {
                expected: self.num_slots,
                actual: other.len(),
            });
        }
        for (dst, src) in self.slots_mut().iter_mut().zip(other.iter()) {
            for (d, s) in dst.iter_mut().zip(src.iter()) {
                *d ^= *s;
            }
        }
        Ok(())
    }

    pub fn shannon_entropy_bits_per_byte(&self) -> f64 {
        let mut counts = [0u64; 256];
        let mut total = 0u64;
        for slot in self.slots() {
            for &b in slot {
                counts[b as usize] += 1;
                total += 1;
            }
        }
        if total == 0 {
            return 0.0;
        }
        let total_f = total as f64;
        let mut entropy = 0.0f64;
        for &c in &counts {
            if c > 0 {
                let p = (c as f64) / total_f;
                entropy -= p * p.log2();
            }
        }
        entropy
    }
}

impl Drop for LockedEpochSlab {
    fn drop(&mut self) {
        if self.alloc_len == 0 {
            return;
        }
        // Safety: ptr exclusively owns alloc_len <= isize::MAX writable bytes until unmapped below.
        unsafe {
            let bytes = core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.alloc_len);
            bytes.zeroize();
            if self.mlocked {
                os_mem::unlock(self.ptr.as_ptr(), self.alloc_len);
            }
            os_mem::free_anonymous(self.ptr.as_ptr(), self.alloc_len);
        }
    }
}

#[cfg(all(unix, not(miri)))]
mod os_mem {
    use crate::CryptoError;
    use core::ffi::c_void;

    #[cfg(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    pub const SUPPORTS_CORE_DUMP_EXCLUSION: bool = true;

    #[cfg(not(any(
        target_os = "linux",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    pub const SUPPORTS_CORE_DUMP_EXCLUSION: bool = false;

    pub fn page_size() -> usize {
        // Safety: sysconf(_SC_PAGESIZE) is thread-safe and has no preconditions.
        let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if sz > 0 {
            sz as usize
        } else {
            4096
        }
    }

    pub unsafe fn alloc_anonymous(len: usize) -> Result<*mut u8, CryptoError> {
        let ptr = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED || ptr.is_null() {
            return Err(CryptoError::MemoryAllocation);
        }
        Ok(ptr.cast::<u8>())
    }

    pub unsafe fn exclude_core_dump(ptr: *mut u8, len: usize) -> bool {
        #[cfg(target_os = "linux")]
        {
            unsafe { libc::madvise(ptr.cast::<c_void>(), len, libc::MADV_DONTDUMP) == 0 }
        }
        #[cfg(any(
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        {
            unsafe { libc::madvise(ptr.cast::<c_void>(), len, libc::MADV_NOCORE) == 0 }
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "openbsd",
            target_os = "netbsd"
        )))]
        {
            let _ = (ptr, len);
            false
        }
    }

    pub unsafe fn wipe_on_fork(ptr: *mut u8, len: usize) -> bool {
        #[cfg(target_os = "linux")]
        {
            unsafe { libc::madvise(ptr.cast::<c_void>(), len, libc::MADV_WIPEONFORK) == 0 }
        }
        #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
        {
            unsafe { libc::minherit(ptr.cast::<c_void>(), len, libc::MAP_INHERIT_ZERO) == 0 }
        }
        #[cfg(target_os = "freebsd")]
        {
            unsafe { libc::minherit(ptr.cast::<c_void>(), len, libc::INHERIT_ZERO) == 0 }
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "freebsd"
        )))]
        {
            let _ = (ptr, len);
            false
        }
    }

    pub unsafe fn lock(ptr: *mut u8, len: usize) -> bool {
        unsafe { libc::mlock(ptr.cast::<c_void>(), len) == 0 }
    }

    pub unsafe fn unlock(ptr: *mut u8, len: usize) {
        unsafe {
            let _ = libc::munlock(ptr.cast::<c_void>(), len);
        }
    }

    pub unsafe fn free_anonymous(ptr: *mut u8, len: usize) {
        unsafe {
            let _ = libc::munmap(ptr.cast::<c_void>(), len);
        }
    }
}

#[cfg(all(windows, not(miri)))]
mod os_mem {
    use crate::CryptoError;
    use core::ffi::c_void;

    pub const SUPPORTS_CORE_DUMP_EXCLUSION: bool = false;

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READWRITE: u32 = 0x04;

    #[repr(C)]
    #[allow(dead_code)]
    struct SystemInfo {
        oem_id: u32,
        page_size: u32,
        min_app_addr: *mut c_void,
        max_app_addr: *mut c_void,
        active_proc_mask: usize,
        num_processors: u32,
        processor_type: u32,
        alloc_granularity: u32,
        processor_level: u16,
        processor_revision: u16,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn GetProcessWorkingSetSize(
            process: *mut c_void,
            min_ws: *mut usize,
            max_ws: *mut usize,
        ) -> i32;
        fn SetProcessWorkingSetSize(process: *mut c_void, min_ws: usize, max_ws: usize) -> i32;
        fn GetSystemInfo(info: *mut SystemInfo);
        fn VirtualAlloc(
            addr: *mut c_void,
            size: usize,
            alloc_type: u32,
            protect: u32,
        ) -> *mut c_void;
        fn VirtualFree(addr: *mut c_void, size: usize, free_type: u32) -> i32;
        fn VirtualLock(addr: *mut c_void, size: usize) -> i32;
        fn VirtualUnlock(addr: *mut c_void, size: usize) -> i32;
    }

    pub fn page_size() -> usize {
        let mut info = core::mem::MaybeUninit::<SystemInfo>::zeroed();
        unsafe {
            GetSystemInfo(info.as_mut_ptr());
            let sz = info.assume_init().page_size as usize;
            if sz > 0 {
                sz
            } else {
                4096
            }
        }
    }

    pub unsafe fn alloc_anonymous(len: usize) -> Result<*mut u8, CryptoError> {
        let ptr = unsafe {
            VirtualAlloc(
                core::ptr::null_mut(),
                len,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if ptr.is_null() {
            return Err(CryptoError::MemoryAllocation);
        }
        Ok(ptr.cast::<u8>())
    }

    pub unsafe fn exclude_core_dump(_ptr: *mut u8, _len: usize) -> bool {
        false
    }

    pub unsafe fn wipe_on_fork(_ptr: *mut u8, _len: usize) -> bool {
        false
    }

    pub unsafe fn lock(ptr: *mut u8, len: usize) -> bool {
        if unsafe { VirtualLock(ptr.cast::<c_void>(), len) != 0 } {
            return true;
        }
        // Default Windows working-set quota (~200 KiB) is smaller than a 4 MiB epoch slab;
        // raise the process working-set quota and retry once.
        unsafe {
            let proc = GetCurrentProcess();
            let mut min_ws: usize = 0;
            let mut max_ws: usize = 0;
            if GetProcessWorkingSetSize(proc, &mut min_ws, &mut max_ws) != 0 {
                let target_min = min_ws.saturating_add(len);
                let target_max = max_ws.max(target_min.saturating_add(len));
                if SetProcessWorkingSetSize(proc, target_min, target_max) != 0 {
                    return VirtualLock(ptr.cast::<c_void>(), len) != 0;
                }
            }
        }
        false
    }

    pub unsafe fn unlock(ptr: *mut u8, len: usize) {
        unsafe {
            let _ = VirtualUnlock(ptr.cast::<c_void>(), len);
        }
    }

    pub unsafe fn free_anonymous(ptr: *mut u8, _len: usize) {
        unsafe {
            let _ = VirtualFree(ptr.cast::<c_void>(), 0, MEM_RELEASE);
        }
    }
}

#[cfg(any(miri, not(any(unix, windows))))]
mod os_mem {
    use crate::CryptoError;
    use std::alloc::{alloc_zeroed, dealloc, Layout};

    pub const SUPPORTS_CORE_DUMP_EXCLUSION: bool = false;

    pub fn page_size() -> usize {
        4096
    }

    pub unsafe fn alloc_anonymous(len: usize) -> Result<*mut u8, CryptoError> {
        let layout =
            Layout::from_size_align(len, page_size()).map_err(|_| CryptoError::MemoryAllocation)?;
        let ptr = unsafe { alloc_zeroed(layout) };
        if ptr.is_null() {
            return Err(CryptoError::MemoryAllocation);
        }
        Ok(ptr)
    }

    pub unsafe fn exclude_core_dump(_ptr: *mut u8, _len: usize) -> bool {
        false
    }

    pub unsafe fn wipe_on_fork(_ptr: *mut u8, _len: usize) -> bool {
        false
    }

    pub unsafe fn lock(_ptr: *mut u8, _len: usize) -> bool {
        false
    }

    pub unsafe fn unlock(_ptr: *mut u8, _len: usize) {}

    pub unsafe fn free_anonymous(ptr: *mut u8, len: usize) {
        if let Ok(layout) = Layout::from_size_align(len, page_size()) {
            unsafe { dealloc(ptr, layout) };
        }
    }
}
