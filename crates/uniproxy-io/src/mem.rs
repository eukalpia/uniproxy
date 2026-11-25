//! Returning freed heap memory to the operating system.

/// Hands memory the allocator holds but no longer uses back to the OS. Call it after a
/// large transient load such as parsing and compiling the configuration: the parse tree
/// is freed but its pages otherwise stay resident for the life of the process.
///
/// glibc: `malloc_trim(0)`. macOS: `malloc_zone_pressure_relief` on all zones. Elsewhere
/// (musl, BSD): nothing, those allocators return memory on their own.
pub fn release_free_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim only walks glibc's own arenas; any pad value is valid.
    unsafe {
        libc::malloc_trim(0);
    }
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            // <malloc/malloc.h>: size_t malloc_zone_pressure_relief(malloc_zone_t *zone, size_t goal);
            fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: libc::size_t) -> libc::size_t;
        }
        // SAFETY: a null zone means every zone, and goal 0 means "as much as possible"; the
        // call only releases pages that hold no live allocation.
        unsafe {
            malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn release_after_freeing_a_large_heap_keeps_live_data_intact() {
        let keep: Vec<u64> = (0..1000).collect();
        let garbage: Vec<Vec<u8>> = (0..2000).map(|i| vec![i as u8; 4096]).collect();
        drop(garbage);
        super::release_free_memory();
        assert_eq!(keep.iter().sum::<u64>(), 499_500);
    }
}
