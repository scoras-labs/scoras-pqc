//! The functions of the C API, as a binding declares them: not a use.

use std::os::raw::{c_int, c_void};

unsafe extern "C" {
    pub fn ECDH_compute_key(out: *mut c_void, len: usize, peer: *const c_void) -> c_int;
    pub fn DH_generate_key(dh: *mut c_void) -> c_int;
}
