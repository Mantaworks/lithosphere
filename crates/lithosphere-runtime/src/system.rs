//! Host installs its own environment explicitly. An inspected program cannot.
use std::{cell::Cell, ffi::c_void};
pub type SystemCallback = unsafe extern "C" fn(*mut c_void, u64) -> u32;
thread_local! {static HANDLER:Cell<Option<SystemCallback>>=const{Cell::new(None)};}
/// Bind a caller-owned handler for this thread; return the prior binding for
/// scoped restoration. No default handler invokes host services.
#[no_mangle]
pub extern "C" fn lithosphere_system_bind_v1(
    handler: Option<SystemCallback>,
) -> Option<SystemCallback> {
    HANDLER.with(|h| h.replace(handler))
}
/// # Safety
/// `context` must obey the caller's callback contract for the duration of a call.
#[no_mangle]
pub unsafe extern "C" fn lithosphere_syscall_v1(context: *mut c_void, continuation: u64) -> u32 {
    if context.is_null() {
        return 2;
    }
    HANDLER.with(|h| match h.get() {
        Some(callback) => unsafe { callback(context, continuation) },
        None => 1,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    unsafe extern "C" fn fixture(context: *mut c_void, next: u64) -> u32 {
        unsafe { context.cast::<u64>().write(next + 1) };
        0
    }
    #[test]
    fn callback_is_explicit_thread_local_and_restorable() {
        let mut state = 0u64;
        let pointer = (&mut state as *mut u64).cast();
        assert_eq!(unsafe { lithosphere_syscall_v1(pointer, 7) }, 1);
        let previous = lithosphere_system_bind_v1(Some(fixture));
        assert!(previous.is_none());
        assert_eq!(unsafe { lithosphere_syscall_v1(pointer, 7) }, 0);
        assert_eq!(state, 8);
        assert_eq!(
            std::thread::spawn(|| {
                let mut state = 0u64;
                unsafe { lithosphere_syscall_v1((&mut state as *mut u64).cast(), 7) }
            })
            .join()
            .unwrap(),
            1
        );
        assert!(lithosphere_system_bind_v1(previous).is_some());
        assert_eq!(unsafe { lithosphere_syscall_v1(pointer, 7) }, 1);
    }
}
