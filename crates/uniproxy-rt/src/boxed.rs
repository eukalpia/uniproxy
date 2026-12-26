//! Futures on the heap that are made there.

use std::pin::Pin;

/// `Box::pin(make())`, without a copy: that would make the future on the stack first and then move all of it,
/// and the state of a request is some kilobytes. Here the place is there before the future.
pub fn boxed<F: Future>(make: impl FnOnce() -> F) -> Pin<Box<F>> {
    let place = Box::new_uninit();
    Box::into_pin(Box::write(place, make()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn it_runs_as_any_other() {
        let of = 41;
        assert_eq!(crate::block_on(super::boxed(|| async move { of + 1 })), 42);
    }
}
