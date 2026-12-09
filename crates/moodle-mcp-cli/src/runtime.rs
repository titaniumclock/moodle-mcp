use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

/// Polls an immediately-ready future produced by synchronous native backends
/// without pulling an async executor into the CLI binary.
pub fn block_on_immediate<F>(future: F) -> F::Output
where
    F: Future,
{
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = pin!(future);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => unreachable!("CLI backends complete synchronously and never yield Pending"),
    }
}
