//! Watch-mode runner supporting TTY redraw vs non-TTY timestamped lines and cooperative `AtomicBool` cancel.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Formats one watch-mode status frame: ANSI clear+home on TTY, timestamped line on non-TTY.
pub fn format_watch_frame(is_tty: bool, tick: usize, summary: &str) -> String {
    if is_tty {
        format!("\x1b[2J\x1b[H[assay watch #{tick}]\n{summary}")
    } else {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        format!("[{secs}s] [assay watch #{tick}] {summary}")
    }
}

/// Runs `step_fn` repeatedly every `interval` until `cancel` becomes true or `max_ticks` is reached.
pub fn run_watch_loop<W, F>(
    mut writer: W,
    is_tty: bool,
    interval: Duration,
    max_ticks: Option<usize>,
    cancel: &AtomicBool,
    mut step_fn: F,
) -> std::io::Result<()>
where
    W: Write,
    F: FnMut(usize) -> String,
{
    let mut tick = 0usize;
    while !cancel.load(Ordering::Relaxed) {
        tick += 1;
        let summary = step_fn(tick);
        let frame = format_watch_frame(is_tty, tick, &summary);
        if let Err(err) = writer
            .write_all(frame.as_bytes())
            .and_then(|()| writer.flush())
        {
            if err.kind() == std::io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(err);
        }
        if max_ticks.is_some_and(|limit| tick >= limit) {
            break;
        }
        let step = Duration::from_millis(50);
        let mut slept = Duration::ZERO;
        while slept < interval && !cancel.load(Ordering::Relaxed) {
            let chunk = (interval - slept).min(step);
            thread::sleep(chunk);
            slept += chunk;
        }
    }
    Ok(())
}
