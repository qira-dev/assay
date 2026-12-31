//! Terminal UX helpers: `NO_COLOR` precedence (`B11_Q099`) and silent `BrokenPipe` (`B13_Q097`).

use clap::ValueEnum;
use std::io::{self, IsTerminal, Write};

/// Explicit `--color` flag value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ColorChoice {
    /// Detect terminal & environment variables (`NO_COLOR` beats `CLICOLOR_FORCE`).
    Auto,
    /// Force ANSI colors on.
    Always,
    /// Force ANSI colors off.
    Never,
}

/// Evaluates whether ANSI color output should be enabled (`B11_Q099`).
///
/// Precedence:
/// 1. Explicit `--color always` -> `true`, `--color never` -> `false`.
/// 2. Non-empty `NO_COLOR` -> `false` (strictly beats `CLICOLOR_FORCE`).
/// 3. `TERM=dumb` or `CI=true` or non-TTY -> `false` (unless `CLICOLOR_FORCE` non-empty and `NO_COLOR` unset).
pub fn should_use_color<F>(choice: ColorChoice, is_tty: bool, mut env_var: F) -> bool
where
    F: FnMut(&str) -> Option<String>,
{
    match choice {
        ColorChoice::Always => return true,
        ColorChoice::Never => return false,
        ColorChoice::Auto => {}
    }

    if env_var("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return false;
    }

    if env_var("TERM").is_some_and(|v| v.eq_ignore_ascii_case("dumb")) {
        return false;
    }

    if env_var("CI").is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1") {
        return false;
    }

    if env_var("CLICOLOR_FORCE").is_some_and(|v| !v.is_empty() && v != "0") {
        return true;
    }

    is_tty
}

/// Evaluates color preference against the live process environment and stdout TTY state.
pub fn live_use_color(choice: ColorChoice) -> bool {
    should_use_color(choice, io::stdout().is_terminal(), |k| {
        std::env::var(k).ok()
    })
}

/// Writes `text` to `writer`, returning `Ok(true)` on success or `Ok(false)` when `BrokenPipe`
/// occurs so the CLI exits silently with code `0` (`B13_Q097`).
pub fn write_stdout_safe<W: Write>(mut writer: W, text: &str) -> io::Result<bool> {
    match writer
        .write_all(text.as_bytes())
        .and_then(|()| writer.flush())
    {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(err) => Err(err),
    }
}
