#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! CLI entry point for `assay`.

use std::process::ExitCode;

fn run(args: &[String]) -> (ExitCode, String) {
    match args.first().map(String::as_str) {
        Some("--version") | Some("-V") => (
            ExitCode::SUCCESS,
            format!("assay {}\n", env!("CARGO_PKG_VERSION")),
        ),
        None => (
            ExitCode::SUCCESS,
            format!("assay {} (M0 skeleton)\n", env!("CARGO_PKG_VERSION")),
        ),
        Some(other) => (
            ExitCode::from(4),
            format!("error: unknown argument '{other}' (supported: --version, -V)\n"),
        ),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (code, message) = run(&args);
    if code == ExitCode::SUCCESS {
        print!("{message}");
    } else {
        eprint!("{message}");
    }
    code
}

#[cfg(test)]
mod tests {
    use super::run;
    use std::process::ExitCode;

    #[test]
    fn version_flag_exits_zero() {
        let (code, out) = run(&["--version".to_owned()]);
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(out.starts_with("assay "));
    }

    #[test]
    fn unknown_arg_exits_usage_error() {
        let (code, out) = run(&["--does-not-exist".to_owned()]);
        assert_eq!(code, ExitCode::from(4));
        assert!(out.contains("unknown argument"));
    }
}
