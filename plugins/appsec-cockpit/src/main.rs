use std::io::{self, Write};
use std::process::ExitCode;

fn write_stderr_line(msg: &str) {
    let mut err = io::stderr().lock();
    let _ = writeln!(err, "{msg}");
    let _ = err.flush();
}

fn main() -> ExitCode {
    let mut args = Vec::new();
    for (idx, raw) in std::env::args_os().skip(1).enumerate() {
        match raw.into_string() {
            Ok(s) => args.push(s),
            Err(bad) => {
                write_stderr_line(&format!(
                    "error: CLI argument #{} is not valid UTF-8: {}",
                    idx + 1,
                    bad.to_string_lossy()
                ));
                return ExitCode::from(1);
            }
        }
    }
    match appsec_cockpit::dispatch(&args) {
        Ok(code) => ExitCode::from(appsec_cockpit::normalize_exit_code(code)),
        Err(err) => {
            write_stderr_line(&format!("error: {err}"));
            ExitCode::from(1)
        }
    }
}
