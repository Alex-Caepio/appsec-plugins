use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match appsec_cockpit::dispatch(&args) {
        Ok(code) => ExitCode::from(appsec_cockpit::normalize_exit_code(code)),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}
