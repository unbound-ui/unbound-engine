//! CLI binary entry point for `unbound-engine-hub`.

use std::process::ExitCode;

fn main() -> ExitCode {
    match unbound_engine_hub::run_hub_args(std::env::args().skip(1)) {
        Ok(output) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
