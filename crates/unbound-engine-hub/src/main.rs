//! CLI binary entry point for `unbound-engine-hub`.

use std::process::ExitCode;

use unbound_engine_hub::HubError;

fn main() -> ExitCode {
    match unbound_engine_hub::run_hub_args(std::env::args().skip(1)) {
        Ok(output) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            if let Some(json_report) = structured_json_report(&err) {
                println!("{json_report}");
            } else {
                eprintln!("error: {err}");
            }
            ExitCode::FAILURE
        }
    }
}

fn structured_json_report(err: &HubError) -> Option<&str> {
    match err {
        HubError::DoctorFailed { report, .. } | HubError::ValidationFailed { report, .. }
            if report.starts_with('{') =>
        {
            Some(report.as_str())
        }
        _ => None,
    }
}
