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
            let code = err.exit_code();
            if let Some(json_report) = structured_json_report(&err) {
                println!("{json_report}");
            } else {
                eprintln!("error: {err}");
            }
            ExitCode::from(code)
        }
    }
}

fn structured_json_report(err: &HubError) -> Option<&str> {
    match err {
        HubError::DoctorFailed { report, .. }
        | HubError::ValidationFailed { report, .. }
        | HubError::ScaffoldFailed { report, .. }
        | HubError::ReplayDiverged { report, .. }
        | HubError::BundleFailed { report, .. }
        | HubError::BundleChanged { report, .. }
            if report.starts_with('{') =>
        {
            Some(report.as_str())
        }
        _ => None,
    }
}
