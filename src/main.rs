use std::process::ExitCode;

fn main() -> ExitCode {
    rwget::run_from_env().into()
}
