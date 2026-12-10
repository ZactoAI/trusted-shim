//! The root helper for image-file disks; see `trusted_shim::disk`. The shim
//! runs it through `sudo -n`, with exactly one operation on its command line.
use std::process::ExitCode;
use trusted_shim::disk::{self, Op, Refusal};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Ok(op) = Op::parse(&args) else {
        return ExitCode::from(disk::EXIT_USAGE as u8);
    };
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return ExitCode::from(disk::EXIT_USAGE as u8);
    }
    if op == Op::Check {
        let missing = disk::missing_tools();
        if !missing.is_empty() {
            eprintln!(
                "trusted-shim-disk: no {} in /usr/sbin, /sbin, /usr/bin or /bin",
                missing.join(", ")
            );
            return ExitCode::FAILURE;
        }
    }
    match disk::execute(std::path::Path::new(disk::ROOT), &op) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Refusal::Shrink) => ExitCode::from(disk::EXIT_SHRINK as u8),
        Err(Refusal::Conflict) => ExitCode::from(disk::EXIT_CONFLICT as u8),
        Err(Refusal::Failed) => ExitCode::FAILURE,
    }
}
