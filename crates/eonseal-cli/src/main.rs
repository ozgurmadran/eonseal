//! The `eonseal` binary: wires the terminal and stdio into [`eonseal_cli::run`].

#![forbid(unsafe_code)]

use std::io::{self, BufWriter, IsTerminal, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let stdin = io::stdin();
    let mut stdin = stdin.lock();
    let stdout = io::stdout();
    let stdout_is_terminal = stdout.is_terminal();
    let mut stdout = BufWriter::new(stdout.lock());
    let mut stderr = io::stderr();
    let mut prompt = eonseal_cli::TtyPrompt;
    let code = {
        let mut env = eonseal_cli::Env {
            prompt: &mut prompt,
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
            stdout_is_terminal,
        };
        eonseal_cli::run(std::env::args_os(), &mut env)
    };
    let _ = stdout.flush();
    ExitCode::from(code)
}
