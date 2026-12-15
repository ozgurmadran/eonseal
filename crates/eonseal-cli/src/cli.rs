//! Command-line syntax (INTENT.md §5, PLAN.md §3.6).

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

/// Quantum-resistant file encryption: age v1 files with an X25519 + ML-KEM-1024 + FrodoKEM-1344 recipient.
#[derive(Debug, Parser)]
#[command(name = "eonseal", version)]
pub(crate) struct Cli {
    /// Show internal error details (positions, offsets).
    #[arg(long, global = true)]
    pub(crate) verbose: bool,

    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Generate an identity, save it passphrase-protected, and write its public key file.
    Keygen {
        /// The identity file [default: the per-user eonseal directory].
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// The public key file [default: the identity path with the extension .pub].
        #[arg(long = "pub", value_name = "FILE")]
        public: Option<PathBuf>,
        /// Overwrite existing files.
        #[arg(long)]
        force: bool,
    },

    /// Print the public key file of an identity.
    Pubkey {
        /// The identity file [default: the per-user eonseal identity].
        #[arg(short, long, value_name = "FILE")]
        identity: Option<PathBuf>,
    },

    /// Show the fingerprint of a public key file.
    Fingerprint {
        /// The public key file.
        public_key: PathBuf,
    },

    /// Change the passphrase of an identity.
    Passwd {
        /// The identity file [default: the per-user eonseal identity].
        #[arg(short, long, value_name = "FILE")]
        identity: Option<PathBuf>,
    },

    /// Encrypt to one or more (at most 255) eonseal recipients.
    Encrypt {
        /// A recipient's public key file. Repeat for several recipients.
        #[arg(short, long = "recipient", value_name = "FILE")]
        recipients: Vec<PathBuf>,
        /// Write ASCII-armored output.
        #[arg(short, long)]
        armor: bool,
        /// The output file; `-` or none means stdout.
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Overwrite an existing output file.
        #[arg(long)]
        force: bool,
        /// The input file; `-` or none means stdin.
        input: Option<PathBuf>,
    },

    /// Decrypt a file (binary or armored).
    Decrypt {
        #[command(flatten)]
        keys: KeyArgs,
        /// The output file; `-` or none means stdout. A file appears only if the whole input verified.
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Overwrite an existing output file.
        #[arg(long)]
        force: bool,
        /// The input file; `-` or none means stdin.
        input: Option<PathBuf>,
    },

    /// Show the format version and the known recipient types of an encrypted file. Needs no key.
    Inspect {
        /// The input file; `-` or none means stdin.
        input: Option<PathBuf>,
    },

    /// Re-encrypt a file in place to new recipients under a fresh file key. The form (binary or armored) is kept;
    /// the file is replaced only if the whole input verified.
    Rekey {
        #[command(flatten)]
        keys: KeyArgs,
        /// A new recipient's public key file. Repeat for several (at most 255).
        #[arg(short, long = "recipient", value_name = "FILE")]
        recipients: Vec<PathBuf>,
        /// The encrypted file to re-encrypt.
        file: PathBuf,
    },
}

/// The keys that open a file, for `decrypt` and `rekey` (FR-9).
#[derive(Debug, Args)]
pub(crate) struct KeyArgs {
    /// An eonseal identity file. Repeat for several [default: the per-user eonseal identity].
    #[arg(short, long = "identity", value_name = "FILE")]
    pub(crate) identities: Vec<PathBuf>,
    /// Also accept age post-quantum (mlkem768x25519) stanzas. For import and migration only.
    #[arg(long)]
    pub(crate) allow_foreign_decrypt: bool,
    /// Also accept age X25519 stanzas. For import and migration only.
    #[arg(long)]
    pub(crate) allow_legacy_decrypt: bool,
    /// A plaintext age identity file (as age-keygen writes it), for the opt-in stanzas. Repeatable.
    #[arg(long = "age-identity", value_name = "FILE")]
    pub(crate) age_identities: Vec<PathBuf>,
}
