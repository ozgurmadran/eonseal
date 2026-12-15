//! CLI tests with an injected passphrase prompt and in-memory stdio (PLAN.md §3.6, Gate P3, T15).
//!
//! THROWAWAY TEST KEYS ONLY. Every identity load or save runs scrypt at log N = 20 (about 1 GiB), so all CLI runs
//! of this binary are serialized.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::VecDeque;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use eonseal_cli::{Env, PassphrasePrompt, exit, run};
use eonseal_core::{
    Error, Identity, KeyFileError, Overwrite, Recipient, SecretString, TEMP_PREFIX, decrypt_file,
};

const T4B_PASS: &str = "THROWAWAY TEST KEY - NEVER USE - eonseal T4b";
const NEW_PASS: &str = "a new passphrase for the tests";
const KEYGEN_PASS: &str = "keygen passphrase for the tests";

fn lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

struct FixedPrompt {
    answers: VecDeque<String>,
    asked: usize,
}

impl PassphrasePrompt for FixedPrompt {
    fn passphrase(&mut self, _prompt: &str) -> io::Result<SecretString> {
        self.asked += 1;
        self.answers
            .pop_front()
            .map(SecretString::from)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no terminal in this test"))
    }
}

struct Outcome {
    code: u8,
    stdout: Vec<u8>,
    stderr: String,
    prompts: usize,
}

fn eonseal(args: &[&str], passphrases: &[&str], stdin: &[u8]) -> Outcome {
    eonseal_with_tty(args, passphrases, stdin, false)
}

fn eonseal_with_tty(
    args: &[&str],
    passphrases: &[&str],
    mut stdin: &[u8],
    stdout_is_terminal: bool,
) -> Outcome {
    let _guard = lock();
    let mut prompt = FixedPrompt {
        answers: passphrases.iter().map(|p| (*p).to_owned()).collect(),
        asked: 0,
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = {
        let mut env = Env {
            prompt: &mut prompt,
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
            stdout_is_terminal,
        };
        run(
            std::iter::once("eonseal").chain(args.iter().copied()),
            &mut env,
        )
    };
    Outcome {
        code,
        stdout,
        stderr: String::from_utf8(stderr).unwrap(),
        prompts: prompt.asked,
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("eonseal-cli-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn testdata(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(rel)
}

fn leftovers(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(TEMP_PREFIX))
        .collect()
}

#[cfg(unix)]
fn make_private(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(not(unix))]
fn make_private(_path: &Path) {}

/// A private copy of the T4b throwaway identity (THROWAWAY TEST KEY — NEVER USE).
fn t4b_copy(dir: &Path) -> PathBuf {
    let path = dir.join("t4b.eonseal");
    fs::copy(testdata("t4b/identity.eonseal"), &path).unwrap();
    make_private(&path);
    path
}

fn t4b_pub() -> PathBuf {
    testdata("t4b/identity.pub")
}

fn load(path: &Path, passphrase: &str) -> Result<Identity, Error> {
    let _guard = lock();
    Identity::load(path, SecretString::from(passphrase))
}

fn plaintext() -> Vec<u8> {
    (0u32..100_000).map(|i| (i % 251) as u8).collect()
}

/// Gate P3: keygen → encrypt (file and stdin/stdout, binary and armored) → decrypt → byte-identical.
#[test]
fn cli_keygen_encrypt_decrypt_roundtrip() {
    let dir = scratch("roundtrip");
    let id = dir.join("keys").join("id.eonseal");
    let public = dir.join("keys").join("id.pub");
    let out = eonseal(&["keygen", "-o", s(&id)], &[KEYGEN_PASS, KEYGEN_PASS], b"");
    assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);
    assert!(out.stderr.contains("Fingerprint: "));
    assert!(
        fs::read(&id)
            .unwrap()
            .starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
    );
    Recipient::load(&public).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&id).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let data = plaintext();
    let input = dir.join("plain.bin");
    fs::write(&input, &data).unwrap();

    // Files.
    let encrypted = dir.join("plain.age");
    let out = eonseal(
        &["encrypt", "-r", s(&public), "-o", s(&encrypted), s(&input)],
        &[],
        b"",
    );
    assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);
    assert_eq!(out.prompts, 0);
    let decrypted = dir.join("plain.out");
    let out = eonseal(
        &["decrypt", "-i", s(&id), "-o", s(&decrypted), s(&encrypted)],
        &[KEYGEN_PASS],
        b"",
    );
    assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);
    assert_eq!(fs::read(&decrypted).unwrap(), data);

    // stdin → stdout, with "-" for stdout.
    let out = eonseal(&["encrypt", "-r", s(&public), "-o", "-"], &[], &data);
    assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);
    let out = eonseal(&["decrypt", "-i", s(&id)], &[KEYGEN_PASS], &out.stdout);
    assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);
    assert_eq!(out.stdout, data);
    assert!(
        out.stderr
            .contains("not verified until eonseal exits with status 0")
    );

    // Armored.
    let armored = dir.join("plain.asc");
    let out = eonseal(
        &[
            "encrypt",
            "-a",
            "-r",
            s(&public),
            "-o",
            s(&armored),
            s(&input),
        ],
        &[],
        b"",
    );
    assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);
    assert!(
        fs::read(&armored)
            .unwrap()
            .starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
    );
    let out = eonseal(&["decrypt", "-i", s(&id), s(&armored)], &[KEYGEN_PASS], b"");
    assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);
    assert_eq!(out.stdout, data);
    assert!(leftovers(&dir).is_empty());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cli_keygen_refuses_existing_files_without_force() {
    let dir = scratch("keygen-exists");
    let id = dir.join("id.eonseal");
    fs::write(&id, b"existing").unwrap();
    let out = eonseal(&["keygen", "-o", s(&id)], &[KEYGEN_PASS, KEYGEN_PASS], b"");
    assert_eq!(out.code, exit::IO);
    assert!(out.stderr.contains("--force"), "{}", out.stderr);
    assert_eq!(out.prompts, 0);
    assert_eq!(fs::read(&id).unwrap(), b"existing");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cli_keygen_bad_passphrases_write_nothing() {
    let dir = scratch("keygen-bad");
    let id = dir.join("id.eonseal");
    let mismatch = eonseal(&["keygen", "-o", s(&id)], &[KEYGEN_PASS, NEW_PASS], b"");
    assert_eq!(mismatch.code, exit::KEY_FILE);
    assert!(mismatch.stderr.contains("do not match"));
    let weak = eonseal(
        &["keygen", "-o", s(&id)],
        &["short pass", "short pass"],
        b"",
    );
    assert_eq!(weak.code, exit::KEY_FILE);
    assert!(
        weak.stderr.contains("at least 12 characters"),
        "{}",
        weak.stderr
    );
    assert!(!id.exists());
    assert!(!dir.join("id.pub").exists());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cli_pubkey_prints_public_key() {
    let dir = scratch("pubkey");
    let id = t4b_copy(&dir);
    let out = eonseal(&["pubkey", "-i", s(&id)], &[T4B_PASS], b"");
    assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);
    assert_eq!(out.stdout, fs::read(t4b_pub()).unwrap());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cli_fingerprint_prints_fingerprint() {
    let out = eonseal(&["fingerprint", s(&t4b_pub())], &[], b"");
    assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);
    let fpr = Recipient::load(&t4b_pub()).unwrap().fingerprint();
    assert_eq!(out.stdout, format!("{fpr}\n").into_bytes());
    let text = fs::read_to_string(t4b_pub()).unwrap();
    assert!(text.contains(&format!("Fingerprint: {fpr}\n")));
}

#[test]
fn cli_invalid_public_key_exit_5() {
    let dir = scratch("badpub");
    let bad = dir.join("bad.pub");
    fs::write(&bad, b"not a public key\n").unwrap();
    assert_eq!(
        eonseal(&["fingerprint", s(&bad)], &[], b"").code,
        exit::KEY_FILE
    );
    let out = eonseal(&["encrypt", "-a", "-r", s(&bad)], &[], b"x");
    assert_eq!(out.code, exit::KEY_FILE);
    fs::remove_dir_all(&dir).unwrap();
}

/// Gate P3: a truncated file gives exit code 4 and no output file.
#[test]
fn cli_truncated_file_exit_4_and_no_output() {
    let dir = scratch("truncated");
    let id = t4b_copy(&dir);
    let encrypted = eonseal(&["encrypt", "-r", s(&t4b_pub())], &[], &plaintext()).stdout;
    let truncated = dir.join("truncated.age");
    fs::write(&truncated, &encrypted[..encrypted.len() - 10]).unwrap();
    let output = dir.join("out.bin");
    let out = eonseal(
        &["decrypt", "-i", s(&id), "-o", s(&output), s(&truncated)],
        &[T4B_PASS],
        b"",
    );
    assert_eq!(out.code, exit::CORRUPTED, "{}", out.stderr);
    assert!(out.stderr.contains("corrupted or has been modified"));
    assert!(!output.exists());
    assert!(leftovers(&dir).is_empty());
    fs::remove_dir_all(&dir).unwrap();
}

/// Gate P3: a file for another key gives exit code 3.
#[test]
fn cli_other_key_exit_3() {
    let dir = scratch("other-key");
    let id = t4b_copy(&dir);
    let other_pub = dir.join("other.pub");
    Identity::generate()
        .unwrap()
        .to_recipient()
        .save(&other_pub, eonseal_core::Overwrite::Refuse)
        .unwrap();
    let encrypted = eonseal(&["encrypt", "-r", s(&other_pub)], &[], b"secret").stdout;
    let file = dir.join("other.age");
    fs::write(&file, encrypted).unwrap();
    let out = eonseal(&["decrypt", "-i", s(&id), s(&file)], &[T4B_PASS], b"");
    assert_eq!(out.code, exit::NO_MATCHING_KEY, "{}", out.stderr);
    assert!(out.stdout.is_empty());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cli_wrong_passphrase_exit_5() {
    let dir = scratch("wrong-pass");
    let id = t4b_copy(&dir);
    let out = eonseal(&["pubkey", "-i", s(&id)], &["not the passphrase"], b"");
    assert_eq!(out.code, exit::KEY_FILE);
    assert!(out.stderr.contains("wrong passphrase"));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cli_binary_output_to_terminal_refused() {
    let public = t4b_pub();
    let out = eonseal_with_tty(&["encrypt", "-r", s(&public)], &[], b"x", true);
    assert_eq!(out.code, exit::USAGE);
    assert!(out.stdout.is_empty());
    let armored = eonseal_with_tty(&["encrypt", "-a", "-r", s(&public)], &[], b"x", true);
    assert_eq!(armored.code, exit::SUCCESS);
    assert!(
        armored
            .stdout
            .starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
    );
}

#[test]
fn cli_encrypt_without_recipients_exit_6() {
    let out = eonseal(&["encrypt", "-a"], &[], b"x");
    assert_eq!(out.code, exit::POLICY, "{}", out.stderr);
}

#[test]
fn cli_existing_output_requires_force() {
    let dir = scratch("force");
    let output = dir.join("out.age");
    fs::write(&output, b"old").unwrap();
    let public = t4b_pub();
    let args = ["encrypt", "-r", s(&public), "-o", s(&output)];
    let out = eonseal(&args, &[], b"new");
    assert_eq!(out.code, exit::IO);
    assert!(out.stderr.contains("--force"));
    assert_eq!(fs::read(&output).unwrap(), b"old");
    let forced = ["encrypt", "-r", s(&public), "-o", s(&output), "--force"];
    assert_eq!(eonseal(&forced, &[], b"new").code, exit::SUCCESS);
    assert_ne!(fs::read(&output).unwrap(), b"old");
    // decrypt refuses before asking for a passphrase.
    let out = eonseal(
        &["decrypt", "-i", "unused", "-o", s(&output), "x.age"],
        &[],
        b"",
    );
    assert_eq!(out.code, exit::IO);
    assert_eq!(out.prompts, 0);
    fs::remove_dir_all(&dir).unwrap();
}

/// Splits a C2SP age test kit vector into its identity line and the age file.
fn testkit(name: &str, dir: &Path) -> (PathBuf, PathBuf) {
    let raw = fs::read(testdata(&format!("foreign/{name}"))).unwrap();
    let split = raw.windows(2).position(|w| w == b"\n\n").unwrap();
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let identity = head
        .lines()
        .find_map(|l| l.strip_prefix("identity: "))
        .unwrap();
    let id_path = dir.join(format!("{name}.key"));
    fs::write(&id_path, format!("{identity}\n")).unwrap();
    make_private(&id_path);
    let file = dir.join(format!("{name}.age"));
    fs::write(&file, &raw[split + 2..]).unwrap();
    (id_path, file)
}

#[test]
fn cli_age_identity_requires_opt_in() {
    let out = eonseal(
        &["decrypt", "--age-identity", "key.txt", "file.age"],
        &[],
        b"",
    );
    assert_eq!(out.code, exit::USAGE);
    assert_eq!(out.prompts, 0);
}

#[test]
fn cli_foreign_and_legacy_decrypt() {
    let dir = scratch("foreign");
    let (x_key, x_file) = testkit("x25519", &dir);
    let out = eonseal(
        &[
            "decrypt",
            "--allow-legacy-decrypt",
            "--age-identity",
            s(&x_key),
            s(&x_file),
        ],
        &[],
        b"",
    );
    assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);
    assert!(out.stderr.contains("--allow-legacy-decrypt"));
    assert_eq!(out.prompts, 0);
    // A file with an age post-quantum stanza needs --allow-foreign-decrypt too.
    let (h_key, h_file) = testkit("hybrid_and_x25519", &dir);
    let out = eonseal(
        &[
            "decrypt",
            "--allow-legacy-decrypt",
            "--age-identity",
            s(&h_key),
            s(&h_file),
        ],
        &[],
        b"",
    );
    assert_eq!(out.code, exit::POLICY, "{}", out.stderr);
    assert!(out.stderr.contains("--allow-foreign-decrypt"));
    let out = eonseal(
        &[
            "decrypt",
            "--allow-legacy-decrypt",
            "--allow-foreign-decrypt",
            "--age-identity",
            s(&h_key),
            s(&h_file),
        ],
        &[],
        b"",
    );
    assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn cli_usage_errors_exit_2() {
    assert_eq!(eonseal(&["frobnicate"], &[], b"").code, exit::USAGE);
    assert_eq!(eonseal(&["encrypt", "--bogus"], &[], b"").code, exit::USAGE);
    assert_eq!(eonseal(&[], &[], b"").code, exit::USAGE);
    let help = eonseal(&["--help"], &[], b"");
    assert_eq!(help.code, exit::SUCCESS);
    assert!(String::from_utf8(help.stdout).unwrap().contains("Usage"));
}

/// T13 / K6: `inspect` needs no key, reads binary and armored files and stdin, and names each known type.
#[test]
fn cli_inspect_reports_known_types() {
    let dir = scratch("inspect");
    let public = t4b_pub();
    let input = dir.join("plain.bin");
    fs::write(&input, plaintext()).unwrap();
    for (name, armor) in [("binary.age", false), ("armored.age", true)] {
        let file = dir.join(name);
        let mut args = vec!["encrypt", "-r", s(&public), "-o", s(&file)];
        if armor {
            args.push("-a");
        }
        args.push(s(&input));
        assert_eq!(eonseal(&args, &[], b"").code, exit::SUCCESS);

        let out = eonseal(&["inspect", s(&file)], &[], b"");
        assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);
        assert_eq!(out.prompts, 0);
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(
            text.starts_with("format: age-encryption.org/v1\n"),
            "{text}"
        );
        assert!(text.contains("  eonseal-h3-v1 "), "{text}");
        assert!(!text.contains("\n  X25519 "), "{text}");

        let out = eonseal(&["inspect"], &[], &fs::read(&file).unwrap());
        assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);
        assert!(
            String::from_utf8(out.stdout)
                .unwrap()
                .contains("  eonseal-h3-v1 ")
        );
    }

    let (_, legacy) = testkit("hybrid_and_x25519", &dir);
    let out = eonseal(&["inspect", s(&legacy)], &[], b"");
    assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("  mlkem768x25519 "), "{text}");
    assert!(text.contains("  X25519 "), "{text}");
    assert!(!text.contains("eonseal-h3-v1"), "{text}");

    let out = eonseal(&["inspect", s(&input)], &[], b"");
    assert_eq!(out.code, exit::CORRUPTED, "{}", out.stderr);
    let out = eonseal(&["inspect", s(&dir.join("missing.age"))], &[], b"");
    assert_eq!(out.code, exit::IO, "{}", out.stderr);
    assert!(out.stderr.contains("missing.age"), "{}", out.stderr);
    fs::remove_dir_all(&dir).unwrap();
}

/// A new recipient without a passphrase-protected key file: generated in memory, public key saved for the CLI.
fn new_recipient(dir: &Path) -> (Identity, PathBuf) {
    let id = Identity::generate().unwrap();
    let path = dir.join("new.pub");
    id.to_recipient().save(&path, Overwrite::Refuse).unwrap();
    (id, path)
}

/// T12 / K6: `rekey` switches the recipients in place and keeps the armored form.
#[test]
fn cli_rekey_switches_recipients() {
    let dir = scratch("rekey");
    let id = t4b_copy(&dir);
    let (new_id, new_pub) = new_recipient(&dir);
    let file = dir.join("data.age");
    let out = eonseal(
        &["encrypt", "-a", "-r", s(&t4b_pub()), "-o", s(&file)],
        &[],
        &plaintext(),
    );
    assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);

    let out = eonseal(
        &["rekey", "-i", s(&id), "-r", s(&new_pub), s(&file)],
        &[T4B_PASS],
        b"",
    );
    assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);
    assert_eq!(out.prompts, 1);
    assert!(
        fs::read(&file)
            .unwrap()
            .starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
    );
    let decrypted = dir.join("data.out");
    decrypt_file(&file, &decrypted, std::slice::from_ref(&new_id)).unwrap();
    assert_eq!(fs::read(&decrypted).unwrap(), plaintext());
    assert!(leftovers(&dir).is_empty());

    // The old identity no longer opens it: exit 3, and the file is unchanged.
    let before = fs::read(&file).unwrap();
    let out = eonseal(
        &["rekey", "-i", s(&id), "-r", s(&t4b_pub()), s(&file)],
        &[T4B_PASS],
        b"",
    );
    assert_eq!(out.code, exit::NO_MATCHING_KEY, "{}", out.stderr);
    assert_eq!(fs::read(&file).unwrap(), before);
    assert!(leftovers(&dir).is_empty());
    fs::remove_dir_all(&dir).unwrap();
}

/// T12: every failure leaves the file byte-identical; checks that need no key come before the passphrase prompt.
#[test]
fn cli_rekey_failures_leave_the_file() {
    let dir = scratch("rekey-fail");
    let id = t4b_copy(&dir);
    let (_, new_pub) = new_recipient(&dir);
    let file = dir.join("data.age");
    let out = eonseal(
        &["encrypt", "-r", s(&t4b_pub()), "-o", s(&file)],
        &[],
        &plaintext(),
    );
    assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);
    let before = fs::read(&file).unwrap();

    let out = eonseal(&["rekey", "-i", s(&id), s(&file)], &[], b"");
    assert_eq!(out.code, exit::POLICY, "{}", out.stderr);
    assert_eq!(out.prompts, 0);

    let out = eonseal(
        &[
            "rekey",
            "-i",
            s(&id),
            "-r",
            s(&new_pub),
            "--age-identity",
            s(&id),
            s(&file),
        ],
        &[],
        b"",
    );
    assert_eq!(out.code, exit::USAGE, "{}", out.stderr);
    assert_eq!(out.prompts, 0);

    let missing = dir.join("missing.age");
    let out = eonseal(
        &["rekey", "-i", s(&id), "-r", s(&new_pub), s(&missing)],
        &[],
        b"",
    );
    assert_eq!(out.code, exit::IO, "{}", out.stderr);
    assert_eq!(out.prompts, 0);
    assert!(out.stderr.contains("missing.age"), "{}", out.stderr);

    let out = eonseal(
        &["rekey", "-i", s(&id), "-r", s(&new_pub), s(&file)],
        &["not the passphrase of this key"],
        b"",
    );
    assert_eq!(out.code, exit::KEY_FILE, "{}", out.stderr);

    // A truncated file: the error is found after part of the output was written.
    let truncated = &before[..before.len() - 100];
    fs::write(&file, truncated).unwrap();
    let out = eonseal(
        &["rekey", "-i", s(&id), "-r", s(&new_pub), s(&file)],
        &[T4B_PASS],
        b"",
    );
    assert_eq!(out.code, exit::CORRUPTED, "{}", out.stderr);
    assert_eq!(fs::read(&file).unwrap(), truncated);
    assert!(leftovers(&dir).is_empty());
    fs::remove_dir_all(&dir).unwrap();
}

/// FR-9: `rekey` migrates an age X25519 file to eonseal behind the opt-in flag, without an eonseal identity.
#[test]
fn cli_rekey_legacy_file_with_opt_in() {
    let dir = scratch("rekey-legacy");
    let (key, file) = testkit("x25519", &dir);
    let (new_id, new_pub) = new_recipient(&dir);
    let before = fs::read(&file).unwrap();
    let out = eonseal(
        &[
            "rekey",
            "--allow-foreign-decrypt",
            "--age-identity",
            s(&key),
            "-r",
            s(&new_pub),
            s(&file),
        ],
        &[],
        b"",
    );
    assert_eq!(out.code, exit::POLICY, "{}", out.stderr);
    assert_eq!(fs::read(&file).unwrap(), before);

    let out = eonseal(
        &[
            "rekey",
            "--allow-legacy-decrypt",
            "--age-identity",
            s(&key),
            "-r",
            s(&new_pub),
            s(&file),
        ],
        &[],
        b"",
    );
    assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);
    assert_eq!(out.prompts, 0);
    assert!(out.stderr.contains("--allow-legacy-decrypt"));
    let decrypted = dir.join("legacy.out");
    decrypt_file(&file, &decrypted, std::slice::from_ref(&new_id)).unwrap();
    let out = eonseal(&["inspect", s(&file)], &[], b"");
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("  eonseal-h3-v1 ") && !text.contains("\n  X25519 "),
        "{text}"
    );
    fs::remove_dir_all(&dir).unwrap();
}

/// T15: on success only the new passphrase opens the identity, and its keys are unchanged.
#[test]
fn t15_passwd_success() {
    let dir = scratch("passwd-ok");
    let id = t4b_copy(&dir);
    let out = eonseal(
        &["passwd", "-i", s(&id)],
        &[T4B_PASS, NEW_PASS, NEW_PASS],
        b"",
    );
    assert_eq!(out.code, exit::SUCCESS, "{}", out.stderr);
    let reloaded = load(&id, NEW_PASS).unwrap();
    assert_eq!(
        reloaded.to_recipient().to_bytes(),
        Recipient::load(&t4b_pub()).unwrap().to_bytes()
    );
    assert!(matches!(
        load(&id, T4B_PASS),
        Err(Error::KeyFile(KeyFileError::WrongPassphraseOrCorrupt))
    ));
    assert!(leftovers(&dir).is_empty());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn t15_passwd_wrong_old_passphrase() {
    let dir = scratch("passwd-wrong");
    let id = t4b_copy(&dir);
    let before = fs::read(&id).unwrap();
    let out = eonseal(&["passwd", "-i", s(&id)], &["wrong old passphrase"], b"");
    assert_eq!(out.code, exit::KEY_FILE);
    assert_eq!(fs::read(&id).unwrap(), before);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn t15_passwd_weak_new_passphrase() {
    let dir = scratch("passwd-weak");
    let id = t4b_copy(&dir);
    let before = fs::read(&id).unwrap();
    let weak = eonseal(
        &["passwd", "-i", s(&id)],
        &[T4B_PASS, "too short", "too short"],
        b"",
    );
    assert_eq!(weak.code, exit::KEY_FILE);
    let mismatch = eonseal(
        &["passwd", "-i", s(&id)],
        &[T4B_PASS, NEW_PASS, KEYGEN_PASS],
        b"",
    );
    assert_eq!(mismatch.code, exit::KEY_FILE);
    assert_eq!(fs::read(&id).unwrap(), before);
    assert!(leftovers(&dir).is_empty());
    fs::remove_dir_all(&dir).unwrap();
}

/// T15: a failure while the new file is saved leaves the identity byte-identical. The failure is made by the
/// platform: on Windows a read-only identity file cannot be replaced; on Unix a read-only directory takes no
/// temporary file.
#[test]
fn t15_passwd_failure_leaves_identity() {
    let dir = scratch("passwd-fail");
    let id = t4b_copy(&dir);
    let before = fs::read(&id).unwrap();
    let blocked = block_replace(&dir, &id);
    if !blocked {
        eprintln!("skipped: this user can replace files in a read-only directory (root?)");
        fs::remove_dir_all(&dir).unwrap();
        return;
    }
    let out = eonseal(
        &["passwd", "-i", s(&id)],
        &[T4B_PASS, NEW_PASS, NEW_PASS],
        b"",
    );
    unblock_replace(&dir, &id);
    assert_eq!(out.code, exit::IO, "{}", out.stderr);
    assert_eq!(fs::read(&id).unwrap(), before);
    assert!(leftovers(&dir).is_empty());
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(windows)]
fn block_replace(_dir: &Path, id: &Path) -> bool {
    let mut perms = fs::metadata(id).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(id, perms).unwrap();
    true
}

#[cfg(windows)]
fn unblock_replace(_dir: &Path, id: &Path) {
    let mut perms = fs::metadata(id).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    fs::set_permissions(id, perms).unwrap();
}

#[cfg(unix)]
fn block_replace(dir: &Path, _id: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o500)).unwrap();
    // Root ignores directory permissions; then the failure cannot be produced this way.
    let probe = dir.join("probe");
    match fs::write(&probe, b"") {
        Ok(()) => {
            let _ = fs::remove_file(&probe);
            unblock_replace(dir, _id);
            false
        }
        Err(_) => true,
    }
}

#[cfg(unix)]
fn unblock_replace(dir: &Path, _id: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
}
