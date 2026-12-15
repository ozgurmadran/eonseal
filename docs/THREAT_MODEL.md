# eonseal threat model

This file states what eonseal protects against and what it does not. It restates section 2 of
[INTENT.md](../INTENT.md), the binding design document, and adds the consequences for users. eonseal is
pre-release and has not been audited; see [SECURITY.md](../SECURITY.md).

## What eonseal is for

eonseal encrypts files **at rest** for data that must stay secret for a long time. The attacker it is built
against records encrypted files today and tries to read them later, possibly with a large quantum computer
("harvest now, decrypt later").

Every file is a standard age v1 file ([FORMAT.md](FORMAT.md)). Its file key is wrapped for each recipient with
three key encapsulation mechanisms at once:

| Component | Assumption | Role |
|---|---|---|
| X25519 | elliptic-curve Diffie-Hellman | today's classical security |
| ML-KEM-1024 (FIPS 203) | Module-LWE (structured lattices) | a standardized post-quantum component and a backup against a bug in the FrodoKEM implementation |
| FrodoKEM-1344-SHAKE (ISO) | plain LWE (unstructured lattices) | the most conservative post-quantum assumption |

To recover the file key, an attacker must break **all three**.

## Protects against

- **Loss of confidentiality.** Someone who obtains an encrypted file cannot read it, today or later with a quantum
  computer, as long as **at least one** of these holds:
  - the plain LWE assumption (FrodoKEM),
  - the Module-LWE assumption (ML-KEM),
  - X25519, as long as no large quantum computer exists.

  The payload itself is protected by a 128-bit file key, the age format's choice; see "Known imbalance" in
  SECURITY.md.
- **Undetected modification.** Any change to an encrypted file by someone who is not one of its recipients is
  detected: flipped bits, truncation, reordered chunks, a changed header. Modified data is never released as
  valid plaintext by `decrypt -o FILE` or `rekey` (see "Decrypting to standard output" below for the one
  exception). This is integrity, not authenticity: see "Sender identity".
- **Recipient linkability.** Stanzas carry no key identifier or fingerprint. An encrypted file does not show which
  public keys it was encrypted to.

## Does not protect against

- **Sender identity.** Anyone who has a public key can encrypt a file to it. There are no signatures (open
  decision A1 in INTENT.md). Two consequences follow:
  - An attacker can replace a whole file with a new, valid file encrypted to the same recipients. Nothing in the
    file shows that it was replaced.
  - In a file encrypted to several recipients, every recipient learns the file key. Any one of them can change
    the contents while keeping the other recipients' stanzas, and the other recipients cannot detect the change.

  If you need to know who wrote a file, sign it with a separate tool, or keep the files where only trusted
  people can write them.
- **Key compromise.** If an identity file and its passphrase are both compromised, every file ever encrypted to
  that identity can be read, including copies an attacker stored earlier. File encryption has no forward secrecy.
  `eonseal rekey` re-encrypts the copy it rewrites; it cannot reach copies made before.
- **Compromised endpoints.** Malware, memory dumps or keyloggers on the machine that decrypts, or that holds the
  identity and its passphrase.
- **Side-channel attacks.** eonseal relies on the constant-time implementations of the libraries it uses
  (`aws-lc-rs`, `frodo-kem`, `age`). eonseal's own code does not branch or index on secret data.
- **Metadata.** The ciphertext size reveals the plaintext size (the overhead is fixed per 64 KiB chunk). The header size
  reveals the number of recipients (about 31.8 KB per recipient). File names, sizes and timestamps on disk are not
  encrypted.
- **Key loss.** If an identity file or its passphrase is lost, the data cannot be recovered. This is by design.
  Read [KEY_BACKUP.md](KEY_BACKUP.md) before you encrypt anything important.
- **Availability.** A crafted file can keep `decrypt`, `inspect` or `rekey` busy for hours or longer, because
  age 0.13 parses a file header in time that grows with the square of its size. eonseal limits a header to 256
  stanzas and 9 MiB, but a hostile header within those limits is still slow to parse: about 38 seconds for
  64 KiB and about 3 minutes for 128 KiB of tiny stanzas on the developer PC, and much longer near 9 MiB. Nothing
  is decrypted or leaked, memory stays bounded, and you can stop the process. Honest files with many recipients
  are also slow to open: about 3.5 seconds for 8 recipients and 3.7 minutes for 64. This will be revisited when
  age parses headers in linear time.

## Consequences for use

- **Verify public keys over a separate channel.** Before you encrypt to someone else's public key, compare its
  fingerprint (`eonseal fingerprint their.pub`) with the one they tell you in person, by phone or by another
  trusted channel. Encrypting to a substituted key gives the data to whoever made it.
- **Decrypting to standard output.** `eonseal decrypt` without `-o` writes plaintext as it is verified chunk by
  chunk; a modified or truncated file is detected only when the damaged chunk is reached. Output written before
  that point has already left eonseal. Trust standard output only when eonseal exits with status 0. With
  `-o FILE`, output appears only after the whole file verified.
- **Interrupted runs.** If eonseal is killed or the power fails during `decrypt -o`, `encrypt -o` or `rekey`, a
  temporary file whose name starts with `.eonseal-tmp-` can remain beside the target. It can hold **unverified,
  partial plaintext**. The target name itself is never left half-written. Delete such leftover files.
- **Foreign and legacy files.** By default eonseal opens only `eonseal-h3-v1` files. `--allow-foreign-decrypt`
  (age post-quantum `mlkem768x25519`) and `--allow-legacy-decrypt` (age X25519) exist for importing and
  migrating existing age files; they print a warning, because such files lack eonseal's protection. X25519 files
  are not protected against quantum computers. Use `eonseal rekey` with these flags to move such a file to
  eonseal recipients, then delete the old copies.
- **Mixing recipient types is refused.** A file encrypted by eonseal contains only `eonseal-h3-v1` recipients. A
  file mixing types would be only as strong as its weakest recipient.
