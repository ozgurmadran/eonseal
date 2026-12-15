# Backing up eonseal keys

**If you lose your identity file or its passphrase, the files encrypted to it cannot be recovered.** There is
no reset, no recovery key and no back door. Read this page before you encrypt anything you cannot afford to
lose.

## What you have

`eonseal keygen` creates two files:

| File | Secret? | What it is |
|---|---|---|
| `identity.eonseal` | **Yes** | Your private keys, encrypted with your passphrase. Needed to decrypt. About 64 KB. |
| `identity.pub` | No | Your public key. Others need it to encrypt to you. Its fingerprint identifies it. |

And one thing that exists only in your head or wherever you keep it: **the passphrase**. Every copy of the
identity file is useless without it, and the passphrase is useless without a copy of the identity file.

The identity file is about 64 KB because the post-quantum keys are large (the FrodoKEM secret key alone is about
43 KB). It does **not** fit on paper or in a single QR code. Back it up as a file.

## Keep several copies offline

1. Copy `identity.eonseal` to **at least two separate offline media**, for example two USB drives, or a USB drive
   and a recordable optical disc. Keep them in **different places**, so one fire, theft or flood cannot take
   all of them.
2. The copies are protected by your passphrase (scrypt, about 1 GiB of memory per attempt), so a stolen copy alone
   does not open your files. A weak passphrase weakens every copy: use a long one. eonseal requires at least
   12 characters; a sequence of several random words is a good choice.
3. **Keep the passphrase separately from the copies**, for example in a password manager and on paper in a sealed
   envelope in a safe place. Someone who finds both the file and the passphrase can read all your files.
4. **Test each copy** after you make it and from time to time, because media fail silently:

   ```sh
   eonseal pubkey -i /media/usb/identity.eonseal
   ```

   This asks for the passphrase, loads the copy with all consistency checks, and prints the public key with its
   `Fingerprint:` line. The fingerprint must match the one `eonseal keygen` printed (and `eonseal fingerprint
   identity.pub`).

5. **`eonseal passwd` changes the passphrase of one file only.** Copies made before keep the old passphrase. After
   a passphrase change, either replace every copy with the new file, or record which passphrase belongs to which
   copy. If you changed the passphrase because the old one leaked, replace or destroy every old copy.

## Add a backup recipient for important files

A file can be encrypted to several recipients, and any one of their identities can open it. For files that
matter, create a second identity that you keep offline and use only for recovery:

```sh
eonseal keygen -o /media/backup-usb/backup.eonseal      # different passphrase, kept elsewhere
eonseal encrypt -r identity.pub -r /media/backup-usb/backup.pub -o report.pdf.age report.pdf
```

Copy `backup.pub` to where you work (it is not secret), and keep `backup.eonseal` and its passphrase offline. If you lose your
main identity, the backup identity still opens these files. To add the backup recipient to files you encrypted
before, re-encrypt them:

```sh
eonseal rekey -i identity.eonseal -r identity.pub -r backup.pub old-file.age
```

## Verify fingerprints

Public keys are not secret, but they must be **authentic**: if someone gives you a substituted public key, the
files you encrypt to it can be read by that person. Before you encrypt to someone else's key, run

```sh
eonseal fingerprint their.pub
```

and compare all 32 hex digits with the fingerprint they read to you over a separate channel (in person, by phone,
or in a message you already trust). Do the same in the other direction when you hand out your own `.pub` file.

## If an identity is compromised

If you suspect that an identity file **and** its passphrase are known to someone else:

1. Create a new identity (`eonseal keygen`) and give out its public key.
2. Re-encrypt your files to the new key: `eonseal rekey -i old.eonseal -r new.pub FILE`.
3. Destroy the old identity's copies.

`rekey` protects only the copies it rewrites. Copies that someone already took stay readable with the old key;
file encryption has no forward secrecy (see [THREAT_MODEL.md](THREAT_MODEL.md)).

## Opening the identity file with the official age tool

The identity file is a standard age file encrypted to a passphrase (age scrypt), so the official `age` tool can
also open it with your passphrase. This is a fallback that does not depend on eonseal.

- Opening it this way **writes the raw private keys** in eonseal's binary key format (see
  [FORMAT.md](FORMAT.md)). Do this only on a machine you trust, and never leave the output on disk.
- **Passphrases with non-ASCII characters:** eonseal normalizes every passphrase to Unicode NFC before using it,
  so the same passphrase works on every system. The official age tool does not normalize. It opens an eonseal
  identity file only if the passphrase is typed in NFC form. Most keyboards on Windows and Linux produce NFC;
  macOS can produce NFD for some characters, for example in file names. If you want the age fallback to always
  work, use only ASCII characters in the passphrase.
