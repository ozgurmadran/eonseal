//! T7 (a) and (b): an `eonseal-h3-v1` recipient cannot be combined with any other recipient type
//! (INTENT.md K2 label policy). T7 (c) is the CI feature check in scripts/check-age-features.*.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;
use std::iter;

use age::{EncryptError, Encryptor, Recipient as _};
use age_core::format::{FileKey, Stanza};
use eonseal_core::{Identity, Recipient};

fn eonseal_recipient() -> Recipient {
    Identity::generate().unwrap().to_recipient()
}

fn assert_incompatible(result: Result<Encryptor, EncryptError>) {
    match result {
        Err(EncryptError::IncompatibleRecipients { .. }) => {}
        Err(e) => panic!("unexpected error: {e:?}"),
        Ok(_) => panic!("mixing was accepted"),
    }
}

/// T7 (a): mixing with a real age post-quantum recipient (`mlkem768x25519`) is refused, in both orders.
#[test]
fn k2_rejects_mixing_with_age_pq() {
    let ours = eonseal_recipient();
    let age_pq = age::pq::Identity::generate().to_public();
    assert_incompatible(Encryptor::with_recipients(
        [&ours as &dyn age::Recipient, &age_pq as &dyn age::Recipient].into_iter(),
    ));
    assert_incompatible(Encryptor::with_recipients(
        [&age_pq as &dyn age::Recipient, &ours as &dyn age::Recipient].into_iter(),
    ));
}

/// A test-only recipient that returns an empty label set, which is what non-PQ recipients (X25519, SSH)
/// return. In our build those cannot be constructed as encrypting recipients at all (INTENT.md K1).
struct EmptyLabelRecipient;

impl age::Recipient for EmptyLabelRecipient {
    fn wrap_file_key(
        &self,
        _file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), EncryptError> {
        Ok((
            vec![Stanza {
                tag: "fake".to_owned(),
                args: vec![],
                body: vec![0; 16],
            }],
            HashSet::new(),
        ))
    }
}

/// T7 (b): mixing with a recipient that returns an empty label set is refused, in both orders.
#[test]
fn k2_rejects_mixing_with_empty_label_recipient() {
    let ours = eonseal_recipient();
    let fake = EmptyLabelRecipient;
    assert_incompatible(Encryptor::with_recipients(
        [&ours as &dyn age::Recipient, &fake as &dyn age::Recipient].into_iter(),
    ));
    assert_incompatible(Encryptor::with_recipients(
        [&fake as &dyn age::Recipient, &ours as &dyn age::Recipient].into_iter(),
    ));
}

/// Two eonseal-h3 recipients share the label set and combine fine.
#[test]
fn k2_two_eonseal_recipients_combine() {
    let a = eonseal_recipient();
    let b = eonseal_recipient();
    Encryptor::with_recipients([&a as &dyn age::Recipient, &b as &dyn age::Recipient].into_iter())
        .unwrap();
    // The label set itself.
    let (_, labels) = a.wrap_file_key(&FileKey::new(Box::new([0; 16]))).unwrap();
    assert_eq!(labels, HashSet::from(["eonseal-h3".to_owned()]));
    let _ = iter::empty::<()>();
}
