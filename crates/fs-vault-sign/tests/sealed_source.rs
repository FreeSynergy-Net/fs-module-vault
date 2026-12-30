//! Pattern: Arrange-Act-Assert (the sealed signing keys fail closed: a locked vault, a missing, swapped or damaged entry, a value
//! that is not a signing key; no secret in any `Debug`).

mod support;

use fs_vault_envelope::{
    AgeEnvelope, EntryKey, EntryVersion, Secret, ValueEnvelope, VaultIdentity,
};
use fs_vault_sign::{EntryRef, SealedRow, SignRefused, SigningKeySource, SourceRefused};
use support::{DATA, PASSPHRASE, generated, label, vault};

fn code(refused: Result<fs_vault_sign::DetachedSignature, SignRefused>) -> String {
    refused.map(|_| ()).unwrap_err().code().to_owned()
}

#[test]
fn a_locked_vault_neither_signs_nor_stores() {
    let mut vault = vault();
    let (stored, _) = generated(&vault);
    vault.signer.source_mut().lock();
    assert_eq!(
        code(vault.signer.sign(&stored.entry, "package", DATA.to_vec())),
        "vault-locked"
    );
    let refused = vault
        .signer
        .generate_signing_key(&label(), None, "<other@test>")
        .unwrap_err();
    assert_eq!(refused.code(), "vault-locked");
    assert_eq!(
        vault.signer.source().shelf().rows().len(),
        1,
        "nothing was stored"
    );
    assert_eq!(vault.audit.records().len(), 0);
}

#[test]
fn a_missing_entry_and_another_write_of_it_are_missing() {
    let vault = vault();
    let (stored, _) = generated(&vault);
    let later = EntryRef::new(stored.entry.id(), EntryVersion::new(2));
    assert_eq!(
        code(vault.signer.sign(&later, "package", DATA.to_vec())),
        "entry-missing"
    );
}

#[test]
fn a_swapped_or_damaged_row_and_a_foreign_vault_give_one_answer() {
    let vault = vault();
    let (first, _) = generated(&vault);
    let (second, _) = generated(&vault);
    let shelf = vault.signer.source().shelf();
    let rows = shelf.rows();
    let row_of = |entry: &EntryRef| rows.iter().find(|r| r.entry == *entry).unwrap().clone();

    // The row of the second entry planted under the first: the binding inside the sealed bytes is another entry.
    let mut swapped = row_of(&second.entry);
    swapped.entry = first.entry;
    shelf.plant(first.entry, swapped);
    assert_eq!(
        code(vault.signer.sign(&first.entry, "package", DATA.to_vec())),
        "entry-unsealable"
    );

    // A damaged byte of the sealed value.
    let mut damaged = row_of(&second.entry).row;
    let mut bytes = damaged.sealed.as_bytes().to_vec();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    damaged.sealed = fs_vault_envelope::Sealed::from_bytes(bytes);
    shelf.replace_sealed(&second.entry, damaged);
    assert_eq!(
        code(vault.signer.sign(&second.entry, "package", DATA.to_vec())),
        "entry-unsealable"
    );

    // The same rows seen by another vault identity.
    let other = support::vault();
    other
        .signer
        .source()
        .shelf()
        .plant(second.entry, row_of(&second.entry));
    assert_eq!(
        other
            .signer
            .source()
            .open_key(&second.entry)
            .map(|_| ())
            .unwrap_err(),
        SourceRefused::Unsealable
    );
    assert_eq!(vault.audit.records().len(), 0);
}

#[test]
fn a_value_that_is_not_a_signing_key_never_signs() {
    let vault = vault();
    let (stored, _) = generated(&vault);
    let shelf = vault.signer.source().shelf();
    // A password, sealed correctly to the entry under its binding: it opens, but it is not a signing key.
    let root = VaultIdentity::generate();
    let entry_key = EntryKey::generate();
    let bind = stored.entry.binding();
    let sealed = AgeEnvelope
        .seal(
            bind,
            &Secret::new(b"a password".to_vec()),
            &[entry_key.recipient()],
        )
        .unwrap();
    let wrapped = entry_key
        .wrap(&AgeEnvelope, bind, &root.to_recipient())
        .unwrap();
    let source = fs_vault_sign::SealedKeySource::open(support::MemoryShelf::default(), root);
    let mut row = shelf.rows().remove(0);
    row.row = SealedRow { wrapped, sealed };
    source.shelf().plant(stored.entry, row);
    assert_eq!(
        source.open_key(&stored.entry).map(|_| ()).unwrap_err(),
        SourceRefused::Unsealable
    );
}

#[test]
fn no_debug_shows_a_secret() {
    let vault = vault();
    let (stored, _) = generated(&vault);
    let rows = vault.signer.source().shelf().rows();
    let texts = [
        format!("{:?}", vault.signer),
        format!("{:?}", vault.signer.source()),
        format!("{rows:?}"),
        format!("{stored:?}"),
        format!(
            "{:?}",
            vault.signer.sign(&stored.entry, "firmware", DATA.to_vec())
        ),
    ];
    for text in texts {
        for canary in ["PRIVATE KEY", PASSPHRASE, "AGE-SECRET-KEY"] {
            assert!(!text.contains(canary), "{text}");
        }
    }
}
