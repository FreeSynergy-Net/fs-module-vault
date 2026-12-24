//! W7: the row MAC. Every change of the row's place or content, the key, or the encoding splits is a different MAC.
use fs_vault_envelope::{Field, MAC_LEN, Refusal, RowMacKey, RowRef, VaultIdentity};

const DBS: [&[u8]; 3] = [b"db0", b"db1", b"db2"];

fn row<'a>(db: u8, schema: u32, table: &'a str, id: &'a str) -> RowRef<'a> {
    RowRef {
        db: DBS[usize::from(db)],
        schema,
        table,
        id,
    }
}

fn fields() -> Vec<Field<'static>> {
    vec![
        Field::Text("sealed"),
        Field::Int(3),
        Field::Null,
        Field::Blob(b"b"),
    ]
}

#[test]
fn a_mac_verifies_for_its_row_and_is_stable() {
    let id = VaultIdentity::generate();
    let key = RowMacKey::derive(&id, "vault_value").unwrap();
    let r = row(1, 6, "vault_value", "e1");
    let mac = key.mac(&r, &fields());
    assert_eq!(mac.len(), MAC_LEN);
    assert_eq!(mac, key.mac(&r, &fields()));
    assert!(key.verify(&r, &fields(), &mac).is_ok());
}

#[test]
fn every_change_of_place_content_or_key_is_refused() {
    let id = VaultIdentity::generate();
    let key = RowMacKey::derive(&id, "vault_value").unwrap();
    let mac = key.mac(&row(1, 6, "vault_value", "e1"), &fields());
    let refused = |k: &RowMacKey, r: RowRef<'_>, f: &[Field<'_>]| {
        assert_eq!(k.verify(&r, f, &mac), Err(Refusal::Refused));
    };
    refused(&key, row(2, 6, "vault_value", "e1"), &fields()); // another db
    refused(&key, row(1, 5, "vault_value", "e1"), &fields()); // old schema
    refused(&key, row(1, 6, "vault_entry", "e1"), &fields()); // another table name
    refused(&key, row(1, 6, "vault_value", "e2"), &fields()); // another row id (a swapped row)
    let mut f = fields();
    f[1] = Field::Int(4);
    refused(&key, row(1, 6, "vault_value", "e1"), &f); // a changed field
    let swapped = vec![
        Field::Int(3),
        Field::Text("sealed"),
        Field::Null,
        Field::Blob(b"b"),
    ];
    refused(&key, row(1, 6, "vault_value", "e1"), &swapped); // reordered
    refused(&key, row(1, 6, "vault_value", "e1"), &fields()[..3]); // a missing field
    let other = RowMacKey::derive(&VaultIdentity::generate(), "vault_value").unwrap();
    refused(&other, row(1, 6, "vault_value", "e1"), &fields()); // another identity
    let table_key = RowMacKey::derive(&id, "vault_entry").unwrap();
    refused(&table_key, row(1, 6, "vault_value", "e1"), &fields()); // one label per table
}

#[test]
fn the_encoding_has_no_two_readings() {
    let key = RowMacKey::derive(&VaultIdentity::generate(), "t").unwrap();
    let r = row(1, 1, "t", "x");
    let m = |f: &[Field<'_>]| key.mac(&r, f);
    assert_ne!(
        m(&[Field::Text("ab"), Field::Text("c")]),
        m(&[Field::Text("a"), Field::Text("bc")])
    );
    assert_ne!(m(&[Field::Null]), m(&[Field::Text("")]));
    assert_ne!(m(&[Field::Text("")]), m(&[Field::Blob(b"")]));
    assert_ne!(m(&[Field::Int(1)]), m(&[Field::Text("1")]));
    assert_ne!(m(&[]), m(&[Field::Null]));
    let (a, b) = (row(1, 1, "t", "ab"), row(1, 1, "tab", ""));
    assert_ne!(
        key.mac(&a, &[]),
        key.mac(&b, &[]),
        "table and id are split by their lengths"
    );
}

#[test]
fn a_short_or_empty_mac_is_refused_and_the_key_prints_nothing() {
    let key = RowMacKey::derive(&VaultIdentity::generate(), "t").unwrap();
    let r = row(1, 1, "t", "x");
    let mac = key.mac(&r, &[]);
    assert!(key.verify(&r, &[], &mac[..MAC_LEN - 1]).is_err());
    assert!(key.verify(&r, &[], &[]).is_err());
    assert!(format!("{key:?}").contains("hidden"));
}
