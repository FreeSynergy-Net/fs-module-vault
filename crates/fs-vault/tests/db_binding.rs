//! W3 of the vault wave (a)+(b): the db's binding to `vault.key`: the pure rule and the row (Advisor 4: an older `vault.key` next to a newer db is
//! refused and the other way round; the two-phase swap is finished, not restarted).

use fs_kernel_types::ObjectId;
use fs_objects::v5::{Domain, Step, Store, Table};
use fs_vault::db_binding::{BINDING, StoredBinding, Verdict, advance, hash_of, judge, read, write};
use fs_vault_envelope::DbBinding;

fn b(id: u8, generation: u64) -> DbBinding {
    DbBinding {
        id: ObjectId([id; 16]),
        generation,
    }
}

#[test]
fn only_the_same_db_at_the_same_generation_is_ready() {
    let db = StoredBinding::of(b(1, 4));
    assert_eq!(judge(&db, b(1, 4), None), Verdict::Ready);
    assert_eq!(judge(&db, b(2, 4), None), Verdict::Refused, "another db");
    assert_eq!(judge(&db, b(1, 3), None), Verdict::Refused, "older record");
    assert_eq!(judge(&db, b(1, 5), None), Verdict::Refused, "newer record");
}

#[test]
fn a_leftover_next_never_changes_a_ready_verdict() {
    let db = StoredBinding::of(b(1, 4));
    assert_eq!(judge(&db, b(1, 4), Some(b(1, 5))), Verdict::Ready);
    assert_eq!(judge(&db, b(1, 4), Some(b(9, 9))), Verdict::Ready);
}

#[test]
fn the_swap_is_finished_only_by_the_next_record_of_the_same_db_one_generation_on() {
    let db = StoredBinding::of(b(1, 5));
    assert_eq!(judge(&db, b(1, 4), Some(b(1, 5))), Verdict::FinishSwap);
    assert_eq!(judge(&db, b(1, 4), None), Verdict::Refused);
    assert_eq!(judge(&db, b(1, 4), Some(b(1, 6))), Verdict::Refused);
    assert_eq!(judge(&db, b(1, 4), Some(b(2, 5))), Verdict::Refused);
    assert_eq!(
        judge(&db, b(1, 3), Some(b(1, 5))),
        Verdict::Refused,
        "two behind"
    );
    assert_eq!(
        judge(&db, b(2, 4), Some(b(1, 5))),
        Verdict::Refused,
        "key of another db"
    );
}

#[test]
fn the_end_of_the_range_is_not_a_swap() {
    let db = StoredBinding::of(b(1, 0));
    assert_eq!(judge(&db, b(1, u64::MAX), Some(b(1, 0))), Verdict::Refused);
}

#[test]
fn the_hash_names_the_id_and_not_the_generation() {
    assert_eq!(hash_of(b(1, 0)), hash_of(b(1, 9)));
    assert_ne!(hash_of(b(1, 0)), hash_of(b(2, 0)));
    assert_eq!(hash_of(b(1, 0)).len(), 64);
}

#[tokio::test]
async fn the_row_round_trips_and_a_db_without_one_says_none() {
    static T: [Table; 1] = [BINDING];
    static S: [Step; 1] = [Step::Create(&T)];
    let d = Domain::new("vault", "the binding row", &T, &S);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("b.db");
    let store = Store::open(path.to_str().unwrap(), 1).await.unwrap();
    store.register_domain(&d, 1).await.unwrap();
    assert_eq!(read(&store).await.unwrap(), None);
    write(&store, b(1, 7)).await.unwrap();
    assert_eq!(
        read(&store).await.unwrap(),
        Some(StoredBinding::of(b(1, 7)))
    );
    let high = write(&store, b(2, u64::MAX)).await;
    assert!(high.is_err(), "a generation above i64::MAX is refused");
}

#[tokio::test]
async fn the_generation_moves_up_by_one_and_never_otherwise() {
    static T: [Table; 1] = [BINDING];
    static S: [Step; 1] = [Step::Create(&T)];
    let d = Domain::new("vault", "the binding row", &T, &S);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("g.db");
    let store = Store::open(path.to_str().unwrap(), 1).await.unwrap();
    store.register_domain(&d, 1).await.unwrap();
    write(&store, b(1, 3)).await.unwrap();
    advance(&store, 3).await.unwrap();
    assert_eq!(read(&store).await.unwrap().unwrap().generation, 4);
    // The same step again, a lower and a higher starting number change nothing.
    for from in [3, 2, 0, 5, 9] {
        assert!(advance(&store, from).await.is_err(), "from {from}");
        assert_eq!(read(&store).await.unwrap().unwrap().generation, 4);
    }
    assert!(advance(&store, u64::MAX).await.is_err());
}
