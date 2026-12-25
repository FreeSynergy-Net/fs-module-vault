//! The shape of the tables that carry a row MAC (H3b): which column is the row id, which column names the entry, the fixed order of the children.
//!
//! Pattern: Value object (const table shapes); the field list of a row is the table spec itself (every column but the last, `mac`).

use fs_objects::v5::spec::Table;
use fs_vault_envelope::Field;
use turso::Value as Cell;

use crate::repository::RepoError;
use crate::tables::{ALLOWED, AUDIT, COUNTER, ENTRY, ENTRY_PROPS, VALUE};

/// A table with a MAC, the columns of its row id and the column that names its entry.
pub(crate) struct Shape {
    pub(crate) table: &'static Table,
    pub(crate) key: &'static [usize],
    pub(crate) link: &'static str,
}

pub(crate) const ENTRY_SHAPE: Shape = Shape {
    table: &ENTRY,
    key: &[0],
    link: "id",
};
/// An audit line: its own row id; no entry owns it (the chain, not the entry, ties it to the rest).
pub(crate) const AUDIT_SHAPE: Shape = Shape {
    table: &AUDIT,
    key: &[0],
    link: "id",
};
/// The counter row: one row, its id is its slot.
pub(crate) const COUNTER_SHAPE: Shape = Shape {
    table: &COUNTER,
    key: &[0],
    link: "slot",
};
/// The children, in the fixed order of the digest.
pub(crate) const KIDS: [Shape; 3] = [
    Shape {
        table: &ALLOWED,
        key: &[0, 1],
        link: "entry",
    },
    Shape {
        table: &ENTRY_PROPS,
        key: &[0],
        link: "entry",
    },
    Shape {
        table: &VALUE,
        key: &[0],
        link: "entry",
    },
];

pub(crate) fn damaged() -> RepoError {
    RepoError::Store("damaged row".into())
}

fn cell_text(c: &Cell) -> String {
    match c {
        Cell::Text(t) => t.clone(),
        Cell::Integer(i) => i.to_string(),
        _ => String::new(),
    }
}

impl Shape {
    pub(crate) fn columns(&self) -> String {
        self.table
            .cols
            .iter()
            .map(|c| c.name)
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub(crate) fn row_id(&self, row: &[Cell]) -> String {
        self.key
            .iter()
            .map(|&i| cell_text(&row[i]))
            .collect::<Vec<_>>()
            .join("\u{1f}")
    }

    /// Every column but the last (`mac`), typed.
    pub(crate) fn fields(row: &[Cell]) -> Result<Vec<Field<'_>>, RepoError> {
        let (_, bound) = row.split_last().ok_or_else(damaged)?;
        bound
            .iter()
            .map(|c| match c {
                Cell::Null => Ok(Field::Null),
                Cell::Integer(i) => Ok(Field::Int(*i)),
                Cell::Text(t) => Ok(Field::Text(t)),
                Cell::Blob(b) => Ok(Field::Blob(b)),
                Cell::Real(_) => Err(damaged()),
            })
            .collect()
    }

    pub(crate) fn stored_mac(row: &[Cell]) -> Result<Vec<u8>, RepoError> {
        match row.last() {
            Some(Cell::Text(t)) => crate::hex::decode(t).ok_or_else(damaged),
            _ => Err(damaged()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_table_with_a_mac_ends_in_the_mac_column_and_its_key_columns_exist() {
        for s in std::iter::once(&ENTRY_SHAPE).chain(KIDS.iter()) {
            assert_eq!(
                s.table.cols.last().map(|c| c.name),
                Some("mac"),
                "{}",
                s.table.name
            );
            assert!(s.key.iter().all(|&i| i + 1 < s.table.cols.len()));
            assert!(s.table.cols.iter().any(|c| c.name == s.link));
        }
    }
}
