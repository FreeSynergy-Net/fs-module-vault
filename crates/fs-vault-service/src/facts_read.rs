//! Reading the facts: every page of the read form `declared@1.0.0` of the catalog module, into [`Facts`].
//!
//! Pattern: Adapter (the contract's `FormSource.page` over capnp in, rows out) + Null Object on failure: anything that goes wrong (no
//! service, a refusal, a page over a border, a row that is not text) gives NO facts, and no facts refuse every introduction. A page is
//! read until its cursor is empty; the borders (pages, rows, text length) keep a hostile or broken service from holding the vault.

use std::path::Path;

use fs_kernel_interfaces::formsource_capnp::form_source;

use crate::facts::{FactRow, Facts, Part};

/// The form of the catalog module that carries what the packages declare.
pub const DECLARED_FORM: &str = "declared@1.0.0";
/// The page size asked for (the service cuts at 200 itself).
const PAGE_LIMIT: u32 = 200;
/// Borders of one reading (a service that exceeds one is no source of facts).
const MAX_PAGES: usize = 500;
const MAX_ROWS: usize = 100_000;
const MAX_TEXT: usize = 256;

/// Why the facts could not be read; a stable word, never a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FactsProblem {
    /// Nothing listens on the socket of the catalog module (it is not running: the vault does not start it).
    NoService,
    /// The service answered a refusal or an error (also "not read yet": unknown, never "no secrets").
    Refused,
    /// The answer is over a border or is not shaped as the form says.
    BadAnswer,
    /// The service did not answer within the time given (a hanging catalog is no source of facts).
    TooSlow,
}

impl FactsProblem {
    /// The stable code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoService => "catalog-not-running",
            Self::Refused => "catalog-refused",
            Self::BadAnswer => "catalog-bad-answer",
            Self::TooSlow => "catalog-too-slow",
        }
    }
}

fn text(t: capnp::Result<capnp::text::Reader<'_>>) -> Result<String, FactsProblem> {
    let t = t.map_err(|_| FactsProblem::BadAnswer)?;
    let t = t.to_str().map_err(|_| FactsProblem::BadAnswer)?;
    if t.chars().count() > MAX_TEXT {
        return Err(FactsProblem::BadAnswer);
    }
    Ok(t.to_owned())
}

/// One record of the form as a row; `None` for a row the vault does not understand (dropped, never granted).
fn row_of(
    record: fs_kernel_interfaces::formsource_capnp::record_view::Reader<'_>,
) -> Result<Option<FactRow>, FactsProblem> {
    let id = text(record.get_id())?;
    let (mut parent, mut part, mut name, mut basic) = (None, None, None, None);
    for value in record.get_values().map_err(|_| FactsProblem::BadAnswer)? {
        let path = text(value.get_path())?;
        let said = text(value.get_text())?;
        match path.as_str() {
            "parent" => parent = Some(said),
            "part" => part = Some(said),
            "name" => name = Some(said),
            "basic" => basic = Some(said),
            _ => {}
        }
    }
    let part = part.as_deref().and_then(Part::of_word);
    Ok(part.zip(name).map(|(part, name)| FactRow {
        id,
        parent,
        part,
        name,
        basic,
    }))
}

/// Every row of the form, page after page, from a connected `client`.
///
/// # Errors
/// [`FactsProblem`]; the caller then has no facts.
pub async fn read_rows(client: &form_source::Client) -> Result<Vec<FactRow>, FactsProblem> {
    let mut rows = Vec::new();
    let mut cursor: Vec<u8> = Vec::new();
    for _ in 0..MAX_PAGES {
        let mut request = client.page_request();
        {
            let mut p = request.get();
            p.set_form(DECLARED_FORM);
            p.set_scope("");
            p.set_limit(PAGE_LIMIT);
            if !cursor.is_empty() {
                p.get_cursor()
                    .map_err(|_| FactsProblem::BadAnswer)?
                    .set_opaque(&cursor);
            }
        }
        let answer = request
            .send()
            .promise
            .await
            .map_err(|_| FactsProblem::Refused)?;
        let answer = answer.get().map_err(|_| FactsProblem::BadAnswer)?;
        let records = answer
            .get_page()
            .and_then(fs_kernel_interfaces::formsource_capnp::record_page::Reader::get_records)
            .map_err(|_| FactsProblem::BadAnswer)?;
        for record in records {
            if rows.len() >= MAX_ROWS {
                return Err(FactsProblem::BadAnswer);
            }
            rows.extend(row_of(record)?);
        }
        let next = answer
            .get_next()
            .and_then(fs_kernel_interfaces::common_capnp::cursor::Reader::get_opaque)
            .map_err(|_| FactsProblem::BadAnswer)?;
        if next.is_empty() {
            return Ok(rows);
        }
        next.clone_into(&mut cursor);
    }
    Err(FactsProblem::BadAnswer)
}

/// The facts of every package the catalog module declares: ALL pages are read before anything is judged.
///
/// # Errors
/// [`FactsProblem`].
pub async fn read_facts(client: &form_source::Client) -> Result<Facts, FactsProblem> {
    Ok(Facts::from_rows(&read_rows(client).await?))
}

/// Connect to the catalog module on `socket` (read only: the service is never started from here) and read the facts.
///
/// # Errors
/// [`FactsProblem::NoService`] when nothing listens; else as [`read_facts`].
pub async fn read_facts_from(socket: &Path) -> Result<Facts, FactsProblem> {
    let connection = fs_rpc::connect::<form_source::Client>(socket)
        .await
        .map_err(|_| FactsProblem::NoService)?;
    read_facts(&connection.client).await
}

/// As [`read_facts_from`], but the WHOLE reading (connect and every page) must end within `limit`; a service that accepts the
/// connection and never answers gives [`FactsProblem::TooSlow`], which counts as a failed reading (no facts).
///
/// # Errors
/// [`FactsProblem::TooSlow`] after `limit`; else as [`read_facts_from`].
pub async fn read_facts_within(
    socket: &Path,
    limit: std::time::Duration,
) -> Result<Facts, FactsProblem> {
    tokio::time::timeout(limit, read_facts_from(socket))
        .await
        .unwrap_or(Err(FactsProblem::TooSlow))
}
