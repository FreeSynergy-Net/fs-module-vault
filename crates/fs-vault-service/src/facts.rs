//! What the installed packages DECLARE (the read form `declared@1.0.0` of the catalog), as the vault reads it.
//!
//! Pattern: Value Object (parse, don't validate) + Adapter (rows of the form in, facts out). The catalog states only what a package
//! CLAIMS; the vault narrows with it and never widens: a package with no row is NOT DECLARED (never "has no secrets"), a row the vault
//! does not understand is dropped (never granted), and a field whose basic type is not `secret` is no secret field.
//!
//! The tree (by `parent`): package -> kind (`name` = the kind) -> field (`name`, `basic` = the basic word, e.g. `secret`); and
//! package -> uses (`name` = the module, e.g. `vault`) -> kind (`name`). The same package can appear twice (once under its source id,
//! once under the bare id): the rows are collapsed by the name of the package row.

use fs_kernel_types::BasicType;
use std::collections::{BTreeSet, HashMap};

/// What a row of the form is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// A package (the root).
    Package,
    /// A kind a package brings, or a kind of a module it uses.
    Kind,
    /// A field of a kind.
    Field,
    /// The kinds a package uses of one module.
    Uses,
}

impl Part {
    /// The part a row names, or `None` for a word the vault does not know (such a row is dropped).
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        Some(match word {
            "package" => Self::Package,
            "kind" => Self::Kind,
            "field" => Self::Field,
            "uses" => Self::Uses,
            _ => return None,
        })
    }
}

/// One row of the read form, as the wire gave it (text at the edge).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FactRow {
    /// The id of the row.
    pub id: String,
    /// The id of its parent; `None` on a package.
    pub parent: Option<String>,
    /// What the row is.
    pub part: Part,
    /// Its name.
    pub name: String,
    /// The basic word of a field.
    pub basic: Option<String>,
}

/// What one package declares.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PackageFacts {
    /// Fields by kind: (kind, [(field, basic type)]). The basic WORD was parsed once at the edge (`fields_of`).
    kinds: Vec<(String, Vec<(String, BasicType)>)>,
    /// What it uses of other modules: (module, [kind]).
    uses: Vec<(String, Vec<String>)>,
}

/// What the installed packages declare, by package name. Empty = nothing is declared (the vault refuses every introduction).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    packages: HashMap<String, PackageFacts>,
}

impl Facts {
    /// Nothing declared.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// The facts of `rows`: the tree is built by `parent`; a row without a known parent is dropped.
    #[must_use]
    pub fn from_rows(rows: &[FactRow]) -> Self {
        let mut packages: HashMap<String, PackageFacts> = HashMap::new();
        for package in rows
            .iter()
            .filter(|r| r.part == Part::Package && r.parent.is_none())
        {
            let entry = packages.entry(package.name.clone()).or_default();
            for child in rows
                .iter()
                .filter(|r| r.parent.as_deref() == Some(&package.id))
            {
                match child.part {
                    Part::Kind => {
                        let fields = fields_of(rows, &child.id);
                        merge_kind(&mut entry.kinds, &child.name, fields);
                    }
                    Part::Uses => {
                        let kinds = rows
                            .iter()
                            .filter(|r| {
                                r.part == Part::Kind && r.parent.as_deref() == Some(&child.id)
                            })
                            .map(|r| r.name.clone())
                            .collect();
                        merge_uses(&mut entry.uses, &child.name, kinds);
                    }
                    Part::Package | Part::Field => {}
                }
            }
        }
        Self { packages }
    }

    /// Whether `package` declares a field `field` of the basic word `secret` (in any of its kinds).
    #[must_use]
    pub fn declares_secret_field(&self, package: &str, field: &str) -> bool {
        self.packages.get(package).is_some_and(|p| {
            p.kinds
                .iter()
                .flat_map(|(_, fields)| fields.iter())
                .any(|(name, basic)| name == field && *basic == BasicType::Secret)
        })
    }

    /// The kinds of `module` that `package` says it uses; empty = not declared.
    #[must_use]
    pub fn kinds_used(&self, package: &str, module: &str) -> Vec<String> {
        self.packages
            .get(package)
            .map(|p| {
                p.uses
                    .iter()
                    .filter(|(m, _)| m == module)
                    .flat_map(|(_, kinds)| kinds.iter().cloned())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether anything is declared at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.packages.is_empty()
    }
}

/// The fields of a kind with their basic TYPE: the word of the wire is parsed once, here (parse, do not validate); a field without a word, or with a word that is
/// no basic type, is dropped, so it is never a secret field.
fn fields_of(rows: &[FactRow], kind_id: &str) -> Vec<(String, BasicType)> {
    rows.iter()
        .filter(|r| r.part == Part::Field && r.parent.as_deref() == Some(kind_id))
        .filter_map(|r| Some((r.name.clone(), BasicType::from_word(r.basic.as_deref()?)?)))
        .collect()
}

fn merge_kind(
    all: &mut Vec<(String, Vec<(String, BasicType)>)>,
    name: &str,
    fields: Vec<(String, BasicType)>,
) {
    if let Some((_, have)) = all.iter_mut().find(|(k, _)| k == name) {
        for f in fields {
            if !have.contains(&f) {
                have.push(f);
            }
        }
    } else {
        all.push((name.to_owned(), fields));
    }
}

fn merge_uses(all: &mut Vec<(String, Vec<String>)>, module: &str, kinds: Vec<String>) {
    if let Some((_, have)) = all.iter_mut().find(|(m, _)| m == module) {
        for k in kinds {
            if !have.contains(&k) {
                have.push(k);
            }
        }
    } else {
        all.push((module.to_owned(), kinds));
    }
}
