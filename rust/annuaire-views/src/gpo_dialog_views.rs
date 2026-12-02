// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Dialogs of the writes on the GPOs (J5.3 to J5.6, `annuaire.ui.gpo_dialogues`), without a
//! toolkit: what each dialog holds while it is open, what it accepts and what it gives back.
//!
//! Each dialog only gathers a choice; the window turns it into a write
//! (`gpo_write_views`). The two readings of the restoration ([`RestoreChoice::read_folder`],
//! [`RestoreChoice::choose`]) touch the disk only, as in the GTK application, where they run
//! on the main thread.

use std::path::{Path, PathBuf};

use annuaire_codecs::Sid;
use annuaire_core::gpo::Gpo;
use annuaire_core::gpo_backup::{self, Backup, BackupError};
use annuaire_core::gpo_write::GpoError;

use crate::gpo_views::{self as gv, Line};
use crate::gpo_write_views::{backup_error_message, gpo_error_message};
use crate::i18n::{fill, tr, tr_n};
use crate::sheet_views::ElementView;

/// Results shown by a search of groups and accounts (`RESULTATS_MAX`).
pub const MAX_RESULTS: usize = 20;

/// The count of the results of a search (`_compter`).
pub fn count_text(n: usize, finished: bool) -> String {
    if finished && n == 0 {
        tr("No group or account found.")
    } else if n > MAX_RESULTS {
        fill(
            &tr("First {montres} results out of {n}: refine the search."),
            &[("montres", &MAX_RESULTS.to_string()), ("n", &n.to_string())],
        )
    } else {
        fill(
            &tr_n("{n} result", "{n} results", n as u64),
            &[("n", &n.to_string())],
        )
    }
}

/// `~` and `~/…` put under the home folder of the user; anything else as typed.
pub fn expand_user(text: &str) -> PathBuf {
    match text.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => {
            let home = std::env::var_os("HOME").unwrap_or_default();
            PathBuf::from(home).join(rest.trim_start_matches('/'))
        }
        _ => PathBuf::from(text),
    }
}

/// The folder a dialog offers first.
pub fn default_folder_text() -> String {
    gpo_backup::default_folder().to_string_lossy().into_owned()
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

// --- Name of a new GPO (J5.4) ----------------------------------------------------------------

/// The name typed for a new GPO, trimmed; `None` while it is empty (the dialog stays).
pub fn gpo_name(text: &str) -> Option<String> {
    let name = text.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

// --- Link a GPO (J5.3) -------------------------------------------------------------------------

/// The GPOs offered to a container, by name; a row is known by its index.
#[derive(Debug, Clone, Default)]
pub struct LinkChoice {
    gpos: Vec<Gpo>,
}

impl LinkChoice {
    pub fn new(mut gpos: Vec<Gpo>) -> Self {
        gpos.sort_by_cached_key(|g| g.name.to_lowercase());
        Self { gpos }
    }

    /// (title, subtitle) of each row.
    pub fn rows(&self) -> Vec<(String, String)> {
        self.gpos
            .iter()
            .map(|g| {
                (
                    g.name.clone(),
                    fill(&tr("GUID {guid}"), &[("guid", &g.guid)]),
                )
            })
            .collect()
    }

    pub fn gpo(&self, index: usize) -> Option<&Gpo> {
        self.gpos.get(index)
    }

    /// Whether the row `index` stays under the filter typed.
    pub fn keeps(&self, index: usize, filter: &str) -> bool {
        let text = filter.trim().to_lowercase();
        text.is_empty()
            || self
                .gpo(index)
                .is_some_and(|g| g.name.to_lowercase().contains(&text))
    }

    /// The row of the GPO named `name`.
    pub fn index_named(&self, name: &str) -> Option<usize> {
        self.gpos.iter().position(|g| g.name == name)
    }
}

// --- Security filtering (J5.5) -------------------------------------------------------------------

/// An account or a group that receives the GPO today: kept, or to remove.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentPrincipal {
    pub sid: Sid,
    pub name: String,
    pub kept: bool,
}

/// What [`FilteringDraft::add`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Added {
    /// Already there and to remove: kept again (its index among the present ones).
    Restored(usize),
    /// Already added: nothing changes.
    Already,
    /// A row is to add to the additions.
    New,
}

/// The security filtering being changed: who is kept, who is added, and what the search
/// found.
#[derive(Debug, Clone, Default)]
pub struct FilteringDraft {
    present: Vec<PresentPrincipal>,
    added: Vec<(Sid, String)>,
    received: Vec<(ElementView, Option<Sid>)>,
}

impl FilteringDraft {
    /// `present`: `gpo_views::filtering_principals`.
    pub fn new(present: Vec<(Sid, String)>) -> Self {
        Self {
            present: present
                .into_iter()
                .map(|(sid, name)| PresentPrincipal {
                    sid,
                    name,
                    kept: true,
                })
                .collect(),
            added: Vec::new(),
            received: Vec::new(),
        }
    }

    pub fn present(&self) -> &[PresentPrincipal] {
        &self.present
    }

    pub fn added(&self) -> &[(Sid, String)] {
        &self.added
    }

    /// The row shown when nobody receives the GPO: (title, value).
    pub fn nobody_row() -> (String, String) {
        (tr("Nobody"), tr("No account receives this GPO."))
    }

    /// Subtitle of a present row.
    pub fn present_subtitle(kept: bool) -> String {
        if kept {
            tr("Keep (uncheck to remove)")
        } else {
            tr("Will be removed")
        }
    }

    pub fn set_kept(&mut self, index: usize, kept: bool) {
        if let Some(p) = self.present.get_mut(index) {
            p.kept = kept;
        }
    }

    pub fn add(&mut self, sid: Sid, name: &str) -> Added {
        if let Some(index) = self.present.iter().position(|p| p.sid == sid) {
            self.set_kept(index, true);
            return Added::Restored(index);
        }
        if self.added.iter().any(|(s, _)| *s == sid) {
            return Added::Already;
        }
        self.added.push((sid, name.to_owned()));
        Added::New
    }

    /// « Do not add ».
    pub fn remove_added(&mut self, sid: Sid) {
        self.added.retain(|(s, _)| *s != sid);
    }

    /// Accessible name of the button that takes an addition back.
    pub fn remove_added_label(name: &str) -> String {
        fill(&tr("Do not add {n}"), &[("n", name)])
    }

    /// Something changes: « Continue » is allowed.
    pub fn can_continue(&self) -> bool {
        self.present.iter().any(|p| !p.kept) || !self.added.is_empty()
    }

    /// The group of the additions is shown.
    pub fn has_additions(&self) -> bool {
        !self.added.is_empty()
    }

    /// (to add, to remove); `None` if nothing changes.
    pub fn result(&self) -> Option<(Vec<Sid>, Vec<Sid>)> {
        let add: Vec<Sid> = self.added.iter().map(|(s, _)| *s).collect();
        let remove: Vec<Sid> = self
            .present
            .iter()
            .filter(|p| !p.kept)
            .map(|p| p.sid)
            .collect();
        if add.is_empty() && remove.is_empty() {
            return None;
        }
        Some((add, remove))
    }

    // --- The search ---------------------------------------------------------------------------

    /// A search starts: what the previous one found is dropped.
    pub fn search_started(&mut self) {
        self.received.clear();
    }

    /// A result of the search; true if it is shown (the first [`MAX_RESULTS`] are).
    pub fn receive(&mut self, view: ElementView, sid: Option<Sid>) -> bool {
        let shown = self.received.len() < MAX_RESULTS;
        self.received.push((view, sid));
        shown
    }

    pub fn received(&self) -> usize {
        self.received.len()
    }

    pub fn count_text(&self, finished: bool) -> String {
        count_text(self.received.len(), finished)
    }

    /// The result of DN `dn`, with its SID if the search gave it (the local copy may not
    /// carry it: it is then read on the DC).
    pub fn found(&self, dn: &str) -> Option<(ElementView, Option<Sid>)> {
        self.received.iter().find(|(v, _)| v.dn == dn).cloned()
    }
}

// --- Backup (J5.6) ----------------------------------------------------------------------------

/// The folder typed for a backup; `None` while it is empty (the dialog stays).
pub fn backup_folder(text: &str) -> Option<PathBuf> {
    let text = text.trim();
    (!text.is_empty()).then(|| expand_user(text))
}

/// What is said once the backup is done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupReport {
    /// Announced in a toast.
    Done(String),
    Failed {
        title: String,
        message: String,
        detail: String,
    },
}

/// The answer of the backup (`gpo_write_views::backing_up`) said plainly.
pub fn backup_report(result: &Result<PathBuf, GpoError>, domain: &str) -> BackupReport {
    match result {
        Ok(path) => BackupReport::Done(fill(
            &tr("GPO backed up: {nom}"),
            &[("nom", &file_name(path))],
        )),
        Err(error) => {
            let (message, detail) = gpo_error_message(error, domain);
            BackupReport::Failed {
                title: tr("Backup failed"),
                message,
                detail,
            }
        }
    }
}

// --- Restoration (J5.6) ---------------------------------------------------------------------------

/// What [`RestoreChoice::choose`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveChosen {
    /// No archive chosen: the summary is hidden.
    None,
    /// The summary of the archive, and the name offered for a copy.
    Read {
        summary: Vec<Line>,
        copy_name: String,
    },
    /// The archive cannot be read: the summary is hidden and the error shown.
    Unreadable {
        title: String,
        message: String,
        detail: String,
    },
}

/// The restoration being chosen: the archives of the folder read, the one chosen.
#[derive(Debug, Clone, Default)]
pub struct RestoreChoice {
    archives: Vec<PathBuf>,
    backup: Option<Backup>,
}

impl RestoreChoice {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads the archives of the folder typed; the archive chosen is dropped. (title,
    /// subtitle) of each row, the most recent first (`reload`).
    pub fn read_folder(&mut self, text: &str) -> Vec<(String, String)> {
        self.backup = None;
        self.archives = gpo_backup::list_archives(&expand_user(text.trim()));
        self.archives
            .iter()
            .map(|path| gv::archive_title(&file_name(path)))
            .collect()
    }

    pub fn archives(&self) -> &[PathBuf] {
        &self.archives
    }

    /// What is said under the list.
    pub fn state_text(&self) -> String {
        if self.archives.is_empty() {
            return tr("No backup in this folder.");
        }
        let n = u64::try_from(self.archives.len()).unwrap_or(0);
        fill(
            &tr_n("{n} backup", "{n} backups", n),
            &[("n", &n.to_string())],
        )
    }

    /// The row of the archive whose file name contains `text` (a GUID).
    pub fn index_containing(&self, text: &str) -> Option<usize> {
        self.archives.iter().position(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().contains(text))
        })
    }

    /// The archive of the row `index` is read (`None`: no row chosen) (`archive_selected`).
    pub fn choose(&mut self, index: Option<usize>) -> ArchiveChosen {
        let Some(path) = index.and_then(|i| self.archives.get(i).cloned()) else {
            self.backup = None;
            return ArchiveChosen::None;
        };
        self.chosen(gpo_backup::read_archive(&path))
    }

    fn chosen(&mut self, read: Result<Backup, BackupError>) -> ArchiveChosen {
        match read {
            Ok(backup) => {
                let out = ArchiveChosen::Read {
                    summary: gv::archive_summary(&backup),
                    copy_name: gv::copy_name(&backup.name),
                };
                self.backup = Some(backup);
                out
            }
            Err(error) => {
                self.backup = None;
                let (message, detail) = backup_error_message(&error);
                ArchiveChosen::Unreadable {
                    title: tr("Unreadable backup"),
                    message,
                    detail,
                }
            }
        }
    }

    pub fn backup(&self) -> Option<&Backup> {
        self.backup.as_ref()
    }

    /// « Continue » is allowed: an archive is read and, for a copy, a name is typed.
    pub fn ready(&self, copy: bool, name: &str) -> bool {
        self.backup.is_some() && (!copy || !name.trim().is_empty())
    }

    /// What the dialog gives back: the backup, a copy or not, the name of the copy trimmed.
    /// `None` without an archive read.
    pub fn result(&self, copy: bool, name: &str) -> Option<(Backup, bool, String)> {
        Some((self.backup.clone()?, copy, name.trim().to_owned()))
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn gpo(guid: &str, name: &str) -> Gpo {
        Gpo {
            dn: format!("CN={guid},CN=Policies,CN=System,DC=lab,DC=test"),
            guid: guid.into(),
            name: name.into(),
            flags: 0,
            version: 0,
            path: String::new(),
            computer_extensions: String::new(),
            user_extensions: String::new(),
            wmi_filter: String::new(),
            created: None,
            modified: None,
            descriptor: None,
        }
    }

    fn sid(text: &str) -> Sid {
        text.parse().expect("valid SID")
    }

    #[test]
    fn counts() {
        assert_eq!(count_text(0, true), "No group or account found.");
        assert_eq!(count_text(0, false), "0 results");
        assert_eq!(count_text(1, true), "1 result");
        assert_eq!(count_text(MAX_RESULTS, true), "20 results");
        assert_eq!(
            count_text(MAX_RESULTS + 1, false),
            "First 20 results out of 21: refine the search."
        );
    }

    #[test]
    fn name_of_a_new_gpo() {
        assert_eq!(gpo_name("  Essai  "), Some("Essai".to_owned()));
        assert_eq!(gpo_name("   "), None);
        assert_eq!(gpo_name(""), None);
    }

    #[test]
    fn home_folder_expanded() {
        let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
        assert_eq!(expand_user("~"), home);
        assert_eq!(expand_user("~/a/b"), home.join("a/b"));
        // Only the home folder of the user: `~other` is a name as another.
        assert_eq!(expand_user("~other/a"), PathBuf::from("~other/a"));
        assert_eq!(expand_user("/srv/x"), PathBuf::from("/srv/x"));
        assert_eq!(backup_folder("  /srv/x "), Some(PathBuf::from("/srv/x")));
        assert_eq!(backup_folder("  "), None);
    }

    #[test]
    fn gpos_to_link() {
        let choice = LinkChoice::new(vec![
            gpo("{B}", "beta"),
            gpo("{A}", "Alpha"),
            gpo("{C}", "Gamma"),
        ]);
        let rows = choice.rows();
        assert_eq!(rows[0], ("Alpha".to_owned(), "GUID {A}".to_owned()));
        assert_eq!(rows[1].0, "beta");
        assert_eq!(choice.gpo(2).map(|g| g.guid.as_str()), Some("{C}"));
        assert!(choice.gpo(3).is_none());
        assert!(choice.keeps(0, "  "));
        assert!(choice.keeps(1, " BET "));
        assert!(!choice.keeps(0, "bet"));
        // A row out of the list is not kept by a filter.
        assert!(!choice.keeps(9, "a"));
        assert_eq!(choice.index_named("beta"), Some(1));
        // The name is exact, case included.
        assert_eq!(choice.index_named("Beta"), None);
    }

    #[test]
    fn filtering_kept_added_removed() {
        let (users, admins, other) = (sid("S-1-5-11"), sid("S-1-5-32-544"), sid("S-1-5-32-545"));
        let mut draft = FilteringDraft::new(vec![
            (users, "Authenticated Users".into()),
            (admins, "Administrators".into()),
        ]);
        assert!(!draft.can_continue());
        assert_eq!(draft.result(), None);
        draft.set_kept(0, false);
        assert!(draft.can_continue() && !draft.has_additions());
        assert_eq!(draft.result(), Some((Vec::new(), vec![users])));
        // Adding one that is there and to remove keeps it again.
        assert_eq!(draft.add(users, "Authenticated Users"), Added::Restored(0));
        assert!(draft.present()[0].kept);
        assert!(!draft.can_continue());
        assert_eq!(draft.add(other, "Users"), Added::New);
        assert_eq!(draft.add(other, "Users"), Added::Already);
        assert_eq!(draft.added().len(), 1);
        assert!(draft.can_continue() && draft.has_additions());
        draft.set_kept(1, false);
        assert_eq!(draft.result(), Some((vec![other], vec![admins])));
        draft.remove_added(other);
        assert!(!draft.has_additions());
        assert_eq!(draft.result(), Some((Vec::new(), vec![admins])));
        // An index out of the list changes nothing.
        draft.set_kept(7, false);
        assert_eq!(draft.present().len(), 2);
        assert_eq!(
            FilteringDraft::present_subtitle(true),
            "Keep (uncheck to remove)"
        );
        assert_eq!(FilteringDraft::present_subtitle(false), "Will be removed");
        assert_eq!(
            FilteringDraft::remove_added_label("Users"),
            "Do not add Users"
        );
    }

    #[test]
    fn search_results_bounded() {
        let mut draft = FilteringDraft::new(Vec::new());
        for i in 0..=MAX_RESULTS {
            let view = ElementView {
                dn: format!("CN=g{i},DC=lab,DC=test"),
                title: format!("g{i}"),
                ..ElementView::default()
            };
            let shown = draft.receive(view, (i == 0).then(|| sid("S-1-5-11")));
            assert_eq!(shown, i < MAX_RESULTS);
        }
        assert_eq!(draft.received(), MAX_RESULTS + 1);
        assert_eq!(
            draft.count_text(true),
            "First 20 results out of 21: refine the search."
        );
        let (view, found) = draft.found("CN=g0,DC=lab,DC=test").expect("received");
        assert_eq!((view.title.as_str(), found), ("g0", Some(sid("S-1-5-11"))));
        // Received beyond the rows shown, and without a SID.
        assert_eq!(
            draft.found("CN=g20,DC=lab,DC=test").map(|(_, s)| s),
            Some(None)
        );
        assert!(draft.found("CN=absent").is_none());
        draft.search_started();
        assert_eq!(draft.received(), 0);
        assert_eq!(draft.count_text(true), "No group or account found.");
    }

    #[test]
    fn backup_said() {
        let done = backup_report(
            &Ok(PathBuf::from("/srv/s/2026-12-01_{A}.tar.gz")),
            "lab.test",
        );
        assert_eq!(
            done,
            BackupReport::Done("GPO backed up: 2026-12-01_{A}.tar.gz".into())
        );
        let failed = backup_report(
            &Err(GpoError::Backup(BackupError::ArchiveExists(
                "/srv/s/a".into(),
            ))),
            "lab.test",
        );
        assert_eq!(
            failed,
            BackupReport::Failed {
                title: "Backup failed".into(),
                message: "The archive “/srv/s/a” already exists.".into(),
                detail: String::new()
            }
        );
    }

    #[test]
    fn restoration_without_archive() {
        let mut choice = RestoreChoice::new();
        // A folder that does not exist has no archive.
        let rows = choice.read_folder("/nonexistent/calinda-essai");
        assert!(rows.is_empty() && choice.archives().is_empty());
        assert_eq!(choice.state_text(), "No backup in this folder.");
        assert_eq!(choice.choose(None), ArchiveChosen::None);
        assert_eq!(choice.choose(Some(0)), ArchiveChosen::None);
        assert!(!choice.ready(false, ""));
        assert!(choice.result(false, "").is_none());
        assert_eq!(choice.index_containing("{A}"), None);
    }

    #[test]
    fn restoration_of_an_unreadable_archive() {
        let mut choice = RestoreChoice::new();
        let chosen = choice.chosen(Err(BackupError::NoManifest));
        assert_eq!(
            chosen,
            ArchiveChosen::Unreadable {
                title: "Unreadable backup".into(),
                message: "Archive without a manifest: this is not a backup.".into(),
                detail: String::new()
            }
        );
        assert!(choice.backup().is_none());
        assert!(!choice.ready(false, "x"));
    }
}
