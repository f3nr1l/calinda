// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The SMB session of a share and what « Folders and NTFS Permissions » lists through it
//! (ADR 0023 § 5, J8.4), without widgets.
//!
//! Everything a window reads of a share goes through one [`ShareSession`], opened at the
//! first reading and kept while the window is open: one negotiation instead of one per
//! click. [`ShareSession::with`] is blocking: each interface calls it off its main thread.
//! The tree of the folders is read on demand: the folders of a folder when it is unfolded
//! ([`folders`] of what `Session::children` lists), its files when asked ([`files`]).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use annuaire_core::changes::unc;
use annuaire_core::smb::{ErrorKind, SmbError};
use annuaire_core::sysvol::{self, Entry, Protection, Session, SysvolError};

use crate::errors;
use crate::i18n::{fill, tr, tr_n};

const DELAY: Duration = Duration::from_secs(30);

/// The SMB session of a share, opened at the first need and kept for the window and its
/// dialogs; dropped after an error of the session itself, opened again at the next reading.
#[derive(Clone)]
pub struct ShareSession {
    pub server: String,
    pub share: String,
    protection: Protection,
    session: Arc<Mutex<Option<Session>>>,
}

impl std::fmt::Debug for ShareSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareSession")
            .field("server", &self.server)
            .field("share", &self.share)
            .finish_non_exhaustive()
    }
}

/// The error of a session that answers nothing any more.
pub fn lost() -> SysvolError {
    SysvolError::Session(SmbError::new(ErrorKind::Protocol, "session lost"))
}

impl ShareSession {
    pub fn new(server: &str, share: &str, protection: Protection) -> Self {
        Self {
            server: server.to_owned(),
            share: share.to_owned(),
            protection,
            session: Arc::new(Mutex::new(None)),
        }
    }

    /// `\\server\share\path`.
    pub fn unc(&self, path: &str) -> String {
        unc(&self.server, &self.share, path)
    }

    /// `work` on the session, opened if it is not. Blocking.
    pub fn with<T>(
        &self,
        work: impl FnOnce(&mut Session) -> sysvol::Result<T>,
    ) -> sysvol::Result<T> {
        let mut guard = self.session.lock().map_err(|_| lost())?;
        if guard.is_none() {
            *guard = Some(Session::open_share(
                &self.server,
                &self.share,
                self.protection,
                DELAY,
            )?);
        }
        let result = work(guard.as_mut().ok_or_else(lost)?);
        if matches!(result, Err(SysvolError::Session(_)))
            && let Some(s) = guard.take()
        {
            s.close();
        }
        result
    }

    /// Closes the session, in a thread (the server may be slow to answer).
    pub fn close(&self) {
        let session = self.session.clone();
        std::thread::spawn(move || {
            if let Ok(mut guard) = session.lock()
                && let Some(s) = guard.take()
            {
                s.close();
            }
        });
    }
}

/// What one folder holds, from the answer of `Session::children` for it alone: `Ok(None)`
/// when the server answered nothing; a status it refused with becomes an error on `path`.
pub fn only(
    read: sysvol::Result<Vec<Result<Vec<Entry>, u32>>>,
    path: &str,
) -> Result<Option<Vec<Entry>>, SysvolError> {
    match read.map(|mut r| r.pop()) {
        Ok(Some(Ok(entries))) => Ok(Some(entries)),
        Ok(Some(Err(status))) => Err(SysvolError::status(status, path)),
        Ok(None) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The name of an element: the last part of its path.
fn name_of(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

/// The folders among `entries`, for the tree: name and path in the share.
pub fn folders(entries: &[Entry]) -> Vec<(String, String)> {
    entries
        .iter()
        .filter(|e| e.directory)
        .map(|e| (name_of(&e.path).to_owned(), e.path.clone()))
        .collect()
}

/// A file of the folder chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRow {
    pub path: String,
    pub name: String,
    /// In bytes: each interface says it in its own way.
    pub size: u64,
    /// The accessible names of its « Security » and « Effective Access » buttons.
    pub security: String,
    pub access: String,
}

/// The files among `entries`.
pub fn files(entries: &[Entry]) -> Vec<FileRow> {
    entries
        .iter()
        .filter(|e| !e.directory)
        .map(|e| {
            let name = name_of(&e.path).to_owned();
            FileRow {
                path: e.path.clone(),
                size: e.size,
                security: fill(&tr("Security: {nom}"), &[("nom", &name)]),
                access: fill(&tr("Effective access: {nom}"), &[("nom", &name)]),
                name,
            }
        })
        .collect()
}

/// What is said under the files read: how many, or that there is none.
pub fn files_text(n: usize) -> String {
    if n == 0 {
        tr("No file in this folder.")
    } else {
        fill(
            &tr_n("{n} file", "{n} files", n as u64),
            &[("n", &n.to_string())],
        )
    }
}

/// Title and description of the page shown when the folders of the share cannot be read.
pub fn failure(error: &SysvolError, session: &ShareSession) -> (String, String) {
    let problem = errors::file_problem(error, &session.server);
    (
        fill(
            &tr("The folders of {partage} cannot be read"),
            &[("partage", &session.unc(""))],
        ),
        format!("{}\n\n{}", problem.message, problem.detail),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, directory: bool, size: u64) -> Entry {
        Entry {
            path: path.into(),
            directory,
            size,
            modified: 0,
        }
    }

    #[test]
    fn folders_for_the_tree_and_files_for_the_list() {
        let entries = [
            entry("a\\a1", true, 0),
            entry("a\\f1.txt", false, 2),
            entry("a\\Été", true, 0),
            entry("a\\f2.txt", false, 1024),
        ];
        assert_eq!(
            folders(&entries),
            [
                ("a1".to_owned(), "a\\a1".to_owned()),
                ("Été".to_owned(), "a\\Été".to_owned())
            ]
        );
        let listed = files(&entries);
        assert_eq!(listed.len(), 2);
        let first = listed.first().unwrap();
        assert_eq!((first.name.as_str(), first.size), ("f1.txt", 2));
        assert_eq!(first.path, "a\\f1.txt");
        assert_eq!(first.security, "Security: f1.txt");
        assert_eq!(first.access, "Effective access: f1.txt");
        assert_eq!(files_text(0), "No file in this folder.");
        assert_eq!(files_text(1), "1 file");
        assert_eq!(files_text(2), "2 files");
        // At the root of the share, a path is a name.
        assert_eq!(
            folders(&[entry("a", true, 0)]),
            [("a".to_owned(), "a".to_owned())]
        );
    }

    #[test]
    fn the_answer_for_one_folder() {
        let listed = only(Ok(vec![Ok(vec![entry("a", true, 0)])]), "");
        assert_eq!(listed.unwrap().unwrap().len(), 1);
        assert!(only(Ok(Vec::new()), "a").unwrap().is_none());
        assert!(matches!(
            only(Ok(vec![Err(0xC000_0022)]), "a\\b"),
            Err(SysvolError::Status { status: 0xC000_0022, path, .. }) if path == "a\\b"
        ));
        assert!(matches!(
            only(Err(lost()), "a"),
            Err(SysvolError::Session(_))
        ));
    }

    #[test]
    fn a_session_names_its_share() {
        let session = ShareSession::new("fs1.lab.test", "Commun", Protection::Encrypted);
        assert_eq!(session.unc(""), "\\\\fs1.lab.test\\Commun");
        assert_eq!(session.unc("a\\b"), "\\\\fs1.lab.test\\Commun\\a\\b");
        let (title, description) = failure(&SysvolError::status(0xC000_0022, ""), &session);
        assert_eq!(
            title,
            "The folders of \\\\fs1.lab.test\\Commun cannot be read"
        );
        assert!(description.contains("\n\n"));
        assert!(format!("{session:?}").contains("fs1.lab.test"));
    }
}
