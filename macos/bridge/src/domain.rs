// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! An open domain: its tree of containers, the content of a container, a search. Read
//! directly on a DC (`DirectSource`); the local copy of the GTK application is not used yet.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use annuaire_core::profile::Profile;
use annuaire_core::queries;
use annuaire_core::source::DirectSource;
use annuaire_views::views::{self, NodeView};
use annuaire_views::write_flow::WriteContext;
use annuaire_views::{errors, texts};

use crate::blocking::blocking;
use crate::error::BridgeError;
use crate::listing::{Icon, Listing};

/// A node of the tree of the containers.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Node {
    pub dn: String,
    pub name: String,
    pub icon: Icon,
    /// The kind as the core names it, for the actions on a node (`Domain::allowed_actions`).
    pub kind_name: String,
}

impl From<NodeView> for Node {
    fn from(view: NodeView) -> Self {
        Self {
            icon: Icon::of(&view.icon),
            kind_name: view.kind,
            dn: view.dn,
            name: view.name,
        }
    }
}

/// What the window says about the connection.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DomainInfo {
    pub domain: String,
    pub root_dn: String,
    /// The DC that answers; empty while the connection is being established again.
    pub dc: String,
    /// How the connection is protected (« GSSAPI signed and sealed »); empty if it is not.
    pub protection: String,
    /// « Read-only » or « Writes allowed »: always visible.
    pub access: String,
}

#[derive(Debug, uniffi::Object)]
pub struct Domain {
    pub(crate) source: Arc<DirectSource>,
    pub(crate) profile: Profile,
    root: String,
    closed: AtomicBool,
    /// Where the writes go (`writes.rs`): the connection to the PDC emulator, opened at the
    /// first write, and the local journal.
    pub(crate) write: Arc<WriteContext>,
}

impl Domain {
    /// Binds to a DC of the domain of `profile` (blocking).
    pub(crate) fn open(profile: Profile) -> Result<Arc<Self>, BridgeError> {
        let source = DirectSource::new(profile.clone());
        match source.open() {
            Ok(root) => Ok(Arc::new(Self {
                source: Arc::new(source),
                write: Arc::new(WriteContext::new(profile.clone())),
                profile,
                root,
                closed: AtomicBool::new(false),
            })),
            Err(failure) => {
                source.connection().join();
                Err(errors::failure_problem(&failure, &profile.domain).into())
            }
        }
    }
}

impl Domain {
    /// The source of the domain, for the windows that read it on their own threads (DNS).
    pub(crate) fn source(&self) -> Arc<DirectSource> {
        self.source.clone()
    }

    /// Not closed yet: its windows can still write.
    pub(crate) fn is_open(&self) -> bool {
        !self.closed.load(Ordering::SeqCst)
    }
}

#[uniffi::export]
impl Domain {
    pub fn info(&self) -> DomainInfo {
        let state = self.source.connection().state();
        DomainInfo {
            domain: self.profile.domain.clone(),
            root_dn: self.root.clone(),
            dc: state.as_ref().map(|s| s.dc.clone()).unwrap_or_default(),
            protection: state
                .filter(|s| s.encrypted())
                .map(|_| texts::mode_label(self.profile.mode))
                .unwrap_or_default(),
            access: texts::access_label(&self.profile),
        }
    }

    /// The root of the tree: the domain itself.
    pub fn root(&self) -> Node {
        views::root_node(&self.profile.domain, &self.root).into()
    }

    /// The containers directly under `dn`, in the order of the tree.
    pub async fn children(&self, dn: String) -> Result<Vec<Node>, BridgeError> {
        let source = self.source.clone();
        let domain = self.profile.domain.clone();
        blocking("calinda tree", move || {
            let flux = source.containers(&dn, false, Box::new(|| {}));
            let mut nodes = Vec::new();
            while let Some(page) = flux.next_page() {
                match page {
                    Ok(items) => nodes.extend(items.iter().map(views::node_from_item)),
                    Err(error) => return Err(errors::search_problem(&error, &domain).into()),
                }
            }
            views::sort_nodes(&mut nodes);
            Ok(nodes.into_iter().map(Node::from).collect())
        })
        .await
    }

    /// Starts reading the objects directly under `dn`. `batch`: most rows per update, 0 for
    /// the pages of the core as they come.
    pub fn contents(&self, dn: String, batch: u32) -> Arc<Listing> {
        Listing::start(&self.profile.domain, batch, |notifier| {
            self.source.contents(&dn, false, notifier)
        })
    }

    /// Starts the search of the search bar under the root of the domain: every word of
    /// `text` in one of the naming attributes.
    pub fn search(&self, text: String, batch: u32) -> Arc<Listing> {
        let filter = queries::search_filter(&text, queries::Kind::All, queries::State::All);
        Listing::start(&self.profile.domain, batch, |notifier| {
            self.source.search_under(filter, None, notifier)
        })
    }

    /// Closes the connection and waits for the end of its thread; the listings still open
    /// end with « The connection has been closed ». Without this call, the connection
    /// closes when the last reference to the domain goes.
    pub async fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let source = self.source.clone();
        let write = self.write.clone();
        blocking("calinda close", move || {
            write.connection.join();
            source.connection().join();
        })
        .await;
    }
}
