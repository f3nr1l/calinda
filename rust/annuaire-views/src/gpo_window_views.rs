// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! State of the « Group Policy » window (J5.2, `annuaire.ui.gpo`), without a toolkit: what is
//! read, the tree, the node to choose again, the banner and the detail of the chosen node.
//!
//! The window reads in three steps, each blocking and run by the interface off its main
//! thread: the directory (`gpo::read_directory`) and the SYSVOL of the PDC
//! (`gpo::read_pdc_sysvol`) at the same time, then the SYSVOL of the other DCs
//! (`gpo::compare_dcs`). [`GpoWindowModel`] holds what came back and says what to do next:
//!
//! ```text
//! begin_reload ─┬─ directory_read ─┐
//!               └─ sysvol_read ────┴─ (both read) begin_compare ── compared
//! ```
//!
//! Each reading carries the generation [`GpoWindowModel::begin_reload`] gave: an answer of an
//! older reading is dropped. After each step that says so, the interface builds its tree
//! again from [`GpoWindowModel::build_tree`] and shows [`GpoWindowModel::banner`] and
//! [`GpoWindowModel::detail`].

use std::collections::HashSet;

use annuaire_core::connection::Failure;
use annuaire_core::gpo::{Gpo, GpoDirectory, Inventory, SysvolDc};

use crate::errors::{self, Problem};
use crate::gpo_views::{self as gv, GpoNode, Kind, Line, SysvolsState};
use crate::i18n::{fill, tr};

/// What the answer of the directory changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectoryOutcome {
    /// Answer of an older reading: nothing to do.
    Stale,
    /// The reading failed: the problem to show in place of the tree.
    Failed(Problem),
    /// The tree is to build; `sysvol_ready`: the SYSVOL of the PDC was already there, the tree
    /// is to build once more with its alerts and the comparison to start
    /// ([`GpoWindowModel::begin_compare`]).
    Read { sysvol_ready: bool },
}

/// What the comparison of the DCs needs: the blocking step is
/// `gpo::compare_dcs(&directory, &pdc, protection)`, its answer goes to
/// [`GpoWindowModel::compared`] with `generation`.
#[derive(Debug, Clone)]
pub struct Comparison {
    pub directory: GpoDirectory,
    pub pdc: String,
    pub generation: u64,
}

/// The banner of the SYSVOL: `button`, whether « Details » is offered. `unreadable`: the
/// SYSVOL of the PDC could not be read; the button is then left as it was (the GTK
/// application never touched it in that case).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Banner {
    pub title: String,
    pub button: bool,
    pub revealed: bool,
    pub unreadable: bool,
}

/// The detail of a GPO: one list of rows per group of the page.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GpoDetail {
    pub title: String,
    pub subtitle: String,
    /// Empty: the group of the alerts is hidden.
    pub alerts: Vec<Line>,
    pub state: Vec<Line>,
    pub versions: Vec<Line>,
    pub links: Vec<Line>,
    pub filtering: Vec<Line>,
    pub details: Vec<Line>,
}

/// The detail of any other node: one titled list.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListDetail {
    pub title: String,
    pub subtitle: String,
    /// Title of the page when the window is narrow; `None`: left as it is.
    pub page_title: Option<String>,
    pub group_title: String,
    pub description: String,
    pub rows: Vec<Line>,
}

/// What the right side shows for the chosen node (`_montrer_choisi`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detail {
    /// Nothing changes (a node of the SYSVOL chosen while the SYSVOL is not read).
    Unchanged,
    /// No node chosen, or nothing read.
    Empty,
    Gpo(GpoDetail),
    List(ListDetail),
}

fn line(title: String, value: String, alert: bool) -> Line {
    Line {
        title,
        value,
        alert,
    }
}

/// Nodes from the root to the node of key `key` (empty if it is not in the tree)
/// (`_chemin_vers`).
pub fn path_to<'a>(nodes: &'a [GpoNode], key: &str) -> Vec<&'a GpoNode> {
    for n in nodes {
        if n.key() == key {
            return vec![n];
        }
        let rest = path_to(&n.children, key);
        if !rest.is_empty() {
            let mut path = vec![n];
            path.extend(rest);
            return path;
        }
    }
    Vec::new()
}

/// The key of a node found by a description: `gpo:NAME` (the GPO of that name),
/// `conteneur:NAME` (domain or OU), `lien:CONTAINER:GPO`, `orphelin:NAME`.
pub fn find_node(roots: &[GpoNode], spec: &str) -> Option<String> {
    fn walk<'a>(
        nodes: &'a [GpoNode],
        out: &mut Vec<(&'a GpoNode, Option<&'a GpoNode>)>,
        parent: Option<&'a GpoNode>,
    ) {
        for n in nodes {
            out.push((n, parent));
            walk(&n.children, out, Some(n));
        }
    }
    let mut all = Vec::new();
    walk(roots, &mut all, None);
    let (kind, rest) = spec.split_once(':')?;
    let found = all.iter().find(|(n, parent)| match kind {
        "gpo" => n.kind == Kind::Gpo && n.title == rest,
        "conteneur" => matches!(n.kind, Kind::Domain | Kind::Ou) && n.title == rest,
        "orphelin" => n.kind == Kind::Orphan && n.title.eq_ignore_ascii_case(rest),
        "lien" => {
            let (c, g) = rest.split_once(':').unwrap_or((rest, ""));
            n.kind == Kind::Link && n.title == g && parent.is_some_and(|p| p.title == c)
        }
        _ => false,
    });
    found.map(|(n, _)| n.key())
}

/// Every node of the tree, depth first, with its subtitle.
pub fn tree_lines(roots: &[GpoNode]) -> Vec<String> {
    fn walk(nodes: &[GpoNode], depth: usize, out: &mut Vec<String>) {
        for n in nodes {
            out.push(format!(
                "{}{} | {}{}",
                "  ".repeat(depth),
                n.title.replace('\n', "⏎"),
                n.subtitle,
                if n.alert { " | !" } else { "" }
            ));
            walk(&n.children, depth + 1, out);
        }
    }
    let mut out = Vec::new();
    walk(roots, 0, &mut out);
    out
}

/// What the « Group Policy » window has read, and its tree.
#[derive(Debug, Default)]
pub struct GpoWindowModel {
    directory: Option<GpoDirectory>,
    sysvol: Option<SysvolDc>,
    others: Option<Vec<SysvolDc>>,
    generation: u64,
    to_choose: Option<String>,
    roots: Vec<GpoNode>,
    domain_rank: u32,
}

impl GpoWindowModel {
    pub fn new() -> Self {
        Self::default()
    }

    // --- Reading --------------------------------------------------------------------------

    /// A reading of everything starts: what was read is dropped, and the node to choose once
    /// the tree is built again is `key`, otherwise `chosen` (the key of the chosen node). The
    /// generation to give back with each answer (`recharger`).
    pub fn begin_reload(&mut self, key: Option<String>, chosen: Option<String>) -> u64 {
        self.to_choose = key.or(chosen);
        self.generation += 1;
        self.directory = None;
        self.sysvol = None;
        self.others = None;
        self.generation
    }

    /// The window closes: the answers still to come are dropped.
    pub fn close(&mut self) {
        self.generation += 1;
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Answer of `gpo::read_directory`.
    pub fn directory_read(
        &mut self,
        generation: u64,
        read: Result<GpoDirectory, Failure>,
        domain: &str,
    ) -> DirectoryOutcome {
        if generation != self.generation {
            return DirectoryOutcome::Stale;
        }
        match read {
            Ok(directory) => {
                self.directory = Some(directory);
                DirectoryOutcome::Read {
                    sysvol_ready: self.sysvol.is_some(),
                }
            }
            Err(failure) => DirectoryOutcome::Failed(errors::failure_problem(&failure, domain)),
        }
    }

    /// Answer of `gpo::read_pdc_sysvol` (`None`: it failed, the tree stays without the alerts
    /// of the SYSVOL). True if the directory is read too: the tree is to build again and the
    /// comparison to start (`_sysvol_pret`).
    pub fn sysvol_read(&mut self, generation: u64, read: Option<SysvolDc>) -> bool {
        if generation != self.generation {
            return false;
        }
        let Some(sysvol) = read else { return false };
        self.sysvol = Some(sysvol);
        self.directory.is_some()
    }

    /// The comparison of the DCs starts (after the SYSVOL of the PDC, or asked again): the
    /// previous one is dropped, the banner says « comparing ». `None` while the directory or
    /// the SYSVOL of the PDC is not read (`_comparer`).
    pub fn begin_compare(&mut self) -> Option<Comparison> {
        let directory = self.directory.clone()?;
        let pdc = self.sysvol.as_ref().map(|s| s.dc.clone())?;
        self.others = None;
        Some(Comparison {
            directory,
            pdc,
            generation: self.generation,
        })
    }

    /// Answer of `gpo::compare_dcs`. True if it is kept: the tree is to build again.
    pub fn compared(&mut self, generation: u64, others: Vec<SysvolDc>) -> bool {
        if generation != self.generation {
            return false;
        }
        self.others = Some(others);
        true
    }

    /// The directory and the comparison are read.
    pub fn ready(&self) -> bool {
        self.directory.is_some() && self.others.is_some()
    }

    pub fn directory(&self) -> Option<&GpoDirectory> {
        self.directory.as_ref()
    }

    pub fn sysvol(&self) -> Option<&SysvolDc> {
        self.sysvol.as_ref()
    }

    /// The inventory, once the SYSVOL of the PDC is read (`inventaire`).
    pub fn inventory(&self) -> Option<Inventory> {
        Some(Inventory {
            directory: self.directory.clone()?,
            sysvol: self.sysvol.clone()?,
            others: self.others.clone().unwrap_or_default(),
        })
    }

    /// GUIDs of the GPOs with a deviation between the directory and the SYSVOL.
    pub fn alerts(&self) -> HashSet<String> {
        let Some(inventory) = self.inventory() else {
            return HashSet::new();
        };
        inventory
            .directory
            .gpos
            .keys()
            .filter(|g| !inventory.deviations(g).is_empty())
            .cloned()
            .collect()
    }

    // --- Tree -----------------------------------------------------------------------------

    /// Builds the tree from what is read; `None` while the directory is not. Gives the key of
    /// the node to choose: the one asked by the reading, once, otherwise `chosen`
    /// (`_construire_arbre`).
    pub fn build_tree(&mut self, chosen: Option<String>) -> Option<Option<String>> {
        let directory = self.directory.as_ref()?;
        let key = self.to_choose.take().or(chosen);
        let inventory = self.inventory();
        let roots = gv::mark_alerts(gv::tree(directory, inventory.as_ref()), &self.alerts());
        // Domain (last root) expanded at once: its links and OUs are seen at once.
        self.domain_rank = u32::try_from(roots.len().saturating_sub(1)).unwrap_or(0);
        self.roots = roots;
        Some(key)
    }

    pub fn roots(&self) -> &[GpoNode] {
        &self.roots
    }

    /// Rank of the domain among the roots: the row expanded at once, and chosen when the
    /// wanted node is gone.
    pub fn domain_rank(&self) -> u32 {
        self.domain_rank
    }

    /// Nodes from the root to the one of key `key`; empty: the domain is chosen
    /// (`_reselectionner`).
    pub fn path_to(&self, key: &str) -> Vec<&GpoNode> {
        path_to(&self.roots, key)
    }

    // --- Banner ---------------------------------------------------------------------------

    pub fn sysvols_state(&self) -> SysvolsState {
        gv::sysvols_state(self.inventory().as_ref(), self.others.as_deref())
    }

    pub fn banner(&self) -> Banner {
        if let Some(sysvol) = &self.sysvol
            && let Some(error) = &sysvol.error
        {
            return Banner {
                title: fill(
                    &tr("Unreadable SYSVOL on the PDC: {erreur}"),
                    &[("erreur", &gv::read_error_text(error, &sysvol.dc))],
                ),
                button: false,
                revealed: true,
                unreadable: true,
            };
        }
        let state = self.sysvols_state();
        Banner {
            title: state.text,
            button: !state.details.is_empty(),
            revealed: state.alert,
            unreadable: false,
        }
    }

    // --- Detail ---------------------------------------------------------------------------

    /// The detail of the chosen node (`_montrer_choisi`).
    pub fn detail(&self, node: Option<&GpoNode>) -> Detail {
        let (Some(node), Some(directory)) = (node, self.directory.as_ref()) else {
            return Detail::Empty;
        };
        if let Some(gpo) = &node.gpo {
            Detail::Gpo(self.gpo_detail(gpo, node, directory))
        } else if let Some(container) = &node.container {
            let name = if container.class == "domainDNS" {
                directory.dns_name.clone()
            } else {
                container.name.clone()
            };
            Detail::List(ListDetail {
                title: name.replace('\n', " "),
                subtitle: container.dn.replace('\n', " "),
                page_title: Some(name),
                group_title: tr("Linked GPOs, in link order"),
                description: gv::container_summary(container),
                rows: gv::container_lines(container, &directory.gpos)
                    .into_iter()
                    .map(|l| {
                        let title = fill(
                            &tr("{n}. {nom}"),
                            &[("n", &l.order.to_string()), ("nom", &l.name)],
                        );
                        line(title, l.state, l.alert)
                    })
                    .collect(),
            })
        } else if node.kind == Kind::All {
            Detail::List(self.all_detail(directory))
        } else if node.kind == Kind::Orphan {
            let Some(inventory) = self.inventory() else {
                return Detail::Unchanged;
            };
            Detail::List(ListDetail {
                title: node.title.clone(),
                subtitle: node.subtitle.clone(),
                page_title: Some(node.title.clone()),
                group_title: tr("SYSVOL Folder Without a GPO"),
                description: gv::orphan_explanation(&inventory.sysvol.dc),
                rows: gv::orphan_lines(&inventory, &node.folder),
            })
        } else if node.kind == Kind::Inconsistencies {
            let Some(inventory) = self.inventory() else {
                return Detail::Unchanged;
            };
            Detail::List(ListDetail {
                title: node.title.clone(),
                subtitle: node.subtitle.clone(),
                page_title: Some(node.title.clone()),
                group_title: tr("Inconsistencies Between the Directory and the SYSVOL"),
                description: gv::inconsistencies_summary(&inventory),
                rows: node
                    .children
                    .iter()
                    .map(|c| line(c.title.clone(), c.subtitle.clone(), true))
                    .collect(),
            })
        } else {
            // A link to a GPO missing from the directory.
            Detail::List(ListDetail {
                title: node.title.clone(),
                subtitle: node.subtitle.clone(),
                page_title: None,
                group_title: tr("Link to a missing GPO"),
                description: tr(
                    "The container keeps a link to a GPO that the directory does not have (deleted, or from another domain). The link is kept as is.",
                ),
                rows: node
                    .link
                    .iter()
                    .map(|l| line(tr("Link"), l.dn.clone(), true))
                    .collect(),
            })
        }
    }

    fn gpo_detail(&self, gpo: &Gpo, node: &GpoNode, directory: &GpoDirectory) -> GpoDetail {
        let inventory = self.inventory();
        let mut alerts: Vec<String> = inventory
            .as_ref()
            .map(|i| {
                i.deviations(&gpo.guid)
                    .iter()
                    .map(|d| gv::deviation_text(d, &i.sysvol.dc))
                    .collect()
            })
            .unwrap_or_default();
        if node.link.as_ref().is_some_and(|l| l.disabled()) {
            alerts.insert(
                0,
                tr("This link is disabled: the GPO does not apply through it."),
            );
        }
        let folder = self.sysvol.as_ref().and_then(|s| s.folder(&gpo.guid));
        let dc = self
            .sysvol
            .as_ref()
            .map_or(directory.dc.as_str(), |s| s.dc.as_str());
        let mut links: Vec<Line> = gv::links_of(directory, &gpo.guid)
            .iter()
            .map(|l| line(l.title(), l.state(), l.link.disabled()))
            .collect();
        if links.is_empty() {
            links.push(line(
                tr("No links"),
                tr("This GPO is not linked anywhere."),
                false,
            ));
        }
        let mut filtering: Vec<Line> = gv::filter_lines(gpo, &directory.names)
            .into_iter()
            .map(|f| line(f.name, f.detail, !f.applies))
            .collect();
        if filtering.is_empty() {
            filtering.push(line(
                tr("Nobody"),
                tr("No account receives this GPO."),
                true,
            ));
        }
        GpoDetail {
            title: gpo.name.clone(),
            subtitle: if node.kind == Kind::Link {
                node.subtitle.clone()
            } else {
                gv::gpo_state(gpo)
            },
            alerts: alerts
                .into_iter()
                .map(|text| line(tr("Alert"), text, true))
                .collect(),
            state: gv::state_lines(gpo),
            versions: gv::version_lines(gpo, folder.as_ref(), dc, self.sysvol.is_some()),
            links,
            filtering,
            details: gv::detail_lines(gpo, directory),
        }
    }

    fn all_detail(&self, directory: &GpoDirectory) -> ListDetail {
        let alerts = self.alerts();
        let orphans = self.inventory().map_or(0, |i| i.orphans().len());
        let mut description = fill(&tr("Read on {dc}."), &[("dc", &directory.dc)]);
        if !alerts.is_empty() {
            description.push(' ');
            description.push_str(&fill(
                &tr("{n} with an alert."),
                &[("n", &alerts.len().to_string())],
            ));
        }
        if orphans > 0 {
            description.push(' ');
            description.push_str(&fill(
                &tr("{n} SYSVOL folder(s) without a GPO: see “Inconsistencies”."),
                &[("n", &orphans.to_string())],
            ));
        }
        let mut gpos: Vec<&Gpo> = directory.gpos.values().collect();
        gpos.sort_by_cached_key(|g| g.name.to_lowercase());
        let rows = gpos
            .into_iter()
            .map(|gpo| {
                let links = gv::links_of(directory, &gpo.guid).len();
                let state = format!(
                    "{}, {}",
                    gv::gpo_state(gpo),
                    if links > 0 {
                        fill(&tr("linked {n} time(s)"), &[("n", &links.to_string())])
                    } else {
                        tr("not linked")
                    }
                );
                line(gpo.name.clone(), state, alerts.contains(&gpo.guid))
            })
            .collect();
        ListDetail {
            title: tr("Group Policy Objects"),
            subtitle: directory.dns_name.clone(),
            page_title: Some(tr("Group Policy Objects")),
            group_title: tr("All the domain's GPOs"),
            description,
            rows,
        }
    }
}

/// A small directory for the tests of the window and of its writes.
#[cfg(test)]
pub(crate) mod fixtures {
    use std::collections::HashMap;

    use annuaire_codecs::gplink::GpLink;
    use annuaire_core::gpo::{Container, Gpo, GpoDirectory, SysvolDc};

    pub const A: &str = "{A0000000-0000-0000-0000-000000000000}";
    pub const B: &str = "{B0000000-0000-0000-0000-000000000000}";
    pub const MISSING: &str = "{C0000000-0000-0000-0000-000000000000}";

    pub fn gpo(guid: &str, name: &str) -> Gpo {
        Gpo {
            dn: format!("CN={guid},CN=Policies,CN=System,DC=lab,DC=test"),
            guid: guid.into(),
            name: name.into(),
            flags: 0,
            version: 0x0001_0002,
            path: String::new(),
            computer_extensions: String::new(),
            user_extensions: String::new(),
            wmi_filter: String::new(),
            created: None,
            modified: None,
            descriptor: None,
        }
    }

    pub fn container(dn_text: &str, gplink: &str, gpoptions: i64) -> Container {
        Container {
            dn: dn_text.into(),
            name: annuaire_core::gpo::name_from_dn(dn_text),
            class: if dn_text.starts_with("DC=") {
                "domainDNS".into()
            } else {
                "organizationalUnit".into()
            },
            gplink: GpLink::parse(gplink),
            gpoptions,
        }
    }

    /// The domain links Alpha (disabled); the OU X links beta, Alpha and a GPO the directory
    /// does not have.
    pub fn directory() -> GpoDirectory {
        let link =
            |g: &str, o: u8| format!("[LDAP://cn={g},cn=policies,cn=system,DC=lab,DC=test;{o}]");
        GpoDirectory {
            domain: "DC=lab,DC=test".into(),
            dns_name: "lab.test".into(),
            gpos: HashMap::from([
                (A.to_owned(), gpo(A, "Alpha")),
                (B.to_owned(), gpo(B, "beta")),
            ]),
            containers: vec![
                container("DC=lab,DC=test", &link(A, 1), 0),
                container(
                    "OU=X,DC=lab,DC=test",
                    &format!("{}{}{}", link(B, 0), link(A, 0), link(MISSING, 0)),
                    1,
                ),
            ],
            linked_sites: Vec::new(),
            wmi_filters: HashMap::new(),
            dcs: vec!["dc1".into()],
            dc: "dc1".into(),
            names: HashMap::new(),
        }
    }

    /// A SYSVOL read without any folder.
    pub fn sysvol(dc: &str) -> SysvolDc {
        SysvolDc {
            dc: dc.into(),
            folders: HashMap::new(),
            error: None,
            round_trips: 0,
            names: HashMap::new(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::fixtures::{A, B, directory, sysvol};
    use super::*;
    use annuaire_core::connection::ConnectFailure;

    fn read(model: &mut GpoWindowModel) -> u64 {
        let generation = model.begin_reload(None, None);
        assert_eq!(
            model.directory_read(generation, Ok(directory()), "lab.test"),
            DirectoryOutcome::Read {
                sysvol_ready: false
            }
        );
        generation
    }

    #[test]
    fn readings_in_either_order() {
        // Directory first.
        let mut model = GpoWindowModel::new();
        assert!(model.build_tree(None).is_none());
        let generation = read(&mut model);
        assert!(model.inventory().is_none());
        assert!(model.begin_compare().is_none());
        assert!(model.sysvol_read(generation, Some(sysvol("dc1"))));
        let comparison = model.begin_compare().expect("both read");
        assert_eq!(
            (comparison.pdc.as_str(), comparison.generation),
            ("dc1", generation)
        );
        assert!(!model.ready());
        assert!(model.compared(generation, Vec::new()));
        assert!(model.ready());
        // SYSVOL first: the directory says the SYSVOL is there.
        let mut model = GpoWindowModel::new();
        let generation = model.begin_reload(None, None);
        assert!(!model.sysvol_read(generation, Some(sysvol("dc1"))));
        assert_eq!(
            model.directory_read(generation, Ok(directory()), "lab.test"),
            DirectoryOutcome::Read { sysvol_ready: true }
        );
        // A SYSVOL that failed leaves the tree without its alerts.
        let mut model = GpoWindowModel::new();
        let generation = read(&mut model);
        assert!(!model.sysvol_read(generation, None));
        assert!(model.sysvol().is_none());
    }

    #[test]
    fn answers_of_an_older_reading_dropped() {
        let mut model = GpoWindowModel::new();
        let old = model.begin_reload(None, None);
        let new = model.begin_reload(None, None);
        assert_eq!(
            model.directory_read(old, Ok(directory()), "lab.test"),
            DirectoryOutcome::Stale
        );
        assert!(!model.sysvol_read(old, Some(sysvol("dc1"))));
        assert!(!model.compared(old, Vec::new()));
        assert!(model.directory().is_none() && model.sysvol().is_none());
        assert!(matches!(
            model.directory_read(new, Ok(directory()), "lab.test"),
            DirectoryOutcome::Read { .. }
        ));
        // A new reading drops what was read; a closed window takes nothing more.
        let again = model.begin_reload(None, None);
        assert!(model.directory().is_none());
        model.close();
        assert_eq!(
            model.directory_read(again, Ok(directory()), "lab.test"),
            DirectoryOutcome::Stale
        );
    }

    #[test]
    fn directory_failure_said() {
        let mut model = GpoWindowModel::new();
        let generation = model.begin_reload(None, None);
        let outcome = model.directory_read(
            generation,
            Err(Failure::Connect(ConnectFailure::Closed)),
            "lab.test",
        );
        let DirectoryOutcome::Failed(problem) = outcome else {
            panic!("{outcome:?}");
        };
        assert!(!problem.message.is_empty());
        assert!(model.directory().is_none());
        assert!(model.build_tree(None).is_none());
    }

    #[test]
    fn node_chosen_again_once() {
        let mut model = GpoWindowModel::new();
        let generation = model.begin_reload(Some(format!("gpo:{B}")), Some("toutes".into()));
        let _ = model.directory_read(generation, Ok(directory()), "lab.test");
        // The key asked by the reading wins over the chosen node, once.
        assert_eq!(
            model.build_tree(Some("toutes".into())),
            Some(Some(format!("gpo:{B}")))
        );
        assert_eq!(
            model.build_tree(Some("toutes".into())),
            Some(Some("toutes".into()))
        );
        assert_eq!(model.build_tree(None), Some(None));
        // Without a key, the chosen node at the time of the reading.
        let generation = model.begin_reload(None, Some("toutes".into()));
        let _ = model.directory_read(generation, Ok(directory()), "lab.test");
        assert_eq!(model.build_tree(None), Some(Some("toutes".into())));
        // The domain is the last root.
        assert_eq!(model.roots().len(), 2);
        assert_eq!(model.domain_rank(), 1);
        let path = model.path_to(&format!("gpo:{A}"));
        assert_eq!(path.len(), 2);
        assert!(model.path_to("gpo:absent").is_empty());
    }

    #[test]
    fn nodes_found_by_description() {
        let mut model = GpoWindowModel::new();
        read(&mut model);
        let _ = model.build_tree(None);
        let roots = model.roots();
        assert_eq!(find_node(roots, "gpo:Alpha"), Some(format!("gpo:{A}")));
        assert_eq!(
            find_node(roots, "conteneur:X"),
            Some("conteneur:ou=x,dc=lab,dc=test".into())
        );
        let link = find_node(roots, "lien:X:beta").expect("link of X");
        // The last link of gPLink has the highest precedence: beta, written first, is third.
        assert!(link.starts_with("lien:ou=x,dc=lab,dc=test:3:"));
        assert_eq!(find_node(roots, "gpo:absent"), None);
        assert_eq!(find_node(roots, "sans-genre"), None);
        assert_eq!(find_node(roots, "autre:Alpha"), None);
        let lines = tree_lines(roots);
        assert!(lines[0].starts_with("Group Policy Objects | "));
        assert!(lines.iter().any(|l| l.starts_with("  Alpha | ")));
    }

    #[test]
    fn banner_follows_the_readings() {
        let mut model = GpoWindowModel::new();
        let generation = read(&mut model);
        let banner = model.banner();
        assert_eq!(banner.title, "Comparing the DCs' SYSVOL…");
        assert!(!banner.revealed && !banner.button);
        assert!(model.sysvol_read(generation, Some(sysvol("dc1"))));
        assert!(model.compared(generation, Vec::new()));
        let banner = model.banner();
        assert_eq!(banner.title, "Only one DC: nothing to compare.");
        assert!(!banner.revealed);
    }

    #[test]
    fn detail_of_each_kind_of_node() {
        let mut model = GpoWindowModel::new();
        assert_eq!(model.detail(None), Detail::Empty);
        read(&mut model);
        let _ = model.build_tree(None);
        let roots = model.roots().to_vec();
        let node = |spec: &str| {
            let key = find_node(&roots, spec).expect("node");
            (*path_to(&roots, &key).last().expect("path")).clone()
        };
        // A GPO: its state as a subtitle, its links, nobody in the filtering.
        let Detail::Gpo(detail) = model.detail(Some(&node("gpo:Alpha"))) else {
            panic!("a GPO");
        };
        assert_eq!(detail.title, "Alpha");
        assert_eq!(detail.subtitle, gv::gpo_state(&fixtures::gpo(A, "Alpha")));
        assert!(detail.alerts.is_empty());
        assert_eq!(detail.links.len(), 2);
        assert_eq!(detail.filtering.len(), 1);
        assert_eq!(detail.filtering[0].title, "Nobody");
        assert!(detail.filtering[0].alert);
        // The same GPO through its disabled link: the subtitle of the link, and an alert.
        let link = node("lien:lab.test:Alpha");
        let Detail::Gpo(detail) = model.detail(Some(&link)) else {
            panic!("a link");
        };
        assert_eq!(detail.subtitle, link.subtitle);
        assert_eq!(detail.alerts.len(), 1);
        assert_eq!(
            detail.alerts[0],
            Line {
                title: "Alert".into(),
                value: "This link is disabled: the GPO does not apply through it.".into(),
                alert: true
            }
        );
        // A GPO linked nowhere.
        let mut alone = directory();
        alone.containers.clear();
        let mut lonely = GpoWindowModel::new();
        let generation = lonely.begin_reload(None, None);
        let _ = lonely.directory_read(generation, Ok(alone), "lab.test");
        let _ = lonely.build_tree(None);
        let gpo_node = lonely.roots()[0].children[0].clone();
        let Detail::Gpo(detail) = lonely.detail(Some(&gpo_node)) else {
            panic!("a GPO");
        };
        assert_eq!(detail.links.len(), 1);
        assert_eq!(detail.links[0].title, "No links");
        // A container: its links numbered.
        let Detail::List(detail) = model.detail(Some(&node("conteneur:X"))) else {
            panic!("a container");
        };
        assert_eq!(detail.title, "X");
        assert_eq!(detail.subtitle, "OU=X,DC=lab,DC=test");
        assert_eq!(detail.group_title, "Linked GPOs, in link order");
        assert_eq!(detail.rows.len(), 3);
        assert_eq!(detail.rows[2].title, "3. beta");
        // The domain is named by its DNS name.
        let Detail::List(detail) = model.detail(Some(&node("conteneur:lab.test"))) else {
            panic!("the domain");
        };
        assert_eq!(detail.page_title.as_deref(), Some("lab.test"));
        // Every GPO, by name.
        let Detail::List(detail) = model.detail(Some(&roots[0])) else {
            panic!("all");
        };
        assert_eq!(detail.title, "Group Policy Objects");
        assert_eq!(detail.subtitle, "lab.test");
        assert_eq!(detail.description, "Read on dc1.");
        let names: Vec<&str> = detail.rows.iter().map(|r| r.title.as_str()).collect();
        assert_eq!(names, ["Alpha", "beta"]);
        assert!(detail.rows[0].value.ends_with("linked 2 time(s)"));
        // A link to a GPO missing from the directory carries its container, as every link:
        // the detail is the one of the container, as before this code left the window (the
        // branch « Link to a missing GPO » is only reached by a node without a container).
        let missing = roots[1]
            .children
            .iter()
            .flat_map(|c| std::iter::once(c).chain(c.children.iter()))
            .find(|n| n.kind == Kind::Link && n.gpo.is_none())
            .expect("link to a missing GPO")
            .clone();
        let Detail::List(detail) = model.detail(Some(&missing)) else {
            panic!("a missing GPO");
        };
        assert_eq!(detail.group_title, "Linked GPOs, in link order");
        let bare = GpoNode {
            container: None,
            ..missing
        };
        let Detail::List(detail) = model.detail(Some(&bare)) else {
            panic!("a missing GPO");
        };
        assert_eq!(detail.page_title, None);
        assert_eq!(detail.group_title, "Link to a missing GPO");
        assert_eq!(detail.rows.len(), 1);
        assert_eq!(detail.rows[0].title, "Link");
    }

    #[test]
    fn alerts_once_the_sysvol_is_read() {
        let mut model = GpoWindowModel::new();
        let generation = read(&mut model);
        assert!(model.alerts().is_empty());
        // No folder in the SYSVOL: every GPO deviates.
        assert!(model.sysvol_read(generation, Some(sysvol("dc1"))));
        let alerts = model.alerts();
        assert!(alerts.contains(A) && alerts.contains(B));
        let _ = model.build_tree(None);
        let all = &model.roots()[0];
        assert!(all.children.iter().all(|n| n.alert));
        let Detail::List(detail) = model.detail(Some(all)) else {
            panic!("all");
        };
        assert_eq!(detail.description, "Read on dc1. 2 with an alert.");
        assert!(detail.rows.iter().all(|r| r.alert));
    }
}
