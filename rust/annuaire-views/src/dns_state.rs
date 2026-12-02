// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The state of the DNS window without its widgets (J3.3, J3.4): the zones, what was read
//! of each, the trees built from it, what a write put on the DC and the name to choose
//! again after it.
//!
//! The interface reads (blocking steps of the core: `Source::dns_zones`, the pages of
//! `Source::dns_nodes`, `dns::reread_nodes` after a write) and gives the results to a
//! [`DnsState`]; it asks it what to show for the name chosen ([`DnsState::name_view`]),
//! which gestures are offered ([`actions`]) and, after a write, which nodes to read again
//! ([`DnsState::after_write`]) and which name to choose ([`DnsState::take_choice`]).

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::SystemTime;

use annuaire_codecs::dns_record;
use annuaire_core::changes::{Operation, Report, dn_key, parent_dn};
use annuaire_core::dns::{self as core_dns, Node, ROOT, Zone};
use annuaire_core::dns_write::Request;

use crate::dns_views::{self as dv, Branch, RecordLine, Written};
use crate::i18n::{fill, tr};

/// From this many nodes received, the window shows the names they give while the rest of
/// the zone is read ([`DnsState::first_names`]); the whole tree replaces them at the end.
/// The value of the GTK window (`FIRST_NAMES` of its `dns.rs`).
pub const FIRST_NAMES: usize = 500;

/// Comparable form of a DN.
pub fn key(dn_text: &str) -> String {
    dn_key(dn_text).unwrap_or_else(|_| dn_text.to_lowercase())
}

/// Values of `dnsRecord` the application put (to choose the line written), SOA aside: its
/// increment is not what the user wrote (`_valeurs_ajoutees`).
pub fn values_added(report: &Report) -> HashSet<Vec<u8>> {
    let mut values = HashSet::new();
    for a in &report.applied {
        match &a.operation {
            Operation::Add { attributes, .. } => values.extend(
                attributes
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case("dnsRecord"))
                    .flat_map(|(_, vs)| vs.iter().cloned()),
            ),
            Operation::Modify { changes, .. } => values.extend(
                changes
                    .iter()
                    .filter(|c| c.attribute.eq_ignore_ascii_case("dnsRecord"))
                    .flat_map(|c| c.added.iter().cloned()),
            ),
            _ => {}
        }
    }
    values.retain(|v| core_dns::value_type(v) != i32::from(dns_record::SOA));
    values
}

/// What the right side shows for a name: its records, and of it alone (`_montrer`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameView {
    /// The full name.
    pub title: String,
    pub subtitle: String,
    /// The label of the name, for the title of the page.
    pub page_title: String,
    pub summary: String,
    /// For the root of a zone: the summary of its settings, and each of them on a line.
    pub settings: Option<(String, String)>,
    pub lines: Vec<RecordLine>,
    /// Without records: title, description and icon of the page shown instead.
    pub empty: Option<(String, String, &'static str)>,
    /// When the zone was read.
    pub freshness: String,
}

/// Which gestures the window offers, and what it says when one is not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actions {
    pub add: bool,
    pub modify: bool,
    pub delete: bool,
    pub undo: bool,
    /// Why nothing, or not this record, can be modified.
    pub notice: Option<String>,
}

/// What decides the gestures (`_mettre_a_jour_actions`).
#[derive(Debug, Clone, Copy, Default)]
pub struct Situation<'a> {
    /// A domain is open to write to.
    pub context: bool,
    /// Its profile is read-only.
    pub read_only: bool,
    /// A name is chosen in a zone that is written (not the root hints).
    pub name_chosen: bool,
    /// The name chosen is unreadable with this account.
    pub unreadable: bool,
    /// The record chosen in the table.
    pub line: Option<&'a RecordLine>,
}

pub fn actions(s: Situation<'_>) -> Actions {
    let possible = s.context && !s.read_only;
    let modifiable = possible && s.line.is_some_and(|l| l.modifiable);
    let notice = if !possible {
        Some(if s.context {
            tr("Read-only profile: no change possible.")
        } else {
            tr("No domain open to write to.")
        })
    } else if s.unreadable {
        Some(tr(
            "Name unreadable with this account: its records cannot be modified.",
        ))
    } else {
        s.line.filter(|l| !l.modifiable).map(|l| {
            fill(
                &tr(
                    "This record cannot be modified by the tool (type {type}, rank or data not supported).",
                ),
                &[("type", &l.rtype)],
            )
        })
    };
    Actions {
        add: possible && s.name_chosen && !s.unreadable,
        modify: modifiable,
        delete: modifiable,
        undo: possible,
        notice,
    }
}

/// The deletion of the record shown at `name` of `zone`.
pub fn deletion(zone: Zone, name: String, line: &RecordLine) -> Vec<Request> {
    vec![Request::Delete {
        zone,
        name,
        value: line.value.clone(),
    }]
}

/// The labels of a relative name from the zone down, lower case: the path to unfold in the
/// tree; empty for the zone itself.
pub fn choice_path(relative: &str) -> Vec<String> {
    if relative == ROOT {
        Vec::new()
    } else {
        relative
            .to_lowercase()
            .split('.')
            .rev()
            .map(str::to_owned)
            .collect()
    }
}

/// The zones of a domain and what was read of them.
#[derive(Debug, Default)]
pub struct DnsState {
    zones: Vec<Zone>,
    tombstones: bool,
    /// By DN of zone: nodes read, date of the reading, tree built.
    nodes: HashMap<String, Vec<Node>>,
    read_at: HashMap<String, SystemTime>,
    branches: HashMap<String, Rc<Branch>>,
    /// Nodes read again on the DC of the writes after a write (ADR 0009), by key of DN.
    written: HashMap<String, Written>,
    /// Name to choose again when the tree of its zone is built again: (DN of the zone,
    /// relative name).
    to_choose: Option<(String, String)>,
    written_values: HashSet<Vec<u8>>,
}

impl DnsState {
    /// « Refresh »: the zones already read are forgotten.
    pub fn forget(&mut self) {
        self.nodes.clear();
        self.read_at.clear();
        self.branches.clear();
    }

    pub fn zones(&self) -> &[Zone] {
        &self.zones
    }

    pub fn set_zones(&mut self, zones: Vec<Zone>) {
        self.zones = zones;
    }

    /// The zone named `name`, whatever the case.
    pub fn zone_named(&self, name: &str) -> Option<&Zone> {
        self.zones
            .iter()
            .find(|z| z.name.eq_ignore_ascii_case(name))
    }

    pub fn tombstones(&self) -> bool {
        self.tombstones
    }

    /// The names in tombstone shown or hidden: the trees are to build again.
    pub fn set_tombstones(&mut self, shown: bool) {
        self.tombstones = shown;
        self.branches.clear();
    }

    /// The nodes of the zone are read.
    pub fn loaded(&self, zone: &Zone) -> bool {
        self.nodes.contains_key(&zone.dn)
    }

    /// The tree of the zone, if it is built.
    pub fn built(&self, zone: &Zone) -> Option<Rc<Branch>> {
        self.branches.get(&zone.dn).cloned()
    }

    /// The tree of the zone, built from its nodes at the first call.
    pub fn branch(&mut self, zone: &Zone) -> Rc<Branch> {
        if let Some(branch) = self.branches.get(&zone.dn) {
            return branch.clone();
        }
        let branch = Rc::new(dv::tree(
            &zone.name,
            self.nodes.get(&zone.dn).into_iter().flatten(),
            self.tombstones,
        ));
        self.branches.insert(zone.dn.clone(), branch.clone());
        branch
    }

    fn written_in(&self, zone: &Zone) -> Vec<Written> {
        let zone_key = key(&zone.dn);
        self.written
            .values()
            .filter(|w| parent_dn(&w.dn).is_ok_and(|p| key(&p) == zone_key))
            .cloned()
            .collect()
    }

    /// Nodes read by the source, corrected by those read again after a write in the zone
    /// (`_corriges`).
    pub fn corrected(&self, zone: &Zone, nodes: &[Node]) -> Vec<Node> {
        let written = self.written_in(zone);
        if written.is_empty() {
            nodes.to_vec()
        } else {
            dv::correct(nodes, &written, SystemTime::now())
        }
    }

    /// The names the first nodes received give, while the zone is still being read: the
    /// whole tree replaces them at the end of the reading.
    pub fn first_names(&self, zone: &Zone, received: &[Node]) -> Vec<Rc<Branch>> {
        let corrected = self.corrected(zone, received);
        dv::tree(&zone.name, &corrected, self.tombstones).children
    }

    /// The zone is read: its nodes, received since `started`.
    pub fn zone_read(&mut self, zone: &Zone, received: &[Node], started: SystemTime) {
        let corrected = self.corrected(zone, received);
        self.nodes.insert(zone.dn.clone(), corrected);
        self.read_at.insert(zone.dn.clone(), started);
    }

    /// Records of this name, and of it alone (`_montrer`).
    pub fn name_view(&self, zone: &Zone, branch: &Branch) -> NameView {
        let lines = dv::record_lines(branch);
        NameView {
            title: branch.fqdn(),
            subtitle: if branch.is_root() {
                tr("root of the zone (@)")
            } else {
                fill(&tr("zone {zone}"), &[("zone", &zone.name)])
            },
            page_title: branch.name().to_owned(),
            summary: dv::branch_summary(branch),
            settings: branch.is_root().then(|| {
                let tooltip: Vec<String> = dv::settings_lines(&zone.settings)
                    .iter()
                    .map(|(n, v)| dv::setting_line(n, v))
                    .collect();
                (dv::settings_summary(&zone.settings), tooltip.join("\n"))
            }),
            empty: lines.is_empty().then(|| {
                let (title, description) = dv::empty_text(branch);
                let icon = if branch.unreadable() {
                    dv::UNREADABLE_ICON
                } else {
                    dv::NAME_ICON
                };
                (title, description, icon)
            }),
            lines,
            freshness: self
                .read_at
                .get(&zone.dn)
                .copied()
                .map(dv::read_text)
                .unwrap_or_default(),
        }
    }

    /// After a write: the DNS nodes it touched, to read again on the DC that received it
    /// (`apres_ecriture`); the name written is kept to be chosen again, and the values put
    /// to choose their line. Empty when the write touched no DNS node.
    pub fn after_write(&mut self, report: &Report) -> Vec<String> {
        let dns: Vec<String> = annuaire_core::reread::touched(report)
            .dns
            .into_iter()
            .filter(|d| core_dns::is_node(d))
            .collect();
        let Some(first) = dns.first().cloned() else {
            return dns;
        };
        let target = dns
            .iter()
            .find(|d| !d.to_uppercase().starts_with("DC=@,"))
            .cloned()
            .unwrap_or(first);
        if let (Ok(zone), Some((name, _))) = (parent_dn(&target), core_dns::node_parts(&target)) {
            self.to_choose = Some((zone, name));
        }
        self.written_values = values_added(report);
        dns
    }

    /// The nodes touched by a write, as read again: they are held for the present state
    /// (`dns_views::correct`, ADR 0009), and the trees of their zones are built again.
    pub fn reread(&mut self, read: Vec<(String, Option<Node>)>) {
        let now = SystemTime::now();
        let written: Vec<Written> = read
            .into_iter()
            .map(|(dn, node)| Written {
                dn,
                node,
                read_at: now,
            })
            .collect();
        for w in &written {
            self.written.insert(key(&w.dn), w.clone());
        }
        for zone in self.zones.clone() {
            let zone_key = key(&zone.dn);
            let in_zone: Vec<Written> = written
                .iter()
                .filter(|w| parent_dn(&w.dn).is_ok_and(|p| key(&p) == zone_key))
                .cloned()
                .collect();
            let replaced = self
                .nodes
                .get(&zone.dn)
                .filter(|_| !in_zone.is_empty())
                .map(|nodes| dv::replace(nodes, &in_zone));
            if let Some(nodes) = replaced {
                self.nodes.insert(zone.dn.clone(), nodes);
                self.branches.remove(&zone.dn);
                self.branch(&zone); // the tree builds again, expanded up to the name written
            }
        }
    }

    /// A name to choose once the tree is built (a trial; a write sets it by itself).
    pub fn choose(&mut self, zone_dn: &str, relative: &str) {
        self.to_choose = Some((zone_dn.to_owned(), relative.to_owned()));
    }

    /// The name to choose, once: the key of the DN of its zone and the labels to unfold
    /// ([`choice_path`]).
    pub fn take_choice(&mut self) -> Option<(String, Vec<String>)> {
        let (zone_dn, relative) = self.to_choose.take()?;
        Some((key(&zone_dn), choice_path(&relative)))
    }

    /// The place of the line written among those shown, to choose it: F2 and Delete apply
    /// to it at once.
    pub fn written_line(&self, lines: &[RecordLine]) -> Option<usize> {
        lines
            .iter()
            .position(|l| self.written_values.contains(&l.value))
    }
}

#[cfg(test)]
mod tests {
    use annuaire_codecs::dns_property::ZoneSettings;
    use annuaire_codecs::dns_record::{Record, RecordData};
    use annuaire_core::changes::{Applied, Change, Changeset, Issue};
    use annuaire_core::dns::Partition;

    use super::*;

    const ZONE_DN: &str = "DC=lab.test,CN=MicrosoftDNS,DC=DomainDnsZones,DC=lab,DC=test";

    fn zone() -> Zone {
        Zone {
            name: "lab.test".into(),
            dn: ZONE_DN.into(),
            partition: Partition::Domain,
            settings: ZoneSettings::default(),
            modified: None,
        }
    }

    fn a(address: &str) -> Vec<u8> {
        Record::new(dns_record::A, RecordData::Address(address.parse().unwrap()))
            .encode()
            .unwrap()
    }

    fn report(operation: Operation) -> Report {
        Report {
            id: String::new(),
            timestamp: String::new(),
            domain: String::new(),
            dc: String::new(),
            user: String::new(),
            changeset: Changeset::default(),
            applied: vec![Applied {
                operation,
                after: None,
                before: None,
            }],
            issue: Issue::Applied,
            error: None,
            rollback: None,
            origins: Vec::new(),
            rollback_applied: Vec::new(),
            rollback_error: None,
            doubtful: None,
            doubtful_rollback: None,
            resumes: None,
            resumed_by: None,
            series: None,
        }
    }

    #[test]
    fn values_added_leave_the_soa_out() {
        let a = a("192.0.2.1");
        let soa = Record::new(
            dns_record::SOA,
            RecordData::Soa {
                serial: 2,
                refresh: 1,
                retry: 1,
                expire: 1,
                minimum: 1,
                primary_server: "a".into(),
                responsible: "b".into(),
            },
        )
        .encode()
        .unwrap();
        let op = Operation::Modify {
            dn: "DC=@,DC=z,CN=MicrosoftDNS,DC=x".into(),
            changes: vec![Change::new("dnsRecord", vec![], vec![soa, a.clone()]).unwrap()],
            read: None,
        };
        assert_eq!(values_added(&report(op)), HashSet::from([a]));
    }

    fn line(modifiable: bool) -> RecordLine {
        let mut line = dv::record_line(&Record::decode(&a("192.0.2.1")).unwrap(), &a("192.0.2.1"));
        line.modifiable = modifiable;
        line
    }

    #[test]
    fn gestures_follow_the_profile_the_name_and_the_record() {
        let nothing = actions(Situation::default());
        assert!(!nothing.add && !nothing.modify && !nothing.delete && !nothing.undo);
        assert_eq!(
            nothing.notice.as_deref(),
            Some("No domain open to write to.")
        );
        let read_only = actions(Situation {
            context: true,
            read_only: true,
            name_chosen: true,
            ..Situation::default()
        });
        assert!(!read_only.add && !read_only.undo);
        assert_eq!(
            read_only.notice.as_deref(),
            Some("Read-only profile: no change possible.")
        );
        let writable = Situation {
            context: true,
            name_chosen: true,
            ..Situation::default()
        };
        let free = actions(writable);
        assert!(free.add && free.undo && !free.modify && !free.delete);
        assert_eq!(free.notice, None);
        let (yes, no) = (line(true), line(false));
        let chosen = actions(Situation {
            line: Some(&yes),
            ..writable
        });
        assert!(chosen.modify && chosen.delete);
        let fixed = actions(Situation {
            line: Some(&no),
            ..writable
        });
        assert!(!fixed.modify && fixed.add);
        assert!(fixed.notice.unwrap().contains("type A"));
        let unreadable = actions(Situation {
            unreadable: true,
            line: Some(&yes),
            ..writable
        });
        // The record of an unreadable name is not offered to the addition.
        assert!(!unreadable.add);
        assert!(unreadable.notice.unwrap().starts_with("Name unreadable"));
        // No name chosen (the root hints): nothing to add.
        assert!(
            !actions(Situation {
                name_chosen: false,
                ..writable
            })
            .add
        );
    }

    #[test]
    fn the_path_to_a_name_goes_from_the_zone_down() {
        assert!(choice_path("@").is_empty());
        assert_eq!(choice_path("_LDAP._tcp.dc"), ["dc", "_tcp", "_ldap"]);
        assert_eq!(choice_path("poste"), ["poste"]);
        let requests = deletion(zone(), "poste".into(), &line(true));
        assert!(matches!(
            requests.as_slice(),
            [Request::Delete { name, .. }] if name == "poste"
        ));
    }

    #[test]
    fn a_zone_read_gives_its_tree_once() {
        let mut state = DnsState::default();
        state.set_zones(vec![zone()]);
        let zone = zone();
        assert!(!state.loaded(&zone));
        assert!(state.built(&zone).is_none());
        assert!(state.zone_named("LAB.TEST").is_some());
        assert!(state.zone_named("autre").is_none());
        state.zone_read(&zone, &[], SystemTime::UNIX_EPOCH);
        assert!(state.loaded(&zone));
        let branch = state.branch(&zone);
        assert!(branch.is_root());
        assert!(Rc::ptr_eq(&branch, &state.branch(&zone)));
        assert!(state.built(&zone).is_some());

        let view = state.name_view(&zone, &branch);
        assert_eq!(view.title, "lab.test");
        assert_eq!(view.subtitle, "root of the zone (@)");
        assert!(view.settings.is_some());
        assert!(view.lines.is_empty());
        assert_eq!(view.empty.as_ref().unwrap().2, dv::NAME_ICON);
        assert!(!view.freshness.is_empty());

        // Showing the tombstones builds the trees again; « Refresh » forgets the readings.
        state.set_tombstones(true);
        assert!(state.tombstones());
        assert!(state.built(&zone).is_none());
        assert!(state.loaded(&zone));
        state.forget();
        assert!(!state.loaded(&zone));
        assert!(state.first_names(&zone, &[]).is_empty());
    }

    #[test]
    fn a_write_names_what_to_read_again_and_what_to_choose() {
        let mut state = DnsState::default();
        state.set_zones(vec![zone()]);
        let value = a("192.0.2.7");
        let node = format!("DC=poste,{ZONE_DN}");
        let op = Operation::Add {
            dn: node.clone(),
            attributes: vec![("dnsRecord".into(), vec![value.clone()])],
        };
        let dns = state.after_write(&report(op));
        assert_eq!(dns, [node]);
        let (zone_key, path) = state.take_choice().unwrap();
        assert_eq!(zone_key, key(ZONE_DN));
        assert_eq!(path, ["poste"]);
        // Once only.
        assert!(state.take_choice().is_none());
        let mut shown = line(true);
        assert_eq!(state.written_line(std::slice::from_ref(&shown)), None);
        shown.value = value;
        assert_eq!(state.written_line(&[line(true), shown]), Some(1));

        // A write that touches no DNS node: nothing to read, nothing to choose.
        let other = Operation::Modify {
            dn: "CN=x,DC=lab,DC=test".into(),
            changes: vec![Change::new("description", vec![], vec![b"d".to_vec()]).unwrap()],
            read: None,
        };
        assert!(state.after_write(&report(other)).is_empty());
        assert!(state.take_choice().is_none());

        state.choose(ZONE_DN, "@");
        assert_eq!(state.take_choice().unwrap().1, Vec::<String>::new());
    }

    #[test]
    fn nodes_read_again_build_the_tree_of_their_zone_again() {
        let mut state = DnsState::default();
        state.set_zones(vec![zone()]);
        let zone = zone();
        state.zone_read(&zone, &[], SystemTime::UNIX_EPOCH);
        let before = state.branch(&zone);
        // A node of another zone, or of a zone not read: nothing moves.
        state.reread(vec![("DC=x,DC=autre,CN=MicrosoftDNS,DC=y".into(), None)]);
        assert!(Rc::ptr_eq(&before, &state.branch(&zone)));
        // A node of the zone, gone: its tree is built again.
        state.reread(vec![(format!("DC=poste,{ZONE_DN}"), None)]);
        assert!(!Rc::ptr_eq(&before, &state.branch(&zone)));
    }
}
