// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Texts of the resultant policy (J5.7, `annuaire.vue.gpo`, the part of the « Policy » tab
//! of the sheet): rows by priority, then filtered, then ignored links; summary, location,
//! loopback. The rest of `vue.gpo` comes with the window of the group policies (R4.8).
//!
//! And what the tab decides without a widget ([`PolicyTab`]): which account is shown, whether
//! it is up to date, which reading is the current one, and what each blocking step ([`read`],
//! [`read_mode`], [`read_loopback`], run by the interface outside its main thread) leads to
//! on the screen.

use annuaire_core::connection::{Connection, Failure};
use annuaire_core::dn;
use annuaire_core::gpo::{
    self, Container, Loopback, LoopbackData, LoopbackError, LoopbackMode, Part, Reason, Remark,
    ResultantPolicy, RsopData,
};

use crate::errors;
use crate::i18n::{fill, tr, tr_ctx, tr_n};

pub fn part_label(part: Part) -> String {
    match part {
        Part::Computer => tr("Computer Configuration"),
        Part::User => tr("User Configuration"),
    }
}

pub fn reason_label(reason: Reason) -> String {
    match reason {
        Reason::Applied => tr("Applied"),
        Reason::LinkDisabled => tr("Link disabled"),
        Reason::InheritanceBlocked => tr("Inheritance blocked"),
        Reason::NotFound => tr("GPO not found or unreadable"),
        Reason::OtherDomain => tr("GPO from another domain, not evaluated"),
        Reason::Security => tr("Denied (security filtering)"),
        Reason::Disabled => tr("Disabled (GPO part)"),
        Reason::Empty => tr("Not applied (empty)"),
    }
}

pub fn loopback_label(mode: Loopback) -> String {
    match mode {
        Loopback::None => tr("no loopback processing"),
        Loopback::Merge => tr("loopback processing, merge mode"),
        Loopback::Replace => tr("loopback processing, replace mode"),
    }
}

/// `str.capitalize`: the first letter in upper case, the rest in lower case.
pub fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first
            .to_uppercase()
            .chain(chars.flat_map(char::to_lowercase))
            .collect()
    })
}

pub fn remark_text(remark: &Remark) -> String {
    match remark {
        Remark::SitesLinked => tr(
            "Some GPOs are linked to sites: they are not evaluated (the computer's site is not known here).",
        ),
        Remark::WmiNotEvaluated => {
            tr("WMI filters not evaluated: a GPO that has one may not apply.")
        }
        Remark::Loopback {
            mode,
            gpo,
            computer,
        } => fill(
            &tr("{mode}: setting of the GPO “{gpo}”, applied to {ordinateur}."),
            &[
                ("mode", &capitalize(&loopback_label(*mode))),
                ("gpo", gpo),
                ("ordinateur", computer),
            ],
        ),
    }
}

/// A row of the « Policy » tab (`LigneStrategie`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyLine {
    /// Priority, or `–` for a GPO not applied.
    pub priority: Option<usize>,
    pub name: String,
    pub link: String,
    pub state: String,
    pub remark: String,
    pub alert: bool,
}

fn place(container: &Container, dns_name: &str) -> String {
    if container.class == "domainDNS" {
        dns_name.to_owned()
    } else {
        container.name.clone()
    }
}

/// Applied by priority, then filtered, then ignored links (`lignes_strategie`).
pub fn lines(policy: &ResultantPolicy, dns_name: &str) -> Vec<PolicyLine> {
    let mut out = Vec::new();
    for line in &policy.applied {
        let mut remark = Vec::new();
        if line.link.enforced() {
            remark.push(tr("enforced link"));
        }
        if line.wmi_not_evaluated {
            remark.push(fill(
                &tr("WMI filter “{nom}” not evaluated"),
                &[("nom", &line.wmi_name)],
            ));
        }
        out.push(PolicyLine {
            priority: Some(line.priority),
            name: line.name(),
            link: place(&line.container, dns_name),
            state: reason_label(line.reason),
            remark: remark.join(", "),
            alert: line.wmi_not_evaluated,
        });
    }
    for line in policy.discarded.iter().chain(policy.ignored.iter()) {
        out.push(PolicyLine {
            priority: None,
            name: line.name(),
            link: place(&line.container, dns_name),
            state: reason_label(line.reason),
            remark: if line.link.enforced() {
                tr("enforced link")
            } else {
                String::new()
            },
            alert: line.reason == Reason::NotFound,
        });
    }
    out
}

/// The path of the account, from the root of the domain to its container
/// (`lab.test/Labo/Paris`) (`emplacement`).
pub fn location(policy: &ResultantPolicy, dns_name: &str) -> String {
    let mut pieces = vec![dns_name.to_owned()];
    pieces.extend(
        dn::split(&policy.location)
            .unwrap_or_default()
            .iter()
            .rev()
            .filter(|c| !c.attribute.eq_ignore_ascii_case("dc"))
            .map(|c| c.value.clone()),
    );
    pieces.join("/")
}

/// `resume_strategie`.
pub fn summary(policy: &ResultantPolicy, dns_name: &str) -> String {
    let n = policy.applied.len();
    let part = part_label(policy.part).to_lowercase();
    let text = if n > 0 {
        fill(
            &tr_n(
                "{n} GPO applied to the {partie}.",
                "{n} GPOs applied to the {partie}.",
                n as u64,
            ),
            &[("n", &n.to_string()), ("partie", &part)],
        )
    } else {
        fill(&tr("No GPO applied to the {partie}."), &[("partie", &part)])
    };
    format!(
        "{text} {}",
        fill(
            &tr("Location: {lieu}."),
            &[("lieu", &location(policy, dns_name))]
        )
    )
}

/// The loopback mode of a computer and the GPO that sets it (`texte_boucle`).
pub fn loopback_text(mode: &LoopbackMode) -> String {
    match &mode.gpo {
        None => tr("No loopback processing (no applied GPO configures it)."),
        Some(gpo) => fill(
            &tr("{mode} (set by “{gpo}”)."),
            &[
                ("mode", &capitalize(&loopback_label(mode.mode))),
                ("gpo", &gpo.name),
            ],
        ),
    }
}

/// Why the loopback could not be read; `domain` names the domain in the messages of a
/// failure.
pub fn loopback_message(error: &LoopbackError, domain: &str) -> String {
    match error {
        LoopbackError::Failure(f) => errors::failure_problem(f, domain).message,
        LoopbackError::Sysvol(message) => message.clone(),
        LoopbackError::ComputerNotFound(name) => {
            fill(&tr("Computer “{nom}” not found."), &[("nom", name)])
        }
    }
}

/// The loopback row while the `Registry.pol` of the GPOs of a computer are read.
pub fn reading_mode_text() -> String {
    tr("Reading Registry.pol…")
}

/// Accessible label of the icon of a row that alerts.
pub fn alert_label() -> String {
    tr("Alert")
}

// --- The « Policy » tab ---------------------------------------------------------------------------

/// A row of the tab: a remark, a GPO applied or a GPO that is not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRow {
    pub title: String,
    pub subtitle: String,
    /// The row carries the warning icon ([`alert_label`]).
    pub alert: bool,
}

/// What the tab shows of a resultant policy (`_afficher`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyView {
    pub title: String,
    pub summary: String,
    /// What was not evaluated; the list is hidden when empty.
    pub remarks: Vec<PolicyRow>,
    /// By priority; a single row « None » when no GPO applies.
    pub applied: Vec<PolicyRow>,
    /// Filtered GPOs, then ignored links.
    pub denied: Vec<PolicyRow>,
    pub denied_visible: bool,
}

pub fn policy_view(policy: &ResultantPolicy, dns_name: &str) -> PolicyView {
    let mut view = PolicyView {
        title: fill(
            &tr("Resultant policy: {partie}"),
            &[("partie", &part_label(policy.part).to_lowercase())],
        ),
        summary: summary(policy, dns_name),
        remarks: policy
            .remarks
            .iter()
            .map(|remark| PolicyRow {
                title: tr("Not evaluated"),
                subtitle: remark_text(remark),
                alert: true,
            })
            .collect(),
        applied: Vec::new(),
        denied: Vec::new(),
        denied_visible: !policy.discarded.is_empty() || !policy.ignored.is_empty(),
    };
    for line in lines(policy, dns_name) {
        let mut details = vec![
            fill(&tr("linked to {lieu}"), &[("lieu", &line.link)]),
            line.state.clone(),
        ];
        if !line.remark.is_empty() {
            details.push(line.remark.clone());
        }
        let subtitle = details.join(&tr("; "));
        match line.priority {
            Some(priority) => view.applied.push(PolicyRow {
                title: fill(
                    &tr("{n}. {nom}"),
                    &[("n", &priority.to_string()), ("nom", &line.name)],
                ),
                subtitle,
                alert: line.alert,
            }),
            None => view.denied.push(PolicyRow {
                title: line.name,
                subtitle,
                alert: line.alert,
            }),
        }
    }
    if policy.applied.is_empty() {
        view.applied.push(PolicyRow {
            title: tr_none(),
            subtitle: tr("No GPO applies."),
            alert: false,
        });
    }
    view
}

/// « None » of the empty list of the applied GPOs (feminine in French: « Aucune »).
fn tr_none() -> String {
    tr_ctx("feminine", "None")
}

/// Blocking: what the policy of the account `dn_text` is computed from, read on the write
/// connection.
pub fn read(connection: &Connection, dn_text: &str) -> Result<RsopData, Failure> {
    gpo::read_rsop(connection, dn_text)
}

/// Blocking: the loopback mode of a computer, read in the `Registry.pol` of the GPOs applied
/// to it.
pub fn read_mode(
    connection: &Connection,
    computer: &RsopData,
) -> Result<LoopbackMode, LoopbackError> {
    gpo::mode_of(connection, computer)
}

/// Blocking: the user `dn_text` on the computer named, with the mode of that computer.
pub fn read_loopback(
    connection: &Connection,
    dn_text: &str,
    computer: &str,
) -> Result<LoopbackData, LoopbackError> {
    gpo::read_loopback(connection, dn_text, computer)
}

/// The error page of the tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageFailure {
    pub title: String,
    pub detail: String,
}

/// The policy of an account, just read.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub view: PolicyView,
    /// A user: the entry of a computer is offered, to compute again with its loopback mode.
    pub computer_entry: bool,
    /// The loopback row.
    pub loopback: String,
    /// A computer: its mode remains to be read ([`read_mode`], then
    /// [`PolicyTab::mode_read`] with the same generation).
    pub read_mode: Option<RsopData>,
}

/// What follows [`read`].
#[derive(Debug, Clone)]
pub enum LoadOutcome {
    Shown(Box<Loaded>),
    Failed(PageFailure),
}

/// What the validation of the entry of a computer asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopbackRequest {
    /// Nothing typed: back to the own list of the user, to load again
    /// ([`PolicyTab::load`]).
    Reload { dn: String },
    /// [`read_loopback`] of `dn` on `computer`, then [`PolicyTab::loopback_read`];
    /// `loopback` is the loopback row meanwhile.
    Compute {
        generation: u64,
        dn: String,
        computer: String,
        loopback: String,
    },
}

/// What follows [`read_loopback`]: the loopback row, and the policy if it was computed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackOutcome {
    pub view: Option<PolicyView>,
    pub loopback: String,
}

/// State of the « Policy » tab: the account shown, whether what is shown is up to date for
/// it, and the generation that tells a reading overtaken by a later one.
#[derive(Debug, Clone, Default)]
pub struct PolicyTab {
    dn: String,
    up_to_date: bool,
    generation: u64,
}

impl PolicyTab {
    /// The account changed in the directory: the next [`PolicyTab::load`] reads again.
    pub fn invalidate(&mut self) {
        self.up_to_date = false;
    }

    /// The account asked last.
    pub fn dn(&self) -> &str {
        &self.dn
    }

    /// The tab is shown for `dn_text`. None: it is already up to date for it. Else a reading
    /// starts: the generation to give back to [`PolicyTab::loaded`] with what [`read`]
    /// returned (`charger`).
    pub fn load(&mut self, dn_text: &str) -> Option<u64> {
        if self.up_to_date && self.dn == dn_text {
            return None;
        }
        dn_text.clone_into(&mut self.dn);
        self.up_to_date = true;
        self.generation += 1;
        Some(self.generation)
    }

    /// No write connection: nothing can be read.
    pub fn no_domain() -> PageFailure {
        PageFailure {
            title: tr("No domain open"),
            detail: String::new(),
        }
    }

    /// The end of the reading started at `generation`; None if it was overtaken.
    pub fn loaded(
        &mut self,
        generation: u64,
        read: Result<RsopData, Failure>,
        domain: &str,
    ) -> Option<LoadOutcome> {
        if generation != self.generation {
            return None;
        }
        Some(match read {
            Ok(data) => {
                let policy = data.compute(None);
                let view = policy_view(&policy, &data.directory.dns_name);
                let computer = data.part() == Part::Computer;
                LoadOutcome::Shown(Box::new(Loaded {
                    view,
                    computer_entry: !computer,
                    loopback: if computer {
                        reading_mode_text()
                    } else {
                        tr(
                            "Without a computer: the user's own list. Enter a computer to take its loopback processing into account.",
                        )
                    },
                    read_mode: computer.then_some(data),
                }))
            }
            Err(failure) => {
                self.up_to_date = false;
                let problem = errors::failure_problem(&failure, domain);
                LoadOutcome::Failed(PageFailure {
                    title: problem.message,
                    detail: problem.detail,
                })
            }
        })
    }

    /// The reading started at `generation` did not end (its thread failed): the next
    /// [`PolicyTab::load`] reads again, unless a later reading took over.
    pub fn abandoned(&mut self, generation: u64) {
        if generation == self.generation {
            self.up_to_date = false;
        }
    }

    /// The loopback row once the mode of the computer is read; None if the reading was
    /// overtaken.
    pub fn mode_read(
        &self,
        generation: u64,
        read: Result<LoopbackMode, LoopbackError>,
        domain: &str,
    ) -> Option<String> {
        if generation != self.generation {
            return None;
        }
        Some(match read {
            Ok(mode) => loopback_text(&mode),
            Err(error) => loopback_message(&error, domain),
        })
    }

    /// The entry of a computer is validated with `typed` (`loopback`).
    pub fn loopback(&mut self, typed: &str) -> LoopbackRequest {
        let name = typed.trim().to_owned();
        let dn = self.dn.clone();
        if name.is_empty() {
            self.up_to_date = false;
            return LoopbackRequest::Reload { dn };
        }
        self.generation += 1;
        LoopbackRequest::Compute {
            generation: self.generation,
            dn,
            loopback: fill(&tr("Computing on {nom}…"), &[("nom", &name)]),
            computer: name,
        }
    }

    /// The end of the computation started at `generation`; None if it was overtaken.
    pub fn loopback_read(
        &self,
        generation: u64,
        read: Result<LoopbackData, LoopbackError>,
        domain: &str,
    ) -> Option<LoopbackOutcome> {
        if generation != self.generation {
            return None;
        }
        Some(match read {
            Ok(data) => LoopbackOutcome {
                view: Some(policy_view(&data.compute(), &data.user.directory.dns_name)),
                loopback: fill(
                    &tr("On {ordinateur}: {mode}"),
                    &[
                        ("ordinateur", &data.computer.account),
                        ("mode", &loopback_text(&data.mode)),
                    ],
                ),
            },
            Err(error) => LoopbackOutcome {
                view: None,
                loopback: loopback_message(&error, domain),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use annuaire_codecs::gplink::{ENFORCED, GpLink, Link};
    use annuaire_core::error::LdapError;
    use annuaire_core::gpo::{Gpo, GpoDirectory, RsopLine};

    use super::*;

    const A: &str = "{A0000000-0000-0000-0000-000000000000}";
    const B: &str = "{B0000000-0000-0000-0000-000000000000}";
    const C: &str = "{C0000000-0000-0000-0000-000000000000}";
    const D: &str = "{D0000000-0000-0000-0000-000000000000}";

    fn gpo(guid: &str, name: &str) -> Gpo {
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

    fn container(dn_text: &str) -> Container {
        Container {
            dn: dn_text.into(),
            name: gpo::name_from_dn(dn_text),
            class: if dn_text.starts_with("DC=") {
                "domainDNS".into()
            } else {
                "organizationalUnit".into()
            },
            gplink: GpLink::default(),
            gpoptions: 0,
        }
    }

    /// A link to the GPO `guid` on `place`; `name` None: the GPO was not found.
    fn line(
        guid: &str,
        name: Option<&str>,
        place: &str,
        options: u64,
        reason: Reason,
        priority: usize,
    ) -> RsopLine {
        RsopLine {
            link: Link::new(
                format!("cn={guid},cn=policies,cn=system,DC=lab,DC=test"),
                options,
            ),
            container: container(place),
            gpo: name.map(|n| gpo(guid, n)),
            reason,
            priority,
            wmi_not_evaluated: false,
            wmi_name: String::new(),
        }
    }

    fn policy() -> ResultantPolicy {
        ResultantPolicy {
            part: Part::User,
            account: "CN=u,OU=Paris,OU=Labo,DC=lab,DC=test".into(),
            location: "OU=Paris,OU=Labo,DC=lab,DC=test".into(),
            applied: vec![
                RsopLine {
                    wmi_not_evaluated: true,
                    wmi_name: "Portables".into(),
                    ..line(
                        A,
                        Some("Alpha"),
                        "DC=lab,DC=test",
                        ENFORCED,
                        Reason::Applied,
                        1,
                    )
                },
                line(
                    B,
                    Some("Beta"),
                    "OU=Paris,OU=Labo,DC=lab,DC=test",
                    0,
                    Reason::Applied,
                    2,
                ),
            ],
            discarded: vec![line(
                C,
                None,
                "OU=Labo,DC=lab,DC=test",
                0,
                Reason::NotFound,
                0,
            )],
            ignored: vec![line(
                D,
                Some("Delta"),
                "DC=lab,DC=test",
                ENFORCED,
                Reason::LinkDisabled,
                0,
            )],
            remarks: vec![Remark::WmiNotEvaluated],
        }
    }

    fn row(title: &str, subtitle: &str, alert: bool) -> PolicyRow {
        PolicyRow {
            title: title.into(),
            subtitle: subtitle.into(),
            alert,
        }
    }

    /// What was read of an account of the classes given, in a domain without a GPO.
    fn data(account: &str, classes: &[&str]) -> RsopData {
        RsopData {
            account: account.into(),
            classes: classes.iter().map(|&c| c.to_owned()).collect(),
            sid: None,
            groups: Vec::new(),
            path: vec![container("DC=lab,DC=test")],
            directory: GpoDirectory {
                domain: "DC=lab,DC=test".into(),
                dns_name: "lab.test".into(),
                gpos: HashMap::new(),
                containers: vec![container("DC=lab,DC=test")],
                linked_sites: Vec::new(),
                wmi_filters: HashMap::new(),
                dcs: Vec::new(),
                dc: "dc1.lab.test".into(),
                names: HashMap::new(),
            },
        }
    }

    fn down() -> Failure {
        Failure::Ldap {
            dc: "dc1.lab.test".into(),
            error: LdapError::server_down(""),
        }
    }

    const USER: &str = "CN=u,DC=lab,DC=test";
    const COMPUTER: &str = "CN=PC1,DC=lab,DC=test";

    #[test]
    fn rows_of_a_policy() {
        assert_eq!(
            policy_view(&policy(), "lab.test"),
            PolicyView {
                title: "Resultant policy: user configuration".into(),
                summary: "2 GPOs applied to the user configuration. Location: lab.test/Labo/Paris."
                    .into(),
                remarks: vec![row(
                    "Not evaluated",
                    "WMI filters not evaluated: a GPO that has one may not apply.",
                    true
                )],
                applied: vec![
                    row(
                        "1. Alpha",
                        "linked to lab.test; Applied; enforced link, WMI filter “Portables” not evaluated",
                        true
                    ),
                    row("2. Beta", "linked to Paris; Applied", false),
                ],
                denied: vec![
                    // Not found: named by the GUID of its link.
                    row(C, "linked to Labo; GPO not found or unreadable", true),
                    row(
                        "Delta",
                        "linked to lab.test; Link disabled; enforced link",
                        false
                    ),
                ],
                denied_visible: true,
            }
        );
    }

    #[test]
    fn rows_when_no_gpo_applies() {
        let none = ResultantPolicy {
            part: Part::Computer,
            account: COMPUTER.into(),
            location: "DC=lab,DC=test".into(),
            applied: Vec::new(),
            discarded: Vec::new(),
            ignored: Vec::new(),
            remarks: Vec::new(),
        };
        assert_eq!(
            policy_view(&none, "lab.test"),
            PolicyView {
                title: "Resultant policy: computer configuration".into(),
                summary: "No GPO applied to the computer configuration. Location: lab.test.".into(),
                remarks: Vec::new(),
                applied: vec![row("None", "No GPO applies.", false)],
                denied: Vec::new(),
                denied_visible: false,
            }
        );
        // Ignored links alone show the second group.
        let ignored = ResultantPolicy {
            ignored: policy().ignored,
            ..none
        };
        let view = policy_view(&ignored, "lab.test");
        assert!(view.denied_visible);
        assert_eq!(view.denied.len(), 1);
        assert_eq!(view.applied, [row("None", "No GPO applies.", false)]);
    }

    #[test]
    fn tab_reads_once_per_account() {
        let mut tab = PolicyTab::default();
        assert_eq!(tab.dn(), "");
        assert_eq!(tab.load(USER), Some(1));
        assert_eq!(tab.dn(), USER);
        // Shown again for the same account: nothing to read.
        assert_eq!(tab.load(USER), None);
        tab.invalidate();
        assert_eq!(tab.load(USER), Some(2));
        // Another account while the reading runs: the first answer is dropped.
        assert_eq!(tab.load(COMPUTER), Some(3));
        assert!(
            tab.loaded(2, Ok(data(USER, &["top", "user"])), "lab.test")
                .is_none()
        );
        assert_eq!(tab.dn(), COMPUTER);
        // A failure: the error page, and the next showing reads again.
        let Some(LoadOutcome::Failed(failure)) = tab.loaded(3, Err(down()), "lab.test") else {
            panic!("failure expected");
        };
        assert_eq!(
            failure.title,
            "The domain controller is not responding (dc1.lab.test)."
        );
        assert_eq!(tab.load(COMPUTER), Some(4));
        // The thread of an overtaken reading failed: nothing changes.
        tab.abandoned(3);
        assert_eq!(tab.load(COMPUTER), None);
        // The one of the current reading: read again.
        tab.abandoned(4);
        assert_eq!(tab.load(COMPUTER), Some(5));
        assert_eq!(
            PolicyTab::no_domain(),
            PageFailure {
                title: "No domain open".into(),
                detail: String::new(),
            }
        );
    }

    #[test]
    fn a_user_is_offered_the_entry_of_a_computer() {
        let mut tab = PolicyTab::default();
        let generation = tab.load(USER).unwrap();
        let Some(LoadOutcome::Shown(loaded)) = tab.loaded(
            generation,
            Ok(data(USER, &["top", "person", "user"])),
            "lab.test",
        ) else {
            panic!("policy expected");
        };
        assert!(loaded.computer_entry);
        assert!(loaded.read_mode.is_none());
        assert_eq!(
            loaded.loopback,
            "Without a computer: the user's own list. Enter a computer to take its loopback processing into account."
        );
        assert_eq!(loaded.view.title, "Resultant policy: user configuration");
        assert_eq!(loaded.view.applied, [row("None", "No GPO applies.", false)]);
        // Still up to date after a success.
        assert_eq!(tab.load(USER), None);
    }

    #[test]
    fn the_mode_of_a_computer_is_read_after_its_policy() {
        let mut tab = PolicyTab::default();
        let generation = tab.load(COMPUTER).unwrap();
        let Some(LoadOutcome::Shown(loaded)) = tab.loaded(
            generation,
            Ok(data(COMPUTER, &["top", "user", "computer"])),
            "lab.test",
        ) else {
            panic!("policy expected");
        };
        assert!(!loaded.computer_entry);
        assert_eq!(loaded.loopback, "Reading Registry.pol…");
        assert_eq!(loaded.loopback, reading_mode_text());
        assert_eq!(loaded.read_mode.unwrap().account, COMPUTER);
        assert_eq!(
            loaded.view.title,
            "Resultant policy: computer configuration"
        );
        let none = LoopbackMode {
            mode: Loopback::None,
            gpo: None,
        };
        assert_eq!(
            tab.mode_read(generation, Ok(none.clone()), "lab.test")
                .unwrap(),
            "No loopback processing (no applied GPO configures it)."
        );
        let merge = LoopbackMode {
            mode: Loopback::Merge,
            gpo: Some(gpo(A, "Alpha")),
        };
        assert_eq!(
            tab.mode_read(generation, Ok(merge), "lab.test").unwrap(),
            "Loopback processing, merge mode (set by “Alpha”)."
        );
        assert_eq!(
            tab.mode_read(
                generation,
                Err(LoopbackError::Sysvol("share unreachable".into())),
                "lab.test"
            )
            .unwrap(),
            "share unreachable"
        );
        assert_eq!(
            tab.mode_read(generation, Err(LoopbackError::Failure(down())), "lab.test")
                .unwrap(),
            "The domain controller is not responding (dc1.lab.test)."
        );
        // Another account asked meanwhile: the mode read is not shown.
        tab.load(USER);
        assert_eq!(tab.mode_read(generation, Ok(none), "lab.test"), None);
    }

    #[test]
    fn a_user_on_a_computer() {
        let mut tab = PolicyTab::default();
        let first = tab.load(USER).unwrap();
        // Nothing typed: back to the own list, read again.
        assert_eq!(
            tab.loopback("  "),
            LoopbackRequest::Reload { dn: USER.into() }
        );
        let second = tab.load(USER).unwrap();
        assert_eq!(second, first + 1);
        let request = tab.loopback(" pc1 ");
        assert_eq!(
            request,
            LoopbackRequest::Compute {
                generation: second + 1,
                dn: USER.into(),
                computer: "pc1".into(),
                loopback: "Computing on pc1…".into(),
            }
        );
        // The reading it overtook is dropped; the tab stays up to date for the account.
        assert!(
            tab.loaded(second, Ok(data(USER, &["user"])), "lab.test")
                .is_none()
        );
        assert_eq!(tab.load(USER), None);
        let generation = second + 1;
        assert_eq!(
            tab.loopback_read(
                generation,
                Err(LoopbackError::ComputerNotFound("pc1".into())),
                "lab.test"
            ),
            Some(LoopbackOutcome {
                view: None,
                loopback: "Computer “pc1” not found.".into(),
            })
        );
        let read = LoopbackData {
            user: data(USER, &["user"]),
            computer: data(COMPUTER, &["user", "computer"]),
            mode: LoopbackMode {
                mode: Loopback::None,
                gpo: None,
            },
        };
        let outcome = tab
            .loopback_read(generation, Ok(read.clone()), "lab.test")
            .unwrap();
        assert_eq!(
            outcome.loopback,
            format!("On {COMPUTER}: No loopback processing (no applied GPO configures it).")
        );
        assert_eq!(
            outcome.view.unwrap().title,
            "Resultant policy: user configuration"
        );
        // A second computer typed before the answer: the first answer is dropped.
        tab.loopback("pc2");
        assert_eq!(tab.loopback_read(generation, Ok(read), "lab.test"), None);
    }

    #[test]
    fn capitalized_as_python() {
        assert_eq!(
            capitalize("loopback processing, MERGE mode"),
            "Loopback processing, merge mode"
        );
        assert_eq!(capitalize(""), "");
    }
}
