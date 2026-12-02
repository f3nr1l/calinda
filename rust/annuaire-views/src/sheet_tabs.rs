// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Account tabs of the sheet (J9.3, ADR 0024), without a toolkit: what was read at the
//! opening ([`Tabs`]), what the lists and summaries show from the draft ([`TabsView`]), and
//! each gesture as a change of the draft: logon hours (grid in local time, the directory
//! keeps UTC), delegation of ADUC, services, resource-based constrained delegation, service
//! principal names checked against the forest, protection against accidental deletion.
//!
//! Every change goes into the [`Draft`] of the sheet like the others: the delegation flags
//! as an input of `userAccountControl`, the lists and binary values as edits of the
//! attribute ([`AttributeEdit`]), the protection as `Draft::protect`. The steps that read
//! the directory are blocking ([`read_after_display`], [`read_sid`], [`find_spn_owners`],
//! [`ServicePicker::find`]): the interface runs them out of its main thread and gives the
//! result back to the model.

use std::collections::{HashMap, HashSet};

use annuaire_codecs::Sid;
use annuaire_codecs::logon_hours::{self, LogonHours};
use annuaire_codecs::uac::UserAccountControl;
use annuaire_core::account_tabs::{self as at, Delegation, ServiceAccount};
use annuaire_core::cache::Source;
use annuaire_core::changes::Values;
use annuaire_core::connection::{Connection, Failure};
use annuaire_core::membership::MembershipError;
use annuaire_core::source::{Record, name_from_dn};

use crate::codec_texts;
use crate::errors;
use crate::i18n::{fill, tr, tr_n};
use crate::sheet_views::{AttributeEdit, Draft};

/// What the tabs read at the opening of the sheet; what is wanted lives in the draft.
#[derive(Debug, Default)]
pub struct Tabs {
    pub hours: Values,
    pub services: Values,
    pub spns: Values,
    pub rbcd: Values,
    /// Names of the accounts of the RBCD descriptor (read after the display, or chosen).
    pub names: HashMap<Sid, String>,
    /// Read after the display; None until then, or unreadable.
    pub protected: Option<bool>,
    /// The bound account may write the RBCD descriptor (not on Samba 4.22, which applies the
    /// `systemOnly` of its schema).
    pub rbcd_writable: bool,
    /// Readings in flight (protection, SID of an account, SPN checked): the trials wait.
    pub pending: u32,
}

/// Offset of the local time zone now, in seconds ahead of UTC.
pub fn local_offset_seconds() -> i64 {
    let zone = jiff::tz::TimeZone::system();
    i64::from(zone.to_offset(jiff::Timestamp::now()).seconds())
}

/// « UTC−04:00 ».
pub fn offset_text(seconds: i64) -> String {
    let sign = if seconds < 0 { '−' } else { '+' };
    let minutes = seconds.abs() / 60;
    format!("UTC{sign}{:02}:{:02}", minutes / 60, minutes % 60)
}

/// Days in the order of the grid (Monday first), as indexes of the codec (0: Sunday).
pub const DAYS: [usize; 7] = [1, 2, 3, 4, 5, 6, 0];

pub fn day_name(day: usize) -> String {
    match day {
        0 => tr("Sunday"),
        1 => tr("Monday"),
        2 => tr("Tuesday"),
        3 => tr("Wednesday"),
        4 => tr("Thursday"),
        5 => tr("Friday"),
        _ => tr("Saturday"),
    }
}

/// What the « Logon hours » row says of the hours (`values`: the attribute).
pub fn hours_summary(values: &[Vec<u8>], offset_seconds: i64) -> String {
    match LogonHours::from_attribute(values) {
        Err(_) => tr("Unreadable value"),
        Ok(hours) if hours.all_allowed() => tr("Logon allowed at all hours"),
        Ok(hours) if hours.allowed() == 0 => tr("Logon never allowed"),
        Ok(hours) => fill(
            &tr_n(
                "Logon allowed {n} hour a week (local time, {offset})",
                "Logon allowed {n} hours a week (local time, {offset})",
                hours.allowed() as u64,
            ),
            &[
                ("n", &hours.allowed().to_string()),
                ("offset", &offset_text(offset_seconds)),
            ],
        ),
    }
}

/// The value of `logonHours` to want for `hours`: unchanged when the attribute is absent and
/// every hour stays allowed, otherwise the 21 bytes (all allowed: `0xFF` everywhere, as ADUC).
pub fn hours_value(origin: &[Vec<u8>], hours: &LogonHours) -> Values {
    if origin.is_empty() && hours.all_allowed() {
        Vec::new()
    } else {
        vec![hours.encode()]
    }
}

fn texts(values: &[Vec<u8>]) -> Vec<String> {
    values
        .iter()
        .map(|v| String::from_utf8_lossy(v).into_owned())
        .collect()
}

fn values_of(texts: &[String]) -> Values {
    texts.iter().map(|t| t.as_bytes().to_vec()).collect()
}

/// Hours allowed in local time, as a trial gives them: `DAYS:HOURS`, days 1 (Monday) to 7
/// (Sunday) and hours of the day, each `first-last` (the last hour excluded) or one number;
/// the rest of the week denied, as the grid would make it (`1-5:8-18`).
pub fn local_hours(spec: &str, offset_seconds: i64) -> Option<LogonHours> {
    let (days, hours) = spec.split_once(':')?;
    let range = |text: &str| -> Option<(usize, usize)> {
        match text.split_once('-') {
            Some((a, b)) => Some((a.trim().parse().ok()?, b.trim().parse().ok()?)),
            None => {
                let n: usize = text.trim().parse().ok()?;
                Some((n, n))
            }
        }
    };
    let ((first_day, last_day), (from, to)) = (range(days)?, range(hours)?);
    let offset = logon_hours::offset_hours(offset_seconds);
    let mut chosen = LogonHours::none();
    for iso in first_day..=last_day {
        let day = iso % 7;
        for hour in from..to.min(24) {
            chosen.set_local(day, hour, offset, true);
        }
    }
    Some(chosen)
}

// --- What the tabs show ------------------------------------------------------------------

/// The switch of the protection against accidental deletion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectionView {
    pub active: bool,
    pub sensitive: bool,
    /// Why the switch waits or cannot be used; empty when the protection is read.
    pub subtitle: String,
}

/// A row of a list of a tab; `key` names it for its removal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabRow {
    pub title: String,
    pub subtitle: String,
    pub key: String,
}

/// The lists and summaries of the tabs, from the draft (or the values read).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabsView {
    pub hours_summary: String,
    pub add_services_visible: bool,
    pub services: Vec<TabRow>,
    pub spns: Vec<TabRow>,
    /// The services and the SPNs have a « Remove » button each.
    pub removable: bool,
    pub rbcd: Vec<TabRow>,
    /// The RBCD list can be changed: « Add Accounts… » and a « Remove » button per row.
    pub rbcd_editable: bool,
    /// Why the RBCD list cannot be written, when the DC refuses it.
    pub rbcd_description: Option<String>,
}

/// Why a gesture of the tabs was not kept, with the text to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub message: String,
    /// The value wanted could not be built: the draft was not asked, and nothing of what is
    /// shown changes. Otherwise the draft refused the edit, and the lists are shown again.
    pub before_draft: bool,
}

/// What [`read_after_display`] read.
#[derive(Debug)]
pub struct TabsRead {
    pub protected: Result<Option<bool>, Failure>,
    pub names: HashMap<Sid, String>,
    pub writable: bool,
}

/// What is read after the display: the protection (DACL of the object), the names of the
/// accounts of the RBCD descriptor, whether the DC lets the account write it. Blocking.
pub fn read_after_display(source: &dyn Source, dn: &str, rbcd: &Values, account: bool) -> TabsRead {
    let reader = source.reader(dn);
    let protected = at::read_protection(&reader, dn);
    let sids: HashSet<Sid> = at::rbcd_sids(rbcd)
        .unwrap_or_default()
        .into_iter()
        .collect();
    let names = if sids.is_empty() {
        HashMap::new()
    } else {
        annuaire_core::security::name_sids(&reader, sids).unwrap_or_default()
    };
    let writable = account && at::rbcd_writable(&reader, dn).unwrap_or(false);
    TabsRead {
        protected,
        names: names.into_iter().map(|(sid, n)| (sid, n.name)).collect(),
        writable,
    }
}

/// The SID of the account `dn`, to allow it in the RBCD descriptor. Blocking.
pub fn read_sid(source: &dyn Source, dn: &str) -> Option<Sid> {
    match source.record(dn, &["objectSid"]) {
        Ok(Some(record)) => record
            .entry
            .values("objectSid")
            .first()
            .and_then(|v| Sid::decode(v).ok()),
        _ => None,
    }
}

/// What the sheet says of an account chosen for the RBCD that has no SID.
pub fn no_sid_message(name: &str) -> String {
    fill(
        &tr("“{nom}” has no security identifier: it cannot be allowed to delegate."),
        &[("nom", name)],
    )
}

/// The accounts of the forest, other than `dn`, that carry `spn`. Blocking.
pub fn find_spn_owners(source: &dyn Source, dn: &str, spn: &str) -> Result<Vec<String>, Failure> {
    at::spn_owners(&source.reader(dn), spn, dn)
}

/// What to do with the text typed in « Add a service principal name ».
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpnStep {
    /// Nothing typed.
    Nothing,
    /// Not the form of an SPN: the entry is marked with this text.
    Malformed(String),
    /// Already in the list: the entry is emptied, nothing changes.
    Present,
    /// To check against the forest ([`find_spn_owners`]), then [`spn_checked`].
    Check(String),
}

/// What the check of an SPN against the forest gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpnChecked {
    /// Another account has it: the entry is marked with this text.
    Refused(String),
    /// To add ([`Tabs::add_spn`]); `warning`: the forest could not be checked.
    Add { warning: Option<String> },
}

/// Reads the answer of [`find_spn_owners`] for `spn`.
pub fn spn_checked(owners: Option<Result<Vec<String>, Failure>>, spn: &str) -> SpnChecked {
    match owners {
        Some(Ok(owners)) if !owners.is_empty() => {
            let names: Vec<String> = owners.iter().map(|o| name_from_dn(o)).collect();
            SpnChecked::Refused(fill(
                &tr(
                    "“{spn}” is already used by {comptes}: two accounts with the same name break Kerberos for this service.",
                ),
                &[("spn", spn), ("comptes", &names.join(", "))],
            ))
        }
        Some(Ok(_)) => SpnChecked::Add { warning: None },
        _ => SpnChecked::Add {
            warning: Some(tr(
                "The global catalog could not be reached: the name is added without checking the forest.",
            )),
        },
    }
}

impl Tabs {
    /// The values of the object read (`show` of the sheet).
    pub fn show(&mut self, record: &Record) {
        let entry = &record.entry;
        self.hours = entry.values(at::LOGON_HOURS).to_vec();
        self.services = entry.values(at::DELEGATE_TO).to_vec();
        self.spns = entry.values(at::SPN).to_vec();
        self.rbcd = entry.values(at::RBCD).to_vec();
    }

    /// The values read of an attribute of the tabs.
    pub fn origin(&self, attribute: &str) -> Values {
        match attribute {
            at::LOGON_HOURS => self.hours.clone(),
            at::DELEGATE_TO => self.services.clone(),
            at::SPN => self.spns.clone(),
            _ => self.rbcd.clone(),
        }
    }

    /// The values wanted of an attribute of the tabs: the edit pending, else those read.
    pub fn current(&self, draft: &Draft, attribute: &str) -> Values {
        let origin = self.origin(attribute);
        draft
            .edit_of(attribute)
            .map_or(origin, |e| e.wanted.clone())
    }

    /// The choice of delegation the object read has.
    pub fn delegation(&self, uac: u32) -> Delegation {
        Delegation::of(uac, self.services.len())
    }

    /// The protection switch when the sheet is filled: the protection read before
    /// (« Discard ») is shown until it is read again.
    pub fn protection_shown(&self, read_only: bool) -> ProtectionView {
        ProtectionView {
            active: self.protected.unwrap_or(false),
            sensitive: self.protected.is_some() && !read_only,
            subtitle: if self.protected.is_some() {
                String::new()
            } else {
                tr("Reading…")
            },
        }
    }

    /// Keeps what [`read_after_display`] read; the protection switch that results, None if
    /// it does not change (`protected` unreadable keeps the switch as it is, with a text).
    pub fn apply_read(
        &mut self,
        draft: &Draft,
        read: TabsRead,
        domain: &str,
        read_only: bool,
    ) -> ProtectionRead {
        self.names.extend(read.names);
        self.rbcd_writable = read.writable;
        match read.protected {
            Ok(Some(protected)) => {
                self.protected = Some(protected);
                ProtectionRead::Known(ProtectionView {
                    active: draft.protect.unwrap_or(protected),
                    sensitive: !read_only,
                    subtitle: String::new(),
                })
            }
            Ok(None) => {
                ProtectionRead::Unknown(tr("The permissions of the object cannot be read."))
            }
            Err(failure) => {
                ProtectionRead::Unknown(errors::failure_problem(&failure, domain).message)
            }
        }
    }

    /// The lists and summaries; `constrained`: the choice « services » of the delegation
    /// is the one shown.
    pub fn view(
        &self,
        draft: &Draft,
        read_only: bool,
        constrained: bool,
        offset_seconds: i64,
    ) -> TabsView {
        let plain = |values: Values| -> Vec<TabRow> {
            texts(&values)
                .into_iter()
                .map(|s| TabRow {
                    title: s.clone(),
                    subtitle: String::new(),
                    key: s,
                })
                .collect()
        };
        let rbcd = match at::rbcd_sids(&self.current(draft, at::RBCD)) {
            Ok(sids) => sids
                .iter()
                .map(|sid| TabRow {
                    title: self
                        .names
                        .get(sid)
                        .cloned()
                        .unwrap_or_else(|| sid.to_string()),
                    subtitle: sid.to_string(),
                    key: sid.to_string(),
                })
                .collect(),
            Err(e) => vec![TabRow {
                title: tr("Unreadable value"),
                subtitle: e.to_string(),
                key: String::new(),
            }],
        };
        let writable = self.rbcd_writable;
        let refused = tr(
            "The domain controller declares this attribute system-only (Samba): it cannot be written over LDAP. On a Samba DC, use “samba-tool delegation add-principal”.",
        );
        TabsView {
            hours_summary: hours_summary(&self.current(draft, at::LOGON_HOURS), offset_seconds),
            add_services_visible: !read_only && constrained,
            services: plain(self.current(draft, at::DELEGATE_TO)),
            spns: plain(self.current(draft, at::SPN)),
            removable: !read_only,
            rbcd,
            rbcd_editable: !read_only && writable,
            rbcd_description: (!writable && !read_only).then_some(refused),
        }
    }

    /// Puts an edit of an account tab in the draft (back to the origin: removed).
    pub fn edit(
        &self,
        draft: &mut Draft,
        attribute: &str,
        single: bool,
        origin: Values,
        wanted: Values,
    ) -> Result<(), Refusal> {
        draft
            .edit(AttributeEdit {
                attribute: attribute.to_owned(),
                single,
                origin,
                wanted,
            })
            .map_err(|e| Refusal {
                message: e.message(),
                before_draft: false,
            })
    }

    /// « Remove » of a service or an SPN.
    pub fn remove_value(
        &self,
        draft: &mut Draft,
        attribute: &str,
        value: &str,
    ) -> Result<(), Refusal> {
        let origin = self.origin(attribute);
        let mut wanted = self.current(draft, attribute);
        wanted.retain(|v| v != value.as_bytes());
        self.edit(draft, attribute, false, origin, wanted)
    }

    fn set_rbcd(&self, draft: &mut Draft, sids: &[Sid]) -> Result<(), Refusal> {
        let origin = self.origin(at::RBCD);
        match at::rbcd_value(&origin, sids) {
            Ok(wanted) => self.edit(draft, at::RBCD, true, origin, wanted),
            Err(e) => Err(Refusal {
                message: codec_texts::codec_message(&e.to_string()),
                before_draft: true,
            }),
        }
    }

    /// « Remove » of an account of the RBCD (`sid`: its key); None if it is not a SID.
    pub fn remove_rbcd(&self, draft: &mut Draft, sid: &str) -> Option<Result<(), Refusal>> {
        let sid = sid.parse::<Sid>().ok()?;
        let mut sids = at::rbcd_sids(&self.current(draft, at::RBCD)).unwrap_or_default();
        sids.retain(|s| *s != sid);
        Some(self.set_rbcd(draft, &sids))
    }

    /// An account chosen for the RBCD, its SID read ([`read_sid`]).
    pub fn add_rbcd(&mut self, draft: &mut Draft, sid: Sid, name: &str) -> Result<(), Refusal> {
        self.names.insert(sid, name.to_owned());
        let mut sids = at::rbcd_sids(&self.current(draft, at::RBCD)).unwrap_or_default();
        if !sids.contains(&sid) {
            sids.push(sid);
        }
        self.set_rbcd(draft, &sids)
    }

    /// The hours chosen in the grid.
    pub fn set_hours(&self, draft: &mut Draft, hours: &LogonHours) -> Result<(), Refusal> {
        let origin = self.origin(at::LOGON_HOURS);
        let wanted = hours_value(&origin, hours);
        self.edit(draft, at::LOGON_HOURS, true, origin, wanted)
    }

    /// The hours the grid opens on: those wanted, every hour if they cannot be read.
    pub fn hours(&self, draft: &Draft) -> LogonHours {
        LogonHours::from_attribute(&self.current(draft, at::LOGON_HOURS)).unwrap_or_default()
    }

    /// The services ticked in « Add Services », those already there left out.
    pub fn add_services(&self, draft: &mut Draft, chosen: &[String]) -> Result<(), Refusal> {
        let origin = self.origin(at::DELEGATE_TO);
        let mut wanted = texts(&self.current(draft, at::DELEGATE_TO));
        for spn in chosen {
            if !wanted.iter().any(|w| w.eq_ignore_ascii_case(spn)) {
                wanted.push(spn.clone());
            }
        }
        self.edit(draft, at::DELEGATE_TO, false, origin, values_of(&wanted))
    }

    /// The choice of the « Delegation » tab: the flags of `userAccountControl` as an input,
    /// the list of services emptied when it no longer applies (as ADUC).
    pub fn choose_delegation(&self, draft: &mut Draft, choice: Delegation) -> Result<(), Refusal> {
        let present = draft
            .value("userAccountControl")
            .trim()
            .parse::<i64>()
            .unwrap_or(0);
        let flags = choice.uac((present & 0xFFFF_FFFF) as u32);
        let value = UserAccountControl(flags).encode();
        let _ = draft.input("userAccountControl", &value.to_string());
        let origin = self.origin(at::DELEGATE_TO);
        let current = self.current(draft, at::DELEGATE_TO);
        if !choice.keeps_services() && !current.is_empty() {
            self.edit(draft, at::DELEGATE_TO, false, origin, Vec::new())
        } else if choice.keeps_services() && current.is_empty() && !origin.is_empty() {
            self.edit(draft, at::DELEGATE_TO, false, origin.clone(), origin)
        } else {
            Ok(())
        }
    }

    /// The protection switch moved; false while the protection is not read (nothing kept).
    pub fn set_protection(&self, draft: &mut Draft, wanted: bool) -> bool {
        let Some(read) = self.protected else {
            return false;
        };
        draft.protect = (wanted != read).then_some(wanted);
        true
    }

    /// The SPN typed: its form, then whether it is already in the list.
    pub fn spn_step(&self, draft: &Draft, typed: &str) -> SpnStep {
        let text = typed.trim().to_owned();
        if text.is_empty() {
            return SpnStep::Nothing;
        }
        if at::check_spn(&text).is_err() {
            return SpnStep::Malformed(tr(
                "A service principal name has the form service/host, or service/host:port.",
            ));
        }
        let current = texts(&self.current(draft, at::SPN));
        if current.iter().any(|s| s.eq_ignore_ascii_case(&text)) {
            return SpnStep::Present;
        }
        SpnStep::Check(text)
    }

    /// The SPN checked ([`SpnChecked::Add`]) goes to the list.
    pub fn add_spn(&self, draft: &mut Draft, spn: &str) -> Result<(), Refusal> {
        let origin = self.origin(at::SPN);
        let mut wanted = texts(&self.current(draft, at::SPN));
        wanted.push(spn.to_owned());
        self.edit(draft, at::SPN, false, origin, values_of(&wanted))
    }

    /// A reading starts or ends.
    pub fn busy(&mut self, started: bool) {
        self.pending = if started {
            self.pending + 1
        } else {
            self.pending.saturating_sub(1)
        };
    }
}

/// The protection once [`read_after_display`] is back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectionRead {
    /// Read: the switch as it must be shown.
    Known(ProtectionView),
    /// Not read: the subtitle that says why; the switch stays as it is.
    Unknown(String),
}

/// The label of the button of the logon hours.
pub fn hours_button_label(read_only: bool) -> String {
    if read_only {
        tr("Show…")
    } else {
        tr("Edit…")
    }
}

/// The label of the « Remove » button of a row of a list.
pub fn remove_label(title: &str) -> String {
    fill(&tr("Remove “{nom}”"), &[("nom", title)])
}

// --- Grid of the logon hours -------------------------------------------------------------

/// The grid of the logon hours, in local time: the cells as the dialog shows them, by day of
/// the codec (0: Sunday) and hour of the day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoursGrid {
    origin: LogonHours,
    offset: i32,
    offset_seconds: i64,
    cells: [[bool; 24]; 7],
}

impl HoursGrid {
    pub fn new(hours: LogonHours, offset_seconds: i64) -> Self {
        let offset = logon_hours::offset_hours(offset_seconds);
        let mut cells = [[false; 24]; 7];
        for (day, row) in cells.iter_mut().enumerate() {
            for (hour, cell) in row.iter_mut().enumerate() {
                *cell = hours.local(day, hour, offset);
            }
        }
        Self {
            origin: hours,
            offset,
            offset_seconds,
            cells,
        }
    }

    pub fn allowed(&self, day: usize, hour: usize) -> bool {
        self.cells
            .get(day)
            .and_then(|row| row.get(hour))
            .copied()
            .unwrap_or(false)
    }

    pub fn set(&mut self, day: usize, hour: usize, allowed: bool) {
        if let Some(cell) = self.cells.get_mut(day).and_then(|row| row.get_mut(hour)) {
            *cell = allowed;
        }
    }

    /// The button of a day: every hour of the day allowed, or denied if they all were.
    /// Returns what the cells of the day become.
    pub fn toggle_day(&mut self, day: usize) -> bool {
        let Some(row) = self.cells.get_mut(day) else {
            return false;
        };
        let on = !row.iter().all(|c| *c);
        row.fill(on);
        on
    }

    /// « Allow All », « Deny All ».
    pub fn set_all(&mut self, allowed: bool) {
        for row in &mut self.cells {
            row.fill(allowed);
        }
    }

    /// The hours chosen, in UTC.
    pub fn chosen(&self) -> LogonHours {
        let mut chosen = self.origin;
        for (day, row) in self.cells.iter().enumerate() {
            for (hour, cell) in row.iter().enumerate() {
                chosen.set_local(day, hour, self.offset, *cell);
            }
        }
        chosen
    }

    /// The sentence above the grid.
    pub fn explanation(&self) -> String {
        fill(
            &tr(
                "Hours in the local time of this computer ({offset}). The directory keeps them in UTC: seen from another time zone, the same restriction is shown shifted.",
            ),
            &[("offset", &offset_text(self.offset_seconds))],
        )
    }
}

/// The name of a cell of the grid for the tooltip and the accessibility.
pub fn cell_label(day: usize, hour: usize) -> String {
    fill(
        &tr("{jour}, {de}:00 to {a}:00"),
        &[
            ("jour", &day_name(day)),
            ("de", &format!("{hour:02}")),
            ("a", &format!("{:02}", hour + 1)),
        ],
    )
}

/// The name of the button of a day of the grid.
pub fn whole_day_label(day: usize) -> String {
    fill(&tr("All of {jour}"), &[("jour", &day_name(day))])
}

// --- « Add Services » --------------------------------------------------------------------

/// A service found: a row to tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRow {
    pub spn: String,
    /// The account that offers it.
    pub account: String,
}

/// What a search of « Add Services » gives to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicesFound {
    pub status: String,
    pub rows: Vec<ServiceRow>,
}

/// « Add Services »: the accounts whose name starts with the text typed, each SPN a row to
/// tick. A search replaces the one before; an answer that comes late is dropped.
#[derive(Debug, Default)]
pub struct ServicePicker {
    generation: u64,
    rows: Vec<ServiceRow>,
    ticked: Vec<bool>,
}

impl ServicePicker {
    /// The sentence shown before any search.
    pub fn invitation() -> String {
        tr("Type the beginning of the name of the account that offers the service.")
    }

    /// The text of the search changed: the list is emptied. Returns the search to run
    /// ([`ServicePicker::find`]) and its number, None if nothing is typed.
    pub fn search(&mut self, typed: &str) -> Option<(u64, String)> {
        let text = typed.trim().to_owned();
        self.generation += 1;
        self.rows.clear();
        self.ticked.clear();
        (!text.is_empty()).then_some((self.generation, text))
    }

    /// The status while a search runs.
    pub fn searching() -> String {
        tr("Searching…")
    }

    /// The accounts with services whose name starts with `text`. Blocking.
    pub fn find(reader: &Connection, text: &str) -> Result<Vec<ServiceAccount>, MembershipError> {
        at::service_accounts(reader, text)
    }

    /// The answer of the search `asked`; None if another search replaced it.
    pub fn found(
        &mut self,
        asked: u64,
        found: Result<Vec<ServiceAccount>, MembershipError>,
        domain: &str,
    ) -> Option<ServicesFound> {
        if self.generation != asked {
            return None;
        }
        let accounts = match found {
            Ok(accounts) => accounts,
            Err(e) => {
                return Some(ServicesFound {
                    status: errors::membership_message(&e, domain),
                    rows: Vec::new(),
                });
            }
        };
        let rows: Vec<ServiceRow> = accounts
            .iter()
            .flat_map(|account| {
                account.spns.iter().map(|spn| ServiceRow {
                    spn: spn.clone(),
                    account: account.name.clone(),
                })
            })
            .collect();
        let status = if rows.is_empty() {
            tr("No account with services matches.")
        } else {
            tr("Tick the services, then Add.")
        };
        self.ticked = vec![false; rows.len()];
        self.rows.clone_from(&rows);
        Some(ServicesFound { status, rows })
    }

    /// A row ticked or not; true if « Add » can be pressed.
    pub fn tick(&mut self, row: usize, ticked: bool) -> bool {
        if let Some(slot) = self.ticked.get_mut(row) {
            *slot = ticked;
        }
        self.ticked.iter().any(|t| *t)
    }

    /// The services ticked.
    pub fn chosen(&self) -> Vec<String> {
        self.rows
            .iter()
            .zip(&self.ticked)
            .filter(|(_, ticked)| **ticked)
            .map(|(row, _)| row.spn.clone())
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn offsets_and_summaries() {
        assert_eq!(offset_text(-4 * 3600), "UTC−04:00");
        assert_eq!(offset_text(5 * 3600 + 1800), "UTC+05:30");
        assert_eq!(hours_summary(&[], 0), "Logon allowed at all hours");
        assert_eq!(
            hours_summary(&[LogonHours::none().encode()], 0),
            "Logon never allowed"
        );
        let mut some = LogonHours::none();
        some.0[0] = true;
        assert_eq!(
            hours_summary(&[some.encode()], -4 * 3600),
            "Logon allowed 1 hour a week (local time, UTC−04:00)"
        );
        assert_eq!(hours_summary(&[vec![0; 3]], 0), "Unreadable value");
        assert!(hours_value(&[], &LogonHours::default()).is_empty());
        assert_eq!(
            hours_value(&[some.encode()], &LogonHours::default()),
            vec![vec![0xFF; 21]]
        );
        assert_eq!(
            DAYS.iter().map(|&d| day_name(d)).next().as_deref(),
            Some("Monday")
        );
        // Monday to Friday, 08:00 to 18:00 in Martinique: 12:00 to 22:00 UTC.
        let office = local_hours("1-5:8-18", -4 * 3600).unwrap();
        assert_eq!(office.allowed(), 50);
        assert!(office.0[24 + 12] && office.0[24 + 21] && !office.0[24 + 22]);
        assert!(local_hours("7:0-24", 0).unwrap().0[..24].iter().all(|&a| a));
        assert!(local_hours("lundi", 0).is_none());
    }

    fn tabs() -> Tabs {
        Tabs {
            services: vec![b"cifs/a.lab.test".to_vec()],
            spns: vec![b"HTTP/web.lab.test".to_vec()],
            ..Tabs::default()
        }
    }

    fn account_draft(uac: u32) -> Draft {
        Draft::new(vec![(
            "userAccountControl".to_owned(),
            UserAccountControl(uac).encode().to_string(),
        )])
    }

    #[test]
    fn lists_follow_the_draft() {
        let tabs = tabs();
        let mut draft = account_draft(0x200);
        let view = tabs.view(&draft, false, true, 0);
        assert_eq!(view.hours_summary, "Logon allowed at all hours");
        assert!(view.add_services_visible && view.removable);
        assert_eq!(view.services[0].key, "cifs/a.lab.test");
        // Samba: the RBCD cannot be written, and the tab says why.
        assert!(!view.rbcd_editable && view.rbcd_description.is_some());
        assert!(view.rbcd.is_empty());

        tabs.add_services(
            &mut draft,
            &["CIFS/A.lab.test".to_owned(), "cifs/b.lab.test".to_owned()],
        )
        .unwrap();
        let view = tabs.view(&draft, false, true, 0);
        assert_eq!(
            view.services
                .iter()
                .map(|r| r.title.as_str())
                .collect::<Vec<_>>(),
            ["cifs/a.lab.test", "cifs/b.lab.test"]
        );
        assert_eq!(draft.count(), 1);
        // Back to the origin: no longer a change.
        tabs.remove_value(&mut draft, at::DELEGATE_TO, "cifs/b.lab.test")
            .unwrap();
        assert_eq!(draft.count(), 0);

        // A read-only profile offers nothing to change and does not explain the refusal.
        let view = tabs.view(&draft, true, true, 0);
        assert!(!view.add_services_visible && !view.removable && !view.rbcd_editable);
        assert_eq!(view.rbcd_description, None);
        assert_eq!(hours_button_label(true), "Show…");
        assert_eq!(hours_button_label(false), "Edit…");
        assert_eq!(remove_label("x"), "Remove “x”");
    }

    #[test]
    fn delegation_choice_changes_flags_and_services() {
        let tabs = tabs();
        let mut draft = account_draft(0x200);
        // No delegation: the services of the object are emptied, as ADUC.
        tabs.choose_delegation(&mut draft, Delegation::None)
            .unwrap();
        assert!(tabs.current(&draft, at::DELEGATE_TO).is_empty());
        // Constrained again: the services read come back, the edit disappears.
        tabs.choose_delegation(
            &mut draft,
            Delegation::Constrained {
                any_protocol: false,
            },
        )
        .unwrap();
        assert_eq!(tabs.current(&draft, at::DELEGATE_TO), tabs.services);
        assert!(draft.edit_of(at::DELEGATE_TO).is_none());
        // Unconstrained: the flag is an input of userAccountControl.
        tabs.choose_delegation(&mut draft, Delegation::Unconstrained)
            .unwrap();
        let uac: u32 = draft.value("userAccountControl").parse().unwrap();
        assert_eq!(
            Delegation::of(uac, 0),
            Delegation::Unconstrained,
            "flags {uac:#x}"
        );
    }

    #[test]
    fn spn_steps() {
        let tabs = tabs();
        let mut draft = account_draft(0x200);
        assert_eq!(tabs.spn_step(&draft, "  "), SpnStep::Nothing);
        assert!(matches!(
            tabs.spn_step(&draft, "no-slash"),
            SpnStep::Malformed(_)
        ));
        assert_eq!(tabs.spn_step(&draft, "http/WEB.lab.test"), SpnStep::Present);
        assert_eq!(
            tabs.spn_step(&draft, " HTTP/other.lab.test "),
            SpnStep::Check("HTTP/other.lab.test".to_owned())
        );
        // Another account has the name: refused, with the names of the owners.
        let refused = spn_checked(
            Some(Ok(vec!["CN=svc,OU=Labo,DC=lab,DC=test".to_owned()])),
            "HTTP/other.lab.test",
        );
        assert_eq!(
            refused,
            SpnChecked::Refused(
                "“HTTP/other.lab.test” is already used by svc: two accounts with the same name break Kerberos for this service."
                    .to_owned()
            )
        );
        assert_eq!(
            spn_checked(Some(Ok(Vec::new())), "x/y"),
            SpnChecked::Add { warning: None }
        );
        // The catalog not reached (or the reading lost): added, with a warning.
        assert!(matches!(
            spn_checked(None, "x/y"),
            SpnChecked::Add { warning: Some(_) }
        ));
        tabs.add_spn(&mut draft, "HTTP/other.lab.test").unwrap();
        assert_eq!(tabs.current(&draft, at::SPN).len(), 2);
        tabs.remove_value(&mut draft, at::SPN, "HTTP/web.lab.test")
            .unwrap();
        assert_eq!(
            tabs.current(&draft, at::SPN),
            vec![b"HTTP/other.lab.test".to_vec()]
        );
    }

    #[test]
    fn an_edit_refused_gives_its_message() {
        let tabs = tabs();
        let mut draft = Draft::new(vec![(at::WORKSTATIONS.to_owned(), String::new())]);
        // The same attribute typed in another tab: the edit is refused.
        draft.input(at::WORKSTATIONS, "PC1").unwrap();
        let refused = tabs.edit(
            &mut draft,
            at::WORKSTATIONS,
            true,
            Vec::new(),
            vec![b"PC2".to_vec()],
        );
        let refused = refused.unwrap_err();
        assert!(refused.message.contains("already modified") && !refused.before_draft);
    }

    #[test]
    fn protection_waits_for_its_reading() {
        let mut tabs = tabs();
        let mut draft = account_draft(0x200);
        let shown = tabs.protection_shown(false);
        assert!(!shown.active && !shown.sensitive);
        assert_eq!(shown.subtitle, "Reading…");
        assert!(!tabs.set_protection(&mut draft, true));
        assert_eq!(draft.protect, None);

        let read = TabsRead {
            protected: Ok(Some(false)),
            names: HashMap::new(),
            writable: true,
        };
        assert_eq!(
            tabs.apply_read(&draft, read, "lab.test", false),
            ProtectionRead::Known(ProtectionView {
                active: false,
                sensitive: true,
                subtitle: String::new(),
            })
        );
        assert!(tabs.rbcd_writable);
        assert!(tabs.set_protection(&mut draft, true));
        assert_eq!(draft.protect, Some(true));
        assert_eq!(draft.count(), 1);
        // Back to what was read: no longer a change.
        assert!(tabs.set_protection(&mut draft, false));
        assert_eq!(draft.count(), 0);

        // A DACL that cannot be read keeps the switch and says why.
        let read = TabsRead {
            protected: Ok(None),
            names: HashMap::new(),
            writable: false,
        };
        assert_eq!(
            tabs.apply_read(&draft, read, "lab.test", false),
            ProtectionRead::Unknown("The permissions of the object cannot be read.".to_owned())
        );
        // The protection wanted in the draft wins over the one read again.
        draft.protect = Some(true);
        let read = TabsRead {
            protected: Ok(Some(false)),
            names: HashMap::new(),
            writable: false,
        };
        assert!(matches!(
            tabs.apply_read(&draft, read, "lab.test", true),
            ProtectionRead::Known(ProtectionView {
                active: true,
                sensitive: false,
                ..
            })
        ));
    }

    #[test]
    fn rbcd_keys_and_names() {
        let mut tabs = tabs();
        tabs.rbcd_writable = true;
        let mut draft = account_draft(0x200);
        let sid: Sid = "S-1-5-21-1-2-3-1105".parse().unwrap();
        tabs.add_rbcd(&mut draft, sid, "svc").unwrap();
        let view = tabs.view(&draft, false, false, 0);
        assert!(view.rbcd_editable && view.rbcd_description.is_none());
        assert_eq!(
            view.rbcd,
            vec![TabRow {
                title: "svc".to_owned(),
                subtitle: "S-1-5-21-1-2-3-1105".to_owned(),
                key: "S-1-5-21-1-2-3-1105".to_owned(),
            }]
        );
        // Twice the same account: one entry.
        tabs.add_rbcd(&mut draft, sid, "svc").unwrap();
        assert_eq!(tabs.view(&draft, false, false, 0).rbcd.len(), 1);
        assert_eq!(tabs.remove_rbcd(&mut draft, "not a sid"), None);
        assert_eq!(
            tabs.remove_rbcd(&mut draft, "S-1-5-21-1-2-3-1105"),
            Some(Ok(()))
        );
        assert_eq!(draft.count(), 0);
        assert_eq!(
            no_sid_message("x"),
            "“x” has no security identifier: it cannot be allowed to delegate."
        );
    }

    #[test]
    fn hours_and_the_grid() {
        let tabs = tabs();
        let mut draft = account_draft(0x200);
        let mut grid = HoursGrid::new(tabs.hours(&draft), -4 * 3600);
        assert!(grid.allowed(1, 8));
        // Every hour of Monday was allowed: its button denies them all.
        assert!(!grid.toggle_day(1));
        assert!(!grid.allowed(1, 0) && grid.allowed(2, 0));
        assert!(grid.toggle_day(1));
        grid.set_all(false);
        for &day in &DAYS[..5] {
            for hour in 8..18 {
                grid.set(day, hour, true);
            }
        }
        assert_eq!(grid.chosen(), local_hours("1-5:8-18", -4 * 3600).unwrap());
        tabs.set_hours(&mut draft, &grid.chosen()).unwrap();
        assert_eq!(draft.count(), 1);
        assert_eq!(
            tabs.view(&draft, false, false, -4 * 3600).hours_summary,
            "Logon allowed 50 hours a week (local time, UTC−04:00)"
        );
        // Every hour again on an object without the attribute: nothing to write.
        tabs.set_hours(&mut draft, &LogonHours::default()).unwrap();
        assert_eq!(draft.count(), 0);
        assert_eq!(cell_label(1, 8), "Monday, 08:00 to 09:00");
        assert_eq!(whole_day_label(0), "All of Sunday");
        assert!(grid.explanation().contains("(UTC−04:00)"));
        // Out of the grid: ignored.
        grid.set(9, 30, true);
        assert!(!grid.allowed(9, 30) && !grid.toggle_day(9));
    }

    #[test]
    fn services_picker() {
        let mut picker = ServicePicker::default();
        assert_eq!(picker.search("  "), None);
        let (first, text) = picker.search(" web ").unwrap();
        assert_eq!(text, "web");
        let (second, _) = picker.search("web1").unwrap();
        let accounts = vec![
            ServiceAccount {
                dn: "CN=web1,DC=lab,DC=test".to_owned(),
                name: "web1".to_owned(),
                spns: vec!["HTTP/web1".to_owned(), "HTTP/web1.lab.test".to_owned()],
            },
            ServiceAccount {
                dn: "CN=web2,DC=lab,DC=test".to_owned(),
                name: "web2".to_owned(),
                spns: Vec::new(),
            },
        ];
        // The answer of the search replaced is dropped.
        assert_eq!(picker.found(first, Ok(accounts.clone()), "lab.test"), None);
        let found = picker.found(second, Ok(accounts), "lab.test").unwrap();
        assert_eq!(found.status, "Tick the services, then Add.");
        assert_eq!(found.rows.len(), 2);
        assert_eq!(found.rows[1].account, "web1");
        assert!(picker.chosen().is_empty());
        assert!(picker.tick(1, true));
        assert!(!picker.tick(1, false));
        assert!(picker.tick(0, true));
        assert_eq!(picker.chosen(), ["HTTP/web1"]);
        // A new search forgets the ticks.
        let (third, _) = picker.search("x").unwrap();
        assert!(picker.chosen().is_empty());
        let none = picker.found(third, Ok(Vec::new()), "lab.test").unwrap();
        assert_eq!(none.status, "No account with services matches.");
        assert!(!picker.tick(0, true));
    }
}
