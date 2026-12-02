// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The writes of the DNS window and of the DNS health: the dialog of a record
//! (`annuaire_views::dns_form::RecordForm`), and what a deletion or a fix asks.
//!
//! Every gesture ends the same way: requests (`dns_write::Request`) built into a changeset on
//! the DC of the writes (`dns_form::build`, blocking), which becomes a [`Proposal`] for the
//! common gate (`Domain::propose`), with the new attempt after a conflict on the SOA
//! (`dns_form::retry`, made there). Neither the requests nor the changeset cross the bridge.

use std::sync::Arc;

use annuaire_codecs::dns_record;
use annuaire_core::dns_write::{PrepareError, Request};
use annuaire_views::dns_form::{self as df, Field, RecordForm, RecordInput};
use annuaire_views::dns_views as dv;
use annuaire_views::i18n::tr;
use annuaire_views::write_flow::WriteContext;

use crate::blocking::blocking;
use crate::writes::Proposal;

/// Where a write of the DNS goes.
#[derive(Debug, uniffi::Enum)]
pub enum DnsProposed {
    /// The changeset is built: to give to `Domain::propose`.
    Propose { proposal: Arc<Proposal> },
    /// The input is refused (dialog of a record): this text, in its banner.
    Invalid { text: String },
    /// Nothing could be prepared: an alert, with the technical detail folded.
    Failed {
        title: String,
        message: String,
        detail: String,
    },
    /// Nothing to write (no fix among the anomalies chosen).
    Nothing,
}

/// Builds `requests` on the DC of the writes (blocking). `form`: asked by the dialog of a
/// record, whose banner takes what the directory refuses (record already there, CNAME not
/// alone); `title`: the title of the alert otherwise.
pub(crate) fn build(
    context: &WriteContext,
    requests: Vec<Request>,
    title: String,
    form: bool,
) -> DnsProposed {
    match df::build(&context.connection, requests.clone()) {
        Ok(changeset) => DnsProposed::Propose {
            proposal: Proposal::dns(changeset, requests),
        },
        Err(PrepareError::Dns(error)) if form => DnsProposed::Invalid {
            text: dv::dns_error(&error),
        },
        Err(error) => {
            let (message, detail) = df::prepare_message(&error, &context.profile.domain);
            DnsProposed::Failed {
                title,
                message,
                detail,
            }
        }
    }
}

/// Builds `requests` on a thread of the bridge.
pub(crate) async fn propose(
    context: Arc<WriteContext>,
    requests: Vec<Request>,
    title: String,
    form: bool,
) -> DnsProposed {
    blocking("calinda dns build", move || {
        build(&context, requests, title, form)
    })
    .await
}

// --- The dialog of a record ----------------------------------------------------------------

/// A field of the dialog, for the focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DnsField {
    Name,
    Address,
    Priority,
    Target,
    Text,
    Ttl,
}

impl From<Field> for DnsField {
    fn from(field: Field) -> Self {
        match field {
            Field::Name => Self::Name,
            Field::Address => Self::Address,
            Field::Priority => Self::Priority,
            Field::Target => Self::Target,
            Field::Text => Self::Text,
            Field::Ttl => Self::Ttl,
        }
    }
}

/// What the dialog shows when it opens: empty for an addition, filled from the value shown
/// for a modification (whose name and type are then fixed).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DnsFormLayout {
    pub title: String,
    /// « Zone lab.test », under the title of the data.
    pub zone_text: String,
    pub name: String,
    pub name_editable: bool,
    /// Why the name cannot be changed; empty when it can.
    pub name_note: String,
    /// The types of the list (« A », « AAAA »…).
    pub types: Vec<String>,
    /// The place of the type in `types`.
    pub rtype: u32,
    pub type_editable: bool,
    pub address: String,
    pub priority: i64,
    pub weight: i64,
    pub port: i64,
    pub target: String,
    pub text: String,
    pub ttl: i64,
    /// Where the focus goes first: the name for an addition, the data for a modification.
    pub focus: DnsField,
}

/// The fields a type shows, and their titles.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DnsFormFields {
    pub address: bool,
    pub priority: bool,
    pub weight: bool,
    pub port: bool,
    pub target: bool,
    pub text: bool,
    pub address_title: String,
    pub target_title: String,
    /// « Also create the reverse pointer » is offered.
    pub ptr: bool,
}

/// What the fields hold, as typed.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DnsRecordInput {
    pub name: String,
    /// The place of the type in the list.
    pub rtype: u32,
    pub address: String,
    pub priority: i64,
    pub weight: i64,
    pub port: i64,
    pub target: String,
    pub text: String,
    pub ttl: i64,
    pub ptr: bool,
}

impl From<DnsRecordInput> for RecordInput {
    fn from(input: DnsRecordInput) -> Self {
        Self {
            name: input.name,
            rtype: df::type_at(input.rtype as usize),
            address: input.address,
            priority: input.priority,
            weight: input.weight,
            port: input.port,
            target: input.target,
            text: input.text,
            ttl: input.ttl,
            ptr: input.ptr,
        }
    }
}

/// What the dialog says of the input, at each keystroke.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DnsFormCheck {
    /// What will be asked, or why the input is refused.
    pub text: String,
    /// « Continue » is offered.
    pub valid: bool,
    /// The switch of the reverse pointer can be turned on (off and greyed otherwise).
    pub ptr_available: bool,
    /// What it says of the address typed; empty when it is not offered.
    pub ptr_subtitle: String,
}

/// The dialog of a record: an addition at a name of a zone, or the modification of a value
/// shown. Made by `DnsBrowser::record_form`.
#[derive(Debug, uniffi::Object)]
pub struct DnsRecordForm {
    form: RecordForm,
    /// The name proposed, relative to the zone (`@`: the zone itself).
    name: String,
    context: Arc<WriteContext>,
}

impl DnsRecordForm {
    pub(crate) fn new(form: RecordForm, name: String, context: Arc<WriteContext>) -> Arc<Self> {
        Arc::new(Self {
            form,
            name,
            context,
        })
    }
}

#[uniffi::export]
impl DnsRecordForm {
    pub fn layout(&self) -> DnsFormLayout {
        let types = df::TYPES
            .iter()
            .map(|t| dns_record::type_name(*t))
            .collect();
        let mut layout = DnsFormLayout {
            title: tr("New DNS Record"),
            zone_text: self.form.zone_text(),
            name: RecordForm::name_text(&self.name).to_owned(),
            name_editable: true,
            name_note: String::new(),
            types,
            rtype: 0,
            type_editable: true,
            address: String::new(),
            priority: 0,
            weight: 0,
            port: 0,
            target: String::new(),
            text: String::new(),
            ttl: i64::from(df::DEFAULT_TTL),
            focus: DnsField::Name,
        };
        let Some(prefill) = self.form.prefill() else {
            return layout;
        };
        layout.title = prefill.title;
        layout.name_editable = false;
        layout.name_note = RecordForm::name_note();
        layout.type_editable = false;
        if let Some(index) = prefill.rtype {
            layout.rtype = u32::try_from(index).unwrap_or(0);
        }
        layout.ttl = i64::from(prefill.ttl);
        layout.address = prefill.address.unwrap_or_default();
        layout.priority = prefill.priority.map_or(0, i64::from);
        layout.weight = prefill.weight.map_or(0, i64::from);
        layout.port = prefill.port.map_or(0, i64::from);
        layout.target = prefill.target.unwrap_or_default();
        layout.text = prefill.text.unwrap_or_default();
        layout.focus = df::first_field(df::type_at(layout.rtype as usize)).into();
        layout
    }

    /// The fields of the type at `rtype` in the list.
    pub fn fields(&self, rtype: u32) -> DnsFormFields {
        let rtype = df::type_at(rtype as usize);
        let shown = df::fields(rtype);
        DnsFormFields {
            address: shown.address,
            priority: shown.priority,
            weight: shown.weight,
            port: shown.port,
            target: shown.target,
            text: shown.text,
            address_title: df::address_title(rtype),
            target_title: df::target_title(rtype).unwrap_or_else(|| tr("Target name")),
            ptr: self.form.ptr_offered(rtype),
        }
    }

    pub fn check(&self, input: DnsRecordInput) -> DnsFormCheck {
        let input = RecordInput::from(input);
        let hint = self.form.ptr_hint(&input);
        let check = self.form.check(&input);
        DnsFormCheck {
            text: check.text,
            valid: check.valid,
            ptr_available: hint.as_ref().is_some_and(|h| h.available),
            ptr_subtitle: hint.map(|h| h.subtitle).unwrap_or_default(),
        }
    }

    /// « Continue »: the changeset built on the DC of the writes, for the preview. The
    /// dialog stays open until the write is applied.
    pub async fn propose(&self, input: DnsRecordInput) -> DnsProposed {
        let requests = match self.form.requests(&RecordInput::from(input)) {
            Ok(requests) => requests,
            Err(error) => {
                return DnsProposed::Invalid {
                    text: dv::dns_error(&error),
                };
            }
        };
        propose(self.context.clone(), requests, tr("Cannot read"), true).await
    }
}

#[cfg(test)]
mod tests {
    use annuaire_codecs::dns_property::ZoneSettings;
    use annuaire_codecs::dns_record::{Record, RecordData};
    use annuaire_core::dns::{Partition, Zone};
    use annuaire_core::profile::Profile;

    use super::*;

    fn zone(name: &str) -> Zone {
        Zone {
            name: name.into(),
            dn: format!("DC={name},CN=MicrosoftDNS,DC=DomainDnsZones,DC=lab,DC=test"),
            partition: Partition::Domain,
            settings: ZoneSettings::default(),
            modified: None,
        }
    }

    fn dialog(value: Option<Vec<u8>>) -> Arc<DnsRecordForm> {
        let zones = vec![zone("lab.test"), zone("1.168.192.in-addr.arpa")];
        DnsRecordForm::new(
            RecordForm::new(&zone("lab.test"), zones, value),
            "poste".into(),
            Arc::new(WriteContext::new(Profile::new("lab.test"))),
        )
    }

    fn input(layout: &DnsFormLayout) -> DnsRecordInput {
        DnsRecordInput {
            name: layout.name.clone(),
            rtype: layout.rtype,
            address: layout.address.clone(),
            priority: layout.priority,
            weight: layout.weight,
            port: layout.port,
            target: layout.target.clone(),
            text: layout.text.clone(),
            ttl: layout.ttl,
            ptr: false,
        }
    }

    #[test]
    fn an_addition() {
        let form = dialog(None);
        let layout = form.layout();
        assert_eq!(layout.title, "New DNS Record");
        assert_eq!(layout.zone_text, "Zone lab.test");
        assert_eq!(layout.name, "poste");
        assert!(layout.name_editable && layout.type_editable);
        assert_eq!(layout.types[..3], ["A", "AAAA", "CNAME"]);
        assert_eq!(layout.ttl, 900);
        assert_eq!(layout.focus, DnsField::Name);
        let fields = form.fields(layout.rtype);
        assert!(fields.address && fields.ptr && !fields.target);
        // No address yet: refused, and the pointer cannot be asked.
        let mut typed = input(&layout);
        let check = form.check(typed.clone());
        assert!(!check.valid && !check.ptr_available);
        typed.address = "192.168.1.50".into();
        let check = form.check(typed);
        assert!(check.valid && check.ptr_available, "{check:?}");
        assert_eq!(check.ptr_subtitle, "50 in the 1.168.192.in-addr.arpa zone");
        // A type without address: the title of its target.
        let mx = form.fields(4);
        assert!(mx.priority && mx.target && !mx.ptr);
        assert_eq!(mx.target_title, "Mail server");
    }

    #[test]
    fn a_modification() {
        let mut record = Record::new(
            dns_record::MX,
            RecordData::Mx {
                preference: 10,
                target: "mail.lab.test".into(),
            },
        );
        record.ttl = 3600;
        let value = record.encode().unwrap();
        let form = dialog(Some(value));
        let layout = form.layout();
        assert_eq!(layout.title, "Edit the MX Record");
        assert!(!layout.name_editable && !layout.type_editable);
        assert_eq!(layout.name_note, "The name of a record cannot be changed.");
        assert_eq!((layout.rtype, layout.priority, layout.ttl), (4, 10, 3600));
        assert_eq!(layout.target, "mail.lab.test");
        assert_eq!(layout.focus, DnsField::Priority);
        assert!(!form.fields(layout.rtype).ptr);
        assert!(form.check(input(&layout)).valid);
    }
}
