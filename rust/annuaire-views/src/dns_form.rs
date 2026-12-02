// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The dialog of a DNS record without its widgets (J3.4): which fields a type shows, what an
//! input asks of the directory, and why it cannot.
//!
//! A [`RecordForm`] is opened for an addition or for the modification of a value shown. The
//! interface gives it what the fields hold (a [`RecordInput`]) at each keystroke and shows
//! what [`RecordForm::check`] answers; « Continue » takes [`RecordForm::requests`] to
//! [`build`], a blocking step on the DC of the writes, whose changeset goes to the common
//! preview with [`retry`] for the new attempt after a conflict on the SOA.

use std::net::IpAddr;
use std::sync::Arc;

use annuaire_codecs::dns_record::{self, Record, RecordData};
use annuaire_core::changes::Changeset;
use annuaire_core::connection::Connection;
use annuaire_core::dns::{ROOT, Zone, fqdn};
use annuaire_core::dns_write::{self, DnsError, PrepareError, Request};
use annuaire_core::writer::Retry;

use crate::catalog::AppCatalog;
use crate::dns_views as dv;
use crate::errors;
use crate::i18n::{fill, tr};

/// The types of the list, in its order (`TYPES`).
pub const TYPES: [u16; 7] = dns_write::WRITTEN_TYPES;

/// The time to live of a new record, in seconds (the value of the TTL row of the dialog).
pub const DEFAULT_TTL: u32 = 900;

/// The type at this place of the list; A out of it.
pub fn type_at(index: usize) -> u16 {
    TYPES.get(index).copied().unwrap_or(dns_record::A)
}

/// The place of the type named `name` (« A », « SRV »…) in the list.
pub fn type_index(name: &str) -> Option<usize> {
    TYPES.iter().position(|t| dns_record::type_name(*t) == name)
}

/// The fields a type shows (`_CHAMPS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fields {
    pub address: bool,
    pub priority: bool,
    pub weight: bool,
    pub port: bool,
    pub target: bool,
    pub text: bool,
}

pub fn fields(rtype: u16) -> Fields {
    let [address, priority, weight, port, target, text] = match rtype {
        dns_record::A | dns_record::AAAA => [true, false, false, false, false, false],
        dns_record::CNAME | dns_record::PTR => [false, false, false, false, true, false],
        dns_record::MX => [false, true, false, false, true, false],
        dns_record::SRV => [false, true, true, true, true, false],
        _ => [false, false, false, false, false, true],
    };
    Fields {
        address,
        priority,
        weight,
        port,
        target,
        text,
    }
}

/// A field of the dialog, for the focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Name,
    Address,
    Priority,
    Target,
    Text,
    Ttl,
}

/// The first field of the data of a type: where the focus goes when editing.
pub fn first_field(rtype: u16) -> Field {
    let shown = fields(rtype);
    if shown.address {
        Field::Address
    } else if shown.priority {
        Field::Priority
    } else if shown.target {
        Field::Target
    } else if shown.text {
        Field::Text
    } else {
        Field::Ttl
    }
}

/// Title of the target field (`_TITRES_CIBLE`).
pub fn target_title(rtype: u16) -> Option<String> {
    Some(match rtype {
        dns_record::CNAME => tr("Target name (the name this one is an alias of)"),
        dns_record::PTR => tr("Host name pointed to"),
        dns_record::MX => tr("Mail server"),
        dns_record::SRV => tr("Host offering the service"),
        _ => return None,
    })
}

pub fn address_title(rtype: u16) -> String {
    if rtype == dns_record::AAAA {
        tr("IPv6 address")
    } else {
        tr("IPv4 address")
    }
}

fn is_address(rtype: u16) -> bool {
    rtype == dns_record::A || rtype == dns_record::AAAA
}

/// What the fields hold, as typed. The numbers are those of the spin rows, rounded.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecordInput {
    pub name: String,
    pub rtype: u16,
    pub address: String,
    pub priority: i64,
    pub weight: i64,
    pub port: i64,
    pub target: String,
    pub text: String,
    pub ttl: i64,
    /// « Also create the reverse pointer ».
    pub ptr: bool,
}

/// The fields of a record modified, filled from the value shown (`_remplir`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prefill {
    /// Title of the dialog.
    pub title: String,
    /// Place of the type in [`TYPES`], if it is one of them.
    pub rtype: Option<usize>,
    pub ttl: u32,
    pub address: Option<String>,
    pub priority: Option<u16>,
    pub weight: Option<u16>,
    pub port: Option<u16>,
    pub target: Option<String>,
    pub text: Option<String>,
}

/// What the switch of the reverse pointer says of the address typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtrHint {
    /// A reverse zone of the directory covers the address; without one the switch is off
    /// and greyed.
    pub available: bool,
    pub subtitle: String,
}

/// What the dialog says of the input, at each keystroke.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// What will be asked, or why the input is refused.
    pub text: String,
    /// « Continue » is offered.
    pub valid: bool,
}

/// Addition in a zone, or modification of a value shown.
#[derive(Debug, Clone)]
pub struct RecordForm {
    zone: Zone,
    /// The zones of the directory: the reverse ones receive the pointer of an address.
    zones: Vec<Zone>,
    /// Raw value shown of the record modified; None: addition.
    value: Option<Vec<u8>>,
}

fn spin(value: i64) -> u16 {
    // The adjustments are bounded to 0..=65535.
    u16::try_from(value).unwrap_or(u16::MAX)
}

impl RecordForm {
    /// Addition in `zone`, or modification of `value`, raw value shown (the one removed
    /// will be read again on the DC).
    pub fn new(zone: &Zone, zones: Vec<Zone>, value: Option<Vec<u8>>) -> Self {
        Self {
            zone: zone.clone(),
            zones,
            value,
        }
    }

    pub fn editing(&self) -> bool {
        self.value.is_some()
    }

    /// What the name field shows for the name proposed: nothing for the zone itself.
    pub fn name_text(name: &str) -> &str {
        if name == ROOT { "" } else { name }
    }

    /// Under the title of the data: the zone.
    pub fn zone_text(&self) -> String {
        fill(&tr("Zone {zone}"), &[("zone", &self.zone.name)])
    }

    /// Why the name of a record modified is not a field: said on it.
    pub fn name_note() -> String {
        tr("The name of a record cannot be changed.")
    }

    /// Modification: what the fields show; `None` for an addition, or a value that is not
    /// a record.
    pub fn prefill(&self) -> Option<Prefill> {
        let e = Record::decode(self.value.as_deref()?).ok()?;
        let mut fill_in = Prefill {
            title: fill(&tr("Edit the {type} Record"), &[("type", &e.type_name())]),
            rtype: TYPES.iter().position(|t| *t == e.rtype),
            ttl: e.ttl,
            address: None,
            priority: None,
            weight: None,
            port: None,
            target: None,
            text: None,
        };
        match &e.data {
            RecordData::Address(address) => fill_in.address = Some(address.to_string()),
            RecordData::Name(target) => fill_in.target = Some(target.clone()),
            RecordData::Mx { preference, target } => {
                fill_in.priority = Some(*preference);
                fill_in.target = Some(target.clone());
            }
            RecordData::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                fill_in.priority = Some(*priority);
                fill_in.weight = Some(*weight);
                fill_in.port = Some(*port);
                fill_in.target = Some(target.clone());
            }
            RecordData::Txt(_) => fill_in.text = Some(e.data_text().unwrap_or_default()),
            _ => {}
        }
        Some(fill_in)
    }

    /// Is the reverse pointer offered for this type? When adding an A or an AAAA.
    pub fn ptr_offered(&self, rtype: u16) -> bool {
        self.value.is_none() && is_address(rtype)
    }

    /// Reverse zone of the address typed (A, AAAA), and relative name of the PTR
    /// (`_inverse`).
    fn reverse(&self, address: &str) -> Option<(Zone, String)> {
        let address: IpAddr = address.trim().parse().ok()?;
        dns_write::reverse_zone(&self.zones, address)
    }

    /// What the switch of the reverse pointer says; `None` when it is not offered.
    pub fn ptr_hint(&self, input: &RecordInput) -> Option<PtrHint> {
        if !self.ptr_offered(input.rtype) {
            return None;
        }
        Some(match self.reverse(&input.address) {
            None => PtrHint {
                available: false,
                subtitle: tr("No reverse zone in the directory covers this address."),
            },
            Some((zone, name)) => PtrHint {
                available: true,
                subtitle: fill(
                    &tr("{nom} in the {zone} zone"),
                    &[("nom", &name), ("zone", &zone.name)],
                ),
            },
        })
    }

    /// `_donnees`.
    fn data(input: &RecordInput) -> Result<RecordData, DnsError> {
        let rtype = input.rtype;
        let target = input.target.clone();
        match rtype {
            dns_record::A | dns_record::AAAA => {
                let text = input.address.trim().to_owned();
                let address: IpAddr = text
                    .parse()
                    .map_err(|_| DnsError::InvalidAddress { text: text.clone() })?;
                dns_write::verify_data(rtype, &RecordData::Address(address))
            }
            dns_record::CNAME | dns_record::PTR => {
                dns_write::verify_data(rtype, &RecordData::Name(target))
            }
            dns_record::MX => dns_write::verify_data(
                rtype,
                &RecordData::Mx {
                    preference: spin(input.priority),
                    target,
                },
            ),
            dns_record::SRV => dns_write::verify_data(
                rtype,
                &RecordData::Srv {
                    priority: spin(input.priority),
                    weight: spin(input.weight),
                    port: spin(input.port),
                    target,
                },
            ),
            _ => dns_write::verify_data(rtype, &RecordData::Txt(dns_write::read_txt(&input.text)?)),
        }
    }

    /// What the input asks (`demandes`).
    pub fn requests(&self, input: &RecordInput) -> Result<Vec<Request>, DnsError> {
        let zone = self.zone.clone();
        let name = dns_write::relative_name(&zone.name, &input.name)?;
        let data = Self::data(input)?;
        let ttl = dns_write::verify_ttl(input.ttl)?;
        let rtype = input.rtype;
        if let Some(old) = self.value.clone() {
            return Ok(vec![Request::Modify {
                zone,
                name,
                old,
                rtype,
                data,
                ttl,
            }]);
        }
        let mut requests = vec![Request::Add {
            zone: zone.clone(),
            name: name.clone(),
            rtype,
            data,
            ttl,
        }];
        if input.ptr
            && let Some((reverse, pointer)) = self.reverse(&input.address)
        {
            requests.push(Request::Add {
                zone: reverse,
                name: pointer,
                rtype: dns_record::PTR,
                data: RecordData::Name(fqdn(&zone.name, &name)),
                ttl,
            });
        }
        Ok(requests)
    }

    /// The state line of the dialog and whether « Continue » is offered.
    pub fn check(&self, input: &RecordInput) -> Check {
        match self.requests(input) {
            Err(error) => Check {
                text: dv::dns_error(&error),
                valid: false,
            },
            Ok(requests) => Check {
                text: dv::describe_requests(&requests),
                valid: true,
            },
        }
    }
}

/// The changeset of `requests`, read on the DC of the writes: an inconsistency (CNAME not
/// alone, record already there or gone) is an error of its own. Blocking.
pub fn build(connection: &Connection, requests: Vec<Request>) -> Result<Changeset, PrepareError> {
    dns_write::build(connection, requests, Arc::new(AppCatalog))
}

/// The new attempt after a conflict on the SOA, for the common preview.
pub fn retry(requests: Vec<Request>) -> Retry {
    dns_write::rebuild(requests, Arc::new(AppCatalog))
}

/// Message and detail of a request that could not be prepared.
pub fn prepare_message(error: &PrepareError, domain: &str) -> (String, String) {
    match error {
        PrepareError::Dns(e) => (dv::dns_error(e), dv::dns_error_detail(e)),
        PrepareError::Failure(failure) => {
            let problem = errors::failure_problem(failure, domain);
            (problem.message, problem.detail)
        }
    }
}

#[cfg(test)]
mod tests {
    use annuaire_codecs::dns_property::ZoneSettings;
    use annuaire_core::dns::Partition;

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

    fn form(value: Option<Vec<u8>>) -> RecordForm {
        let zones = vec![
            zone("lab.test"),
            zone("1.168.192.in-addr.arpa"),
            zone("168.192.in-addr.arpa"),
        ];
        RecordForm::new(&zone("lab.test"), zones, value)
    }

    fn input(rtype: u16) -> RecordInput {
        RecordInput {
            name: "poste".into(),
            rtype,
            ttl: i64::from(DEFAULT_TTL),
            ..RecordInput::default()
        }
    }

    #[test]
    fn each_type_shows_its_fields() {
        assert!(fields(dns_record::A).address);
        assert!(!fields(dns_record::A).target);
        let srv = fields(dns_record::SRV);
        assert!(srv.priority && srv.weight && srv.port && srv.target && !srv.text);
        let mx = fields(dns_record::MX);
        assert!(mx.priority && mx.target && !mx.weight);
        assert!(fields(dns_record::TXT).text);
        assert_eq!(first_field(dns_record::AAAA), Field::Address);
        assert_eq!(first_field(dns_record::MX), Field::Priority);
        assert_eq!(first_field(dns_record::CNAME), Field::Target);
        assert_eq!(first_field(dns_record::TXT), Field::Text);
        assert_eq!(target_title(dns_record::MX).unwrap(), "Mail server");
        assert!(target_title(dns_record::A).is_none());
        assert_eq!(address_title(dns_record::AAAA), "IPv6 address");
        assert_eq!(address_title(dns_record::A), "IPv4 address");
        assert_eq!(type_at(0), dns_record::A);
        assert_eq!(type_at(99), dns_record::A);
        assert_eq!(type_index("SRV").map(type_at), Some(dns_record::SRV));
        assert_eq!(type_index("SOA"), None);
        // The TTL proposed for a new record is one the directory takes.
        assert_eq!(
            dns_write::verify_ttl(i64::from(DEFAULT_TTL)).ok(),
            Some(DEFAULT_TTL)
        );
    }

    #[test]
    fn an_address_added_with_its_pointer() {
        let form = form(None);
        assert!(!form.editing());
        assert!(form.prefill().is_none());
        assert_eq!(form.zone_text(), "Zone lab.test");
        let mut typed = input(dns_record::A);
        typed.address = " 192.168.1.50 ".into();
        // The most precise reverse zone that covers the address.
        let hint = form.ptr_hint(&typed).unwrap();
        assert!(hint.available);
        assert_eq!(hint.subtitle, "50 in the 1.168.192.in-addr.arpa zone");
        assert_eq!(form.requests(&typed).unwrap().len(), 1);
        typed.ptr = true;
        let requests = form.requests(&typed).unwrap();
        let [
            Request::Add { name, rtype, .. },
            Request::Add {
                zone: reverse,
                name: pointer,
                rtype: ptr,
                data,
                ttl,
            },
        ] = requests.as_slice()
        else {
            panic!("two additions expected");
        };
        assert_eq!((name.as_str(), *rtype), ("poste", dns_record::A));
        assert_eq!(reverse.name, "1.168.192.in-addr.arpa");
        assert_eq!((pointer.as_str(), *ptr, *ttl), ("50", dns_record::PTR, 900));
        assert_eq!(data, &RecordData::Name(fqdn("lab.test", "poste")));
        assert!(form.check(&typed).valid);
    }

    #[test]
    fn no_reverse_zone_no_pointer() {
        let form = form(None);
        let mut typed = input(dns_record::A);
        typed.address = "10.0.0.1".into();
        typed.ptr = true;
        let hint = form.ptr_hint(&typed).unwrap();
        assert!(!hint.available);
        assert_eq!(
            hint.subtitle,
            "No reverse zone in the directory covers this address."
        );
        // The switch left on by an earlier address adds nothing.
        assert_eq!(form.requests(&typed).unwrap().len(), 1);
        // Not offered for another type.
        assert!(form.ptr_hint(&input(dns_record::CNAME)).is_none());
        assert!(!form.ptr_offered(dns_record::TXT));
    }

    #[test]
    fn refusals_field_by_field() {
        let form = form(None);
        let mut typed = input(dns_record::A);
        typed.address = "pas une adresse".into();
        assert!(matches!(
            form.requests(&typed),
            Err(DnsError::InvalidAddress { .. })
        ));
        let check = form.check(&typed);
        assert!(!check.valid);
        assert!(!check.text.is_empty());
        typed.address = "192.168.1.50".into();
        typed.name = "  ".into();
        assert!(matches!(
            form.requests(&typed),
            Err(DnsError::EmptyNameUseAt)
        ));
        typed.name = "@".into();
        assert!(form.requests(&typed).is_ok());
        typed.ttl = -1;
        assert!(form.requests(&typed).is_err());
        // An IPv6 address under the type A.
        let mut typed = input(dns_record::A);
        typed.address = "2001:db8::1".into();
        assert!(form.requests(&typed).is_err());
        let mut text = input(dns_record::TXT);
        assert!(matches!(form.requests(&text), Err(DnsError::EmptyText)));
        text.text = "v=spf1 -all".into();
        assert!(form.requests(&text).is_ok());
        let mut alias = input(dns_record::CNAME);
        assert!(form.requests(&alias).is_err());
        alias.target = "dc1.lab.test".into();
        assert!(form.requests(&alias).is_ok());
    }

    #[test]
    fn a_service_takes_its_numbers_from_the_spin_rows() {
        let form = form(None);
        let mut typed = input(dns_record::SRV);
        typed.name = "_ldap._tcp".into();
        typed.priority = 10;
        typed.weight = 20;
        typed.port = 389;
        typed.target = "dc1.lab.test".into();
        let requests = form.requests(&typed).unwrap();
        let Some(Request::Add { data, .. }) = requests.first() else {
            panic!("addition expected");
        };
        assert!(matches!(
            data,
            RecordData::Srv {
                priority: 10,
                weight: 20,
                port: 389,
                ..
            }
        ));
        assert_eq!(spin(-1), u16::MAX);
        assert_eq!(spin(70_000), u16::MAX);
    }

    #[test]
    fn a_record_modified_is_prefilled_and_keeps_its_value() {
        let mut record = Record::new(
            dns_record::MX,
            RecordData::Mx {
                preference: 10,
                target: "mail.lab.test".into(),
            },
        );
        record.ttl = 3600;
        let value = record.encode().unwrap();
        let form = form(Some(value.clone()));
        assert!(form.editing());
        let prefill = form.prefill().unwrap();
        assert_eq!(prefill.title, "Edit the MX Record");
        assert_eq!(prefill.rtype.map(type_at), Some(dns_record::MX));
        assert_eq!(prefill.ttl, 3600);
        assert_eq!(prefill.priority, Some(10));
        assert_eq!(prefill.target.as_deref(), Some("mail.lab.test"));
        assert_eq!(prefill.address, None);
        // No pointer when editing.
        assert!(!form.ptr_offered(dns_record::A));

        let mut typed = input(dns_record::MX);
        typed.priority = 20;
        typed.target = "mail2.lab.test".into();
        typed.ptr = true;
        let requests = form.requests(&typed).unwrap();
        let [Request::Modify { old, rtype, .. }] = requests.as_slice() else {
            panic!("one modification expected");
        };
        assert_eq!(old, &value);
        assert_eq!(*rtype, dns_record::MX);

        // A value that is not a record: nothing to fill.
        assert!(self::form(Some(vec![1, 2])).prefill().is_none());
        assert_eq!(RecordForm::name_text("@"), "");
        assert_eq!(RecordForm::name_text("poste"), "poste");
    }

    #[test]
    fn a_request_refused_by_the_directory_in_words() {
        let (message, detail) =
            prepare_message(&PrepareError::Dns(DnsError::EmptyText), "lab.test");
        assert_eq!(message, dv::dns_error(&DnsError::EmptyText));
        assert_eq!(detail, dv::dns_error_detail(&DnsError::EmptyText));
    }
}
