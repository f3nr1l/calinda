// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Discovery of the domain controllers through the resolver of macOS.
//!
//! `/etc/resolv.conf` names the primary resolver only there; the servers that a VPN adds for
//! a domain (`scutil --dns`, "resolver #n, domain: lab.test") are known to mDNSResponder
//! alone. The SRV records are therefore asked through DNS-SD (`DNSServiceQueryRecord`), which
//! routes each question as the rest of the system does. The order of the attempts stays the
//! rule of the core (`annuaire_core::srv::order_srv`, RFC 2782).
//!
//! Reading the answer is pure and tested everywhere; the calls to DNS-SD exist on macOS only.

use annuaire_core::connection::{ResolveError, Resolver};
use annuaire_core::srv::{self, ClockDraw, SrvRecord};

/// Why a question got no record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryError {
    /// The resolver did not answer in time, or failed.
    Unreachable(String),
}

/// One SRV record from the RDATA of an answer (RFC 2782): priority, weight, port, then the
/// target as a sequence of labels, never compressed in what DNS-SD gives. None if the bytes
/// are not that.
pub fn parse_srv_rdata(rdata: &[u8]) -> Option<SrvRecord> {
    let field = |at: usize| match rdata.get(at..at + 2) {
        Some(&[a, b]) => Some(u16::from_be_bytes([a, b])),
        _ => None,
    };
    let (priority, weight, port) = (field(0)?, field(2)?, field(4)?);
    let mut labels: Vec<String> = Vec::new();
    let mut position = 6;
    loop {
        let length = usize::from(*rdata.get(position)?);
        position += 1;
        if length == 0 {
            break;
        }
        if length > 63 {
            return None; // a compression pointer or an unknown label type
        }
        let label = rdata.get(position..position + length)?;
        if !label.is_ascii() {
            return None;
        }
        labels.push(String::from_utf8_lossy(label).to_lowercase());
        position += length;
    }
    Some(SrvRecord {
        priority,
        weight,
        port,
        target: labels.join("."),
    })
}

/// The targets of `records` in the order of the attempts.
pub fn ordered_targets(records: &[SrvRecord]) -> Vec<String> {
    srv::order_srv(records, &mut ClockDraw::new())
        .into_iter()
        .map(|r| r.target)
        .collect()
}

/// What answers the SRV questions: DNS-SD on macOS, a table in the tests.
pub trait SrvSource: Send + Sync {
    /// The SRV records of `name`; empty if the name has none.
    fn srv(&self, name: &str) -> Result<Vec<SrvRecord>, QueryError>;
}

/// The resolver the bridge installs in the core (`install_system_resolver`): the same
/// questions and the same answers as `annuaire_core::srv::find_dcs` and `find_pdc`, asked to
/// another source.
#[derive(Debug)]
pub struct SystemResolver<S>(pub S);

impl<S: SrvSource> SystemResolver<S> {
    fn ask(&self, name: &str) -> Result<Vec<SrvRecord>, ResolveError> {
        self.0
            .srv(name)
            .map_err(|QueryError::Unreachable(detail)| ResolveError {
                unreachable: true,
                detail: format!("SRV {name}: {detail}"),
                origin: None,
            })
    }
}

impl<S: SrvSource> Resolver for SystemResolver<S> {
    fn dcs(&self, domain: &str) -> Result<Vec<String>, ResolveError> {
        let name = srv::dc_srv_name(domain);
        let dcs = ordered_targets(&self.ask(&name)?);
        if dcs.is_empty() {
            return Err(ResolveError {
                unreachable: false,
                detail: name,
                origin: None,
            });
        }
        Ok(dcs)
    }

    fn pdc(&self, domain: &str) -> Result<Option<String>, ResolveError> {
        let records = self.ask(&srv::pdc_srv_name(domain))?;
        Ok(ordered_targets(&records).into_iter().next())
    }
}

#[cfg(target_os = "macos")]
pub use dnssd::DnsSd;

#[cfg(target_os = "macos")]
mod dnssd {
    use std::ffi::{CString, c_char, c_void};
    use std::time::{Duration, Instant};

    use annuaire_core::srv::SrvRecord;

    use super::{QueryError, SrvSource, parse_srv_rdata};

    // <dns_sd.h>, in libSystem.
    type DNSServiceRef = *mut c_void;
    type DNSServiceQueryRecordReply = unsafe extern "C" fn(
        sd_ref: DNSServiceRef,
        flags: u32,
        interface_index: u32,
        error_code: i32,
        fullname: *const c_char,
        rrtype: u16,
        rrclass: u16,
        rdlen: u16,
        rdata: *const c_void,
        ttl: u32,
        context: *mut c_void,
    );

    unsafe extern "C" {
        fn DNSServiceQueryRecord(
            sd_ref: *mut DNSServiceRef,
            flags: u32,
            interface_index: u32,
            fullname: *const c_char,
            rrtype: u16,
            rrclass: u16,
            callback: Option<DNSServiceQueryRecordReply>,
            context: *mut c_void,
        ) -> i32;
        fn DNSServiceRefSockFD(sd_ref: DNSServiceRef) -> i32;
        fn DNSServiceProcessResult(sd_ref: DNSServiceRef) -> i32;
        fn DNSServiceRefDeallocate(sd_ref: DNSServiceRef);
    }

    const FLAG_MORE_COMING: u32 = 0x1;
    const FLAG_ADD: u32 = 0x2;
    /// Negative answers are reported (`NoSuchRecord`) rather than waited for ever.
    const FLAG_RETURN_INTERMEDIATES: u32 = 0x1000;
    const ERR_NO_ERROR: i32 = 0;
    const ERR_NO_SUCH_NAME: i32 = -65538;
    const ERR_NO_SUCH_RECORD: i32 = -65554;
    const CLASS_IN: u16 = 1;
    const TYPE_SRV: u16 = 33;

    /// Longest wait for an answer; mDNSResponder asks again by itself meanwhile (a DNS
    /// server behind a tunnel may miss the first question while the tunnel comes up).
    const WAIT: Duration = Duration::from_secs(6);

    /// What the callback fills, on the thread that calls `DNSServiceProcessResult`.
    #[derive(Default)]
    struct Answer {
        records: Vec<SrvRecord>,
        done: bool,
        error: Option<i32>,
    }

    unsafe extern "C" fn reply(
        _sd_ref: DNSServiceRef,
        flags: u32,
        _interface_index: u32,
        error_code: i32,
        _fullname: *const c_char,
        rrtype: u16,
        rrclass: u16,
        rdlen: u16,
        rdata: *const c_void,
        _ttl: u32,
        context: *mut c_void,
    ) {
        // SAFETY: `context` is the `Answer` that `query` passed to `DNSServiceQueryRecord`;
        // it outlives the service reference, and the callback only runs inside
        // `DNSServiceProcessResult`, called by `query` on its own thread.
        let answer = unsafe { &mut *context.cast::<Answer>() };
        match error_code {
            ERR_NO_ERROR => {
                if flags & FLAG_ADD != 0
                    && rrtype == TYPE_SRV
                    && rrclass == CLASS_IN
                    && !rdata.is_null()
                {
                    // SAFETY: DNS-SD gives `rdlen` readable bytes at `rdata` for the time
                    // of the callback.
                    let bytes = unsafe {
                        std::slice::from_raw_parts(rdata.cast::<u8>(), usize::from(rdlen))
                    };
                    if let Some(record) = parse_srv_rdata(bytes) {
                        answer.records.push(record);
                    }
                }
            }
            ERR_NO_SUCH_NAME | ERR_NO_SUCH_RECORD => {}
            other => answer.error = Some(other),
        }
        // The last record of a set comes without `MoreComing`.
        if flags & FLAG_MORE_COMING == 0 {
            answer.done = true;
        }
    }

    /// Frees the service reference whatever the way out.
    struct Service(DNSServiceRef);

    impl Drop for Service {
        fn drop(&mut self) {
            // SAFETY: the reference came from a successful `DNSServiceQueryRecord` and is
            // freed once.
            unsafe { DNSServiceRefDeallocate(self.0) }
        }
    }

    /// SRV questions asked to mDNSResponder (blocking: off the interface thread, as every
    /// resolution of the core).
    #[derive(Debug, Clone, Copy, Default)]
    pub struct DnsSd;

    impl SrvSource for DnsSd {
        fn srv(&self, name: &str) -> Result<Vec<SrvRecord>, QueryError> {
            let unreachable = |detail: String| QueryError::Unreachable(detail);
            let fullname = CString::new(name)
                .map_err(|_| unreachable("the name contains a null byte".into()))?;
            let mut answer = Box::new(Answer::default());
            let context: *mut Answer = &mut *answer;
            let mut sd_ref: DNSServiceRef = std::ptr::null_mut();
            // SAFETY: every pointer is valid for the call; `context` stays valid until the
            // reference is freed (`service` is dropped before `answer`).
            let status = unsafe {
                DNSServiceQueryRecord(
                    &mut sd_ref,
                    FLAG_RETURN_INTERMEDIATES,
                    0,
                    fullname.as_ptr(),
                    TYPE_SRV,
                    CLASS_IN,
                    Some(reply),
                    context.cast(),
                )
            };
            if status != ERR_NO_ERROR || sd_ref.is_null() {
                return Err(unreachable(format!(
                    "DNSServiceQueryRecord: error {status}"
                )));
            }
            let service = Service(sd_ref);
            // SAFETY: `service.0` is a live reference.
            let fd = unsafe { DNSServiceRefSockFD(service.0) };
            if fd < 0 {
                return Err(unreachable("DNS-SD gave no socket".into()));
            }
            let deadline = Instant::now() + WAIT;
            loop {
                // SAFETY: the callback is done, nothing else borrows the answer.
                let (done, error) = unsafe { ((*context).done, (*context).error) };
                if let Some(code) = error {
                    return Err(unreachable(format!("DNS-SD: error {code}")));
                }
                if done {
                    break;
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(unreachable(format!(
                        "no answer of the system resolver within {} s",
                        WAIT.as_secs()
                    )));
                }
                let mut poll = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let timeout = i32::try_from(left.as_millis()).unwrap_or(i32::MAX);
                // SAFETY: one valid `pollfd`.
                let ready = unsafe { libc::poll(&mut poll, 1, timeout) };
                if ready < 0 {
                    let error = std::io::Error::last_os_error();
                    if error.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(unreachable(format!("poll: {error}")));
                }
                if ready == 0 {
                    continue; // the deadline is checked at the top
                }
                // SAFETY: a live reference; the callback runs here, on this thread.
                let status = unsafe { DNSServiceProcessResult(service.0) };
                if status != ERR_NO_ERROR {
                    return Err(unreachable(format!(
                        "DNSServiceProcessResult: error {status}"
                    )));
                }
            }
            drop(service);
            Ok(std::mem::take(&mut answer.records))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn rdata(priority: u16, weight: u16, port: u16, target: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for field in [priority, weight, port] {
            out.extend(field.to_be_bytes());
        }
        for label in target.split('.').filter(|l| !l.is_empty()) {
            out.push(u8::try_from(label.len()).unwrap());
            out.extend(label.as_bytes());
        }
        out.push(0);
        out
    }

    #[test]
    fn rdata_of_a_record() {
        let record = parse_srv_rdata(&rdata(0, 100, 389, "DC1.lab.test")).unwrap();
        assert_eq!(
            record,
            SrvRecord {
                priority: 0,
                weight: 100,
                port: 389,
                target: "dc1.lab.test".into()
            }
        );
        // The root alone: the service is explicitly absent.
        assert_eq!(parse_srv_rdata(&rdata(0, 0, 0, "")).unwrap().target, "");
    }

    #[test]
    fn rdata_refused() {
        let good = rdata(0, 100, 389, "dc1.lab.test");
        // Truncated anywhere: never a panic, never a record.
        for length in 0..good.len() {
            assert_eq!(parse_srv_rdata(&good[..length]), None, "{length}");
        }
        // A compression pointer where a label is expected.
        assert_eq!(parse_srv_rdata(&[0, 0, 0, 100, 1, 133, 0xC0, 0x0C]), None);
    }

    /// A table of answers; a name that is not in it does not answer.
    struct Table(HashMap<String, Vec<SrvRecord>>);

    impl SrvSource for Table {
        fn srv(&self, name: &str) -> Result<Vec<SrvRecord>, QueryError> {
            self.0
                .get(name)
                .cloned()
                .ok_or_else(|| QueryError::Unreachable("timeout".into()))
        }
    }

    fn record(priority: u16, weight: u16, target: &str) -> SrvRecord {
        SrvRecord {
            priority,
            weight,
            port: 389,
            target: target.into(),
        }
    }

    fn resolver() -> SystemResolver<Table> {
        let mut table = HashMap::new();
        table.insert(
            "_ldap._tcp.dc._msdcs.lab.test".to_owned(),
            vec![
                record(10, 100, "far.lab.test"),
                record(0, 100, "dc2.lab.test"),
                record(0, 0, "."),
                record(0, 100, "dc1.lab.test"),
            ],
        );
        table.insert(
            "_ldap._tcp.pdc._msdcs.lab.test".to_owned(),
            vec![record(0, 100, "dc1.lab.test")],
        );
        table.insert("_ldap._tcp.dc._msdcs.empty.test".to_owned(), Vec::new());
        table.insert("_ldap._tcp.pdc._msdcs.empty.test".to_owned(), Vec::new());
        SystemResolver(Table(table))
    }

    /// The order of the core: by priority, the weights drawn inside one; a target "." dropped.
    #[test]
    fn order_of_the_controllers() {
        let resolver = resolver();
        for _ in 0..20 {
            let dcs = resolver.dcs("lab.test").unwrap();
            assert_eq!(dcs.len(), 3);
            assert_eq!(dcs.last().map(String::as_str), Some("far.lab.test"));
            let mut first: Vec<&str> = dcs.iter().take(2).map(String::as_str).collect();
            first.sort_unstable();
            assert_eq!(first, ["dc1.lab.test", "dc2.lab.test"]);
        }
        assert_eq!(
            resolver.pdc("lab.test").unwrap().as_deref(),
            Some("dc1.lab.test")
        );
    }

    /// No record is "no controller found" with the name asked, a silent resolver is
    /// "unreachable": the two messages of the core.
    #[test]
    fn failures() {
        let resolver = resolver();
        let none = resolver.dcs("empty.test").unwrap_err();
        assert!(!none.unreachable);
        assert_eq!(none.detail, "_ldap._tcp.dc._msdcs.empty.test");
        assert_eq!(resolver.pdc("empty.test").unwrap(), None);
        let silent = resolver.dcs("silent.test").unwrap_err();
        assert!(silent.unreachable);
        assert_eq!(
            silent.detail,
            "SRV _ldap._tcp.dc._msdcs.silent.test: timeout"
        );
    }
}
