use crate::{
    error::{gss_error, Error, MajorFlags},
    name::Name,
    oid::{OidSet, NO_OID_SET},
    util::BufRef,
};
#[cfg(feature = "s4u")]
use crate::{
    oid::{GSS_KRB5_GET_CRED_IMPERSONATOR, GSS_NT_HOSTBASED_SERVICE},
    util::BufSet,
};
use libgssapi_sys::{
    gss_OID_set, gss_acquire_cred, gss_acquire_cred_with_password, gss_cred_id_struct,
    gss_cred_id_t, gss_cred_usage_t, gss_inquire_cred, gss_name_struct, gss_name_t,
    gss_release_cred, OM_uint32, GSS_C_ACCEPT, GSS_C_BOTH, GSS_C_INITIATE,
    GSS_S_COMPLETE, _GSS_C_INDEFINITE,
};
#[cfg(feature = "s4u")]
use libgssapi_sys::{
    gss_acquire_cred_impersonate_name, gss_inquire_cred_by_oid,
    gss_key_value_element_desc, gss_key_value_set_desc, gss_store_cred_into,
};
#[cfg(feature = "s4u")]
use std::ffi::{CStr, CString};
use std::{fmt, ptr, sync::Arc, time::Duration};

#[cfg(feature = "store")]
use crate::oid::Oid;
#[cfg(all(feature = "store", not(apple_gss)))]
use crate::oid::NO_OID;
#[cfg(all(feature = "store", not(apple_gss)))]
use libgssapi_sys::gss_store_cred;
#[cfg(all(feature = "store", not(apple_gss)))]
use std::ffi::c_int;

pub(crate) const NO_CRED: gss_cred_id_t = ptr::null_mut();

#[derive(Debug)]
pub struct CredInfo {
    pub name: Name,
    pub proxy: Option<Name>,
    pub lifetime: Duration,
    pub usage: CredUsage,
    pub mechanisms: OidSet,
}

struct CredInfoC {
    name: Option<gss_name_t>,
    lifetime: Option<u32>,
    usage: Option<i32>,
    mechanisms: Option<gss_OID_set>,
}

impl CredInfoC {
    fn empty() -> CredInfoC {
        CredInfoC {
            name: None,
            lifetime: None,
            usage: None,
            mechanisms: None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum CredUsage {
    Accept,
    Initiate,
    Both,
}

impl CredUsage {
    fn from_c(c: i32) -> Result<Self, Error> {
        match c as u32 {
            GSS_C_BOTH => Ok(CredUsage::Both),
            GSS_C_INITIATE => Ok(CredUsage::Initiate),
            GSS_C_ACCEPT => Ok(CredUsage::Accept),
            _ => Err(Error {
                major: MajorFlags::GSS_S_FAILURE,
                minor: 0,
            }),
        }
    }

    fn to_c(&self) -> u32 {
        match self {
            CredUsage::Both => GSS_C_BOTH,
            CredUsage::Initiate => GSS_C_INITIATE,
            CredUsage::Accept => GSS_C_ACCEPT,
        }
    }
}

struct CredInner(gss_cred_id_t);

impl Drop for CredInner {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let mut minor = GSS_S_COMPLETE;
            let _major = unsafe {
                gss_release_cred(
                    &mut minor as *mut OM_uint32,
                    &mut self.0 as *mut gss_cred_id_t,
                )
            };
        }
    }
}

unsafe impl Send for CredInner {}
unsafe impl Sync for CredInner {}

/// gssapi credentials.
#[derive(Clone)]
pub struct Cred(Arc<CredInner>);

impl From<gss_cred_id_t> for Cred {
    fn from(id: gss_cred_id_t) -> Self {
        Cred(Arc::new(CredInner(id)))
    }
}

impl fmt::Debug for Cred {
    fn fmt(&self, f: &mut fmt::Formatter) -> Result<(), fmt::Error> {
        match self.info() {
            Err(e) => write!(f, "error getting credential info {}", e),
            Ok(ifo) => write!(f, "{:?}", ifo),
        }
    }
}

/// Annuaire patch: GSS.framework says why a password was refused only through
/// `gss_aapl_initial_cred`, which reports a `CFError`; `gss_acquire_cred_with_password`
/// answers `GSS_S_NO_CRED` with a null minor status whatever the reason.
#[cfg(apple_gss)]
mod apple {
    use super::*;
    use crate::oid::GSS_MECH_KRB5;
    use libgssapi_sys::{gss_aapl_initial_cred, _GSS_S_FAILURE};
    use std::os::raw::{c_char, c_void};

    type CFRef = *const c_void;

    #[repr(C)]
    struct Opaque {
        _private: [u8; 0],
    }

    /// `kCFStringEncodingUTF8`.
    const UTF8: u32 = 0x0800_0100;

    // CoreFoundation by hand: a few calls do not justify a binding crate.
    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        static kCFTypeDictionaryKeyCallBacks: Opaque;
        static kCFTypeDictionaryValueCallBacks: Opaque;
        fn CFStringCreateWithBytes(
            allocator: CFRef,
            bytes: *const u8,
            length: isize,
            encoding: u32,
            external: u8,
        ) -> CFRef;
        fn CFDictionaryCreate(
            allocator: CFRef,
            keys: *const CFRef,
            values: *const CFRef,
            count: isize,
            key_callbacks: *const Opaque,
            value_callbacks: *const Opaque,
        ) -> CFRef;
        fn CFErrorCopyDescription(error: CFRef) -> CFRef;
        fn CFStringGetLength(string: CFRef) -> isize;
        fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
        fn CFStringGetCString(
            string: CFRef,
            buffer: *mut c_char,
            size: isize,
            encoding: u32,
        ) -> u8;
        fn CFRelease(object: CFRef);
    }

    /// Key of the password in the attributes of `gss_aapl_initial_cred`: `kGSSICPassword`,
    /// a constant string of that name in the headers of GSS.framework.
    const PASSWORD_KEY: &str = "kGSSICPassword";

    unsafe fn cf_string(text: &str) -> CFRef {
        CFStringCreateWithBytes(ptr::null(), text.as_ptr(), text.len() as isize, UTF8, 0)
    }

    unsafe fn text_of(error: CFRef) -> Option<String> {
        let description = CFErrorCopyDescription(error);
        if description.is_null() {
            return None;
        }
        let size =
            CFStringGetMaximumSizeForEncoding(CFStringGetLength(description), UTF8) + 1;
        let mut buffer = vec![0u8; size.max(1) as usize];
        let done = CFStringGetCString(description, buffer.as_mut_ptr().cast(), size, UTF8);
        CFRelease(description);
        if done == 0 {
            return None;
        }
        let end = buffer.iter().position(|b| *b == 0)?;
        buffer.truncate(end);
        String::from_utf8(buffer).ok()
    }

    /// Called by `gss_iter_creds_f` for each credential, which it gives away, then once
    /// with none; all of it before `gss_iter_creds_f` returns.
    unsafe extern "C" fn collect(
        context: *mut c_void,
        _mech: libgssapi_sys::gss_OID,
        cred: gss_cred_id_t,
    ) {
        if cred.is_null() || context.is_null() {
            return;
        }
        // Released when dropped.
        let cred = Cred::from(cred);
        let valid = cred.lifetime().map_or(false, |left| !left.is_zero());
        if let (true, Ok(name)) = (valid, cred.name()) {
            (*context.cast::<Vec<String>>()).push(name.to_string());
        }
    }

    pub(super) fn principal_of_realm(realm: &str) -> Option<String> {
        // `KRB5CCNAME` names one cache: no choice to make, and the list would ignore it.
        if std::env::var_os("KRB5CCNAME").map_or(false, |name| !name.is_empty()) {
            return None;
        }
        let mut names: Vec<String> = Vec::new();
        let mut minor = GSS_S_COMPLETE;
        unsafe {
            libgssapi_sys::gss_iter_creds_f(
                &mut minor as *mut OM_uint32,
                0,
                GSS_MECH_KRB5.to_c(),
                (&mut names as *mut Vec<String>).cast(),
                Some(collect),
            );
        }
        let suffix = format!("@{}", realm);
        names.into_iter().find(|name| name.ends_with(&suffix))
    }

    /// The copy of the password held by the `CFString` is released, not erased:
    /// CoreFoundation gives no way to overwrite it.
    pub(super) fn initial_cred(
        name: &Name,
        password: &str,
    ) -> Result<Cred, (Error, Option<String>)> {
        let failure = |major, text| {
            let major = MajorFlags::from_bits_retain(major);
            (Error { major, minor: 0 }, text)
        };
        unsafe {
            let key = cf_string(PASSWORD_KEY);
            let secret = cf_string(password);
            let attributes = if key.is_null() || secret.is_null() {
                ptr::null()
            } else {
                // The dictionary retains both.
                CFDictionaryCreate(
                    ptr::null(),
                    [key].as_ptr(),
                    [secret].as_ptr(),
                    1,
                    ptr::addr_of!(kCFTypeDictionaryKeyCallBacks),
                    ptr::addr_of!(kCFTypeDictionaryValueCallBacks),
                )
            };
            for object in [key, secret] {
                if !object.is_null() {
                    CFRelease(object);
                }
            }
            if attributes.is_null() {
                return Err(failure(_GSS_S_FAILURE, None));
            }
            let mut cred = ptr::null_mut::<gss_cred_id_struct>();
            let mut error = ptr::null_mut();
            let major = gss_aapl_initial_cred(
                name.to_c(),
                GSS_MECH_KRB5.to_c(),
                attributes.cast(),
                &mut cred as *mut gss_cred_id_t,
                &mut error,
            );
            CFRelease(attributes);
            let text = if error.is_null() {
                None
            } else {
                let text = text_of(error.cast());
                CFRelease(error.cast());
                text
            };
            if major == GSS_S_COMPLETE {
                Ok(Cred::from(cred))
            } else {
                Err(failure(major, text))
            }
        }
    }
}

/// The principal of a Kerberos credential of `realm` in the cache collection, when the
/// library does not choose a credential by the realm of the service (Annuaire patch).
/// GSS.framework gives the default credential whatever the target, and fails with
/// "Server (krbtgt/B@A) unknown" when that one is of another realm: its credentials are
/// listed (`gss_iter_creds_f`) and the first valid one of the realm named. MIT chooses by
/// itself among the caches of a collection, hence `None`: acquire the default credential.
pub fn principal_of_realm(realm: &str) -> Option<String> {
    #[cfg(apple_gss)]
    {
        apple::principal_of_realm(realm)
    }
    #[cfg(not(apple_gss))]
    {
        let _ = realm;
        None
    }
}

impl Cred {
    /// A Kerberos credential of `name` from its password, as `acquire_with_password`
    /// (Annuaire patch). On failure, also the text of the reason when the library has one
    /// that the status codes do not carry (GSS.framework: see `apple`); MIT and Heimdal
    /// say it in the minor status, hence `None`. With GSS.framework the credential is
    /// already in the cache collection of the session when this returns.
    pub fn acquire_initial(
        name: &Name,
        password: &str,
    ) -> Result<Cred, (Error, Option<String>)> {
        #[cfg(apple_gss)]
        {
            apple::initial_cred(name, password)
        }
        #[cfg(not(apple_gss))]
        {
            Cred::acquire_with_password(Some(name), password, None, CredUsage::Initiate, None)
                .map_err(|e| (e, None))
        }
    }

    /// Acquire gssapi credentials for `name` or the default name,
    /// lasting for `time_req` or as long as possible, for the purpose
    /// of `usage`, and for use with `desired_mechs` or the default
    /// mechanism.
    pub fn acquire(
        name: Option<&Name>,
        time_req: Option<Duration>,
        usage: CredUsage,
        desired_mechs: Option<&OidSet>,
    ) -> Result<Cred, Error> {
        let time_req = time_req
            .map(|d| d.as_secs() as u32)
            .unwrap_or(_GSS_C_INDEFINITE);
        let mut minor = GSS_S_COMPLETE;
        let usage = usage.to_c();
        let mut cred = ptr::null_mut::<gss_cred_id_struct>();
        let major = unsafe {
            gss_acquire_cred(
                &mut minor as *mut OM_uint32,
                match name {
                    None => ptr::null_mut::<gss_name_struct>(),
                    Some(n) => n.to_c(),
                },
                time_req,
                match desired_mechs {
                    None => NO_OID_SET,
                    Some(desired_mechs) => desired_mechs.to_c(),
                },
                usage as gss_cred_usage_t,
                &mut cred as *mut gss_cred_id_t,
                ptr::null_mut::<gss_OID_set>(),
                ptr::null_mut::<OM_uint32>(),
            )
        };
        if major == GSS_S_COMPLETE {
            Ok(Cred::from(cred))
        } else {
            Err(Error {
                major: MajorFlags::from_bits_retain(major),
                minor,
            })
        }
    }

    pub fn acquire_with_password(
        name: Option<&Name>,
        password: &str,
        time_req: Option<Duration>,
        usage: CredUsage,
        desired_mechs: Option<&OidSet>,
    ) -> Result<Cred, Error> {
        let time_req = time_req
            .map(|d| d.as_secs() as u32)
            .unwrap_or(_GSS_C_INDEFINITE);
        let mut minor = GSS_S_COMPLETE;
        let usage = usage.to_c();
        let mut cred = ptr::null_mut::<gss_cred_id_struct>();
        let major = unsafe {
            gss_acquire_cred_with_password(
                &mut minor as *mut OM_uint32,
                match name {
                    None => ptr::null_mut::<gss_name_struct>(),
                    Some(n) => n.to_c(),
                },
                BufRef::from(password.as_bytes()).to_c(),
                time_req,
                match desired_mechs {
                    None => NO_OID_SET,
                    Some(desired_mechs) => desired_mechs.to_c(),
                },
                usage as gss_cred_usage_t,
                &mut cred as *mut gss_cred_id_t,
                ptr::null_mut::<gss_OID_set>(),
                ptr::null_mut::<OM_uint32>(),
            )
        };
        if major == GSS_S_COMPLETE {
            Ok(Cred::from(cred))
        } else {
            Err(Error {
                major: MajorFlags::from_bits_retain(major),
                minor,
            })
        }
    }

    #[cfg(feature = "s4u")]
    pub fn impersonate(
        &self,
        name: &Name,
        time_req: Option<Duration>,
        usage: CredUsage,
        desired_mechs: Option<&OidSet>,
    ) -> Result<Cred, Error> {
        let time_req = time_req
            .map(|d| d.as_secs() as u32)
            .unwrap_or(_GSS_C_INDEFINITE);
        let mut minor = GSS_S_COMPLETE;
        let usage = usage.to_c();
        let mut cred = ptr::null_mut::<gss_cred_id_struct>();
        let major = unsafe {
            gss_acquire_cred_impersonate_name(
                &mut minor as *mut OM_uint32,
                self.to_c(),
                name.to_c(),
                time_req,
                match desired_mechs {
                    None => NO_OID_SET,
                    Some(desired_mechs) => desired_mechs.to_c(),
                },
                usage as gss_cred_usage_t,
                &mut cred as *mut gss_cred_id_t,
                ptr::null_mut::<gss_OID_set>(),
                ptr::null_mut::<OM_uint32>(),
            )
        };
        if major == GSS_S_COMPLETE {
            Ok(Cred::from(cred))
        } else {
            Err(Error {
                major: MajorFlags::from_bits_retain(major),
                minor,
            })
        }
    }

    /// Store the credential into the specified credential cache
    #[cfg(feature = "s4u")]
    pub fn store_into(
        &self,
        ccache: &str,
        overwrite: bool,
        default: bool,
        usage: CredUsage,
        desired_mech: Option<&Oid>,
    ) -> Result<(), Error> {
        let mut minor = GSS_S_COMPLETE;
        let usage = usage.to_c();
        let ccache = CString::new(ccache).map_err(|_| Error {
            major: MajorFlags::GSS_S_CALL_INACCESSIBLE_READ | MajorFlags::GSS_S_BAD_NAME,
            minor: 0,
        })?;
        let mut elems = gss_key_value_element_desc {
            key: CStr::from_bytes_with_nul(b"ccache\0").unwrap().as_ptr(),
            value: ccache.as_ptr(),
        };
        let store = gss_key_value_set_desc {
            count: 1,
            elements: &mut elems,
        };
        let major = unsafe {
            gss_store_cred_into(
                &mut minor as *mut OM_uint32,
                self.to_c(),
                usage as gss_cred_usage_t,
                match desired_mech {
                    None => NO_OID,
                    Some(desired_mechs) => desired_mechs.to_c(),
                },
                overwrite as u32,
                default as u32,
                &store,
                ptr::null_mut::<gss_OID_set>(),
                ptr::null_mut::<gss_cred_usage_t>(),
            )
        };
        if major == GSS_S_COMPLETE {
            Ok(())
        } else {
            Err(Error {
                major: MajorFlags::from_bits_retain(major),
                minor,
            })
        }
    }

    /// GSS.framework has no `gss_store_cred`, and needs none: a credential acquired with a
    /// password is already in the cache collection of the session, and stays there after
    /// its release. Nothing is done; `default` is not honoured (the first credential of an
    /// empty collection is the default one).
    #[cfg(all(feature = "store", apple_gss))]
    pub fn store(
        &self,
        _overwrite: bool,
        _default: bool,
        usage: CredUsage,
        _desired_mech: Option<&Oid>,
    ) -> Result<(OidSet, CredUsage), Error> {
        Ok((OidSet::new()?, usage))
    }

    /// Store the credential into default credentials cache. See gss_store_cred.
    #[cfg(all(feature = "store", not(apple_gss)))]
    pub fn store(
        &self,
        overwrite: bool,
        default: bool,
        usage: CredUsage,
        desired_mech: Option<&Oid>,
    ) -> Result<(OidSet, CredUsage), Error> {
        let mut minor = GSS_S_COMPLETE;
        let elements_stored = OidSet::new()?;
        let res_usage = CredUsage::Both.to_c();
        let major = unsafe {
            gss_store_cred(
                &mut minor as *mut OM_uint32,
                self.to_c(),
                usage.to_c() as gss_cred_usage_t,
                match desired_mech {
                    None => NO_OID,
                    Some(desired_mechs) => desired_mechs.to_c(),
                },
                overwrite as u32,
                default as u32,
                &mut elements_stored.to_c(),
                &mut (res_usage as c_int) as *mut gss_cred_usage_t,
            )
        };
        if major == GSS_S_COMPLETE {
            Ok((elements_stored, CredUsage::from_c(res_usage as i32)?))
        } else {
            Err(Error {
                major: MajorFlags::from_bits_retain(major),
                minor,
            })
        }
    }

    pub(crate) unsafe fn from_c(cred: gss_cred_id_t) -> Cred {
        Cred::from(cred)
    }

    pub(crate) unsafe fn to_c(&self) -> gss_cred_id_t {
        self.0 .0
    }

    unsafe fn info_c(&self, mut ifo: CredInfoC) -> Result<CredInfoC, Error> {
        let mut minor: u32 = 0;
        let major = gss_inquire_cred(
            &mut minor as *mut OM_uint32,
            self.0 .0,
            match ifo.name {
                None => ptr::null_mut::<gss_name_t>(),
                Some(ref mut n) => n as *mut gss_name_t,
            },
            match ifo.lifetime {
                None => ptr::null_mut::<u32>(),
                Some(ref mut l) => l as *mut OM_uint32,
            },
            match ifo.usage {
                None => ptr::null_mut::<i32>(),
                Some(ref mut u) => u as *mut gss_cred_usage_t,
            },
            match ifo.mechanisms {
                None => ptr::null_mut::<gss_OID_set>(),
                Some(ref mut s) => s as *mut gss_OID_set,
            },
        );
        if gss_error(major) > 0 {
            // make sure we free anything that was successfully built
            if let Some(n) = ifo.name {
                Name::from_c(n);
            }
            if let Some(s) = ifo.mechanisms {
                OidSet::from_c(s);
            }
            Err(Error {
                major: MajorFlags::from_bits_retain(major),
                minor,
            })
        } else {
            Ok(ifo)
        }
    }

    /// Return all the information associated with this credential
    pub fn info(&self) -> Result<CredInfo, Error> {
        unsafe {
            let c = self.info_c(CredInfoC {
                name: Some(ptr::null_mut()),
                lifetime: Some(0),
                usage: Some(0),
                mechanisms: Some(ptr::null_mut()),
            })?;
            Ok(CredInfo {
                name: Name::from_c(c.name.unwrap()),
                proxy: self.proxy()?,
                lifetime: Duration::from_secs(c.lifetime.unwrap() as u64),
                usage: CredUsage::from_c(c.usage.unwrap())?,
                mechanisms: OidSet::from_c(c.mechanisms.unwrap()),
            })
        }
    }

    /// Return the name associated with this credential
    pub fn name(&self) -> Result<Name, Error> {
        unsafe {
            let c = self.info_c(CredInfoC {
                name: Some(ptr::null_mut()),
                ..CredInfoC::empty()
            })?;
            Ok(Name::from_c(c.name.unwrap()))
        }
    }

    /// Return the proxy service associated with this credential
    pub fn proxy(&self) -> Result<Option<Name>, Error> {
        #[cfg(feature = "s4u")]
        unsafe {
            let mut out = BufSet::empty();
            let mut minor: u32 = 0;
            let major = gss_inquire_cred_by_oid(
                &mut minor as *mut OM_uint32,
                self.0 .0,
                GSS_KRB5_GET_CRED_IMPERSONATOR.to_c(),
                out.to_c(),
            );
            if gss_error(major) > 0 {
                Err(Error {
                    major: MajorFlags::from_bits_retain(major),
                    minor,
                })
            } else {
                if let Some(name) = out.first() {
                    Name::new(name, Some(&GSS_NT_HOSTBASED_SERVICE)).map(Into::into)
                } else {
                    Ok(None)
                }
            }
        }
        #[cfg(not(feature = "s4u"))]
        Ok(None)
    }

    /// Return the lifetime of this credential
    pub fn lifetime(&self) -> Result<Duration, Error> {
        unsafe {
            let c = self.info_c(CredInfoC {
                lifetime: Some(0),
                ..CredInfoC::empty()
            })?;
            Ok(Duration::from_secs(c.lifetime.unwrap() as u64))
        }
    }

    /// Return the allowed usage of this credential
    pub fn usage(&self) -> Result<CredUsage, Error> {
        unsafe {
            let c = self.info_c(CredInfoC {
                usage: Some(0),
                ..CredInfoC::empty()
            })?;
            Ok(CredUsage::from_c(c.usage.unwrap())?)
        }
    }

    /// Return the mechanisms this credential may be used with
    pub fn mechanisms(&self) -> Result<OidSet, Error> {
        unsafe {
            let c = self.info_c(CredInfoC {
                mechanisms: Some(ptr::null_mut()),
                ..CredInfoC::empty()
            })?;
            Ok(OidSet::from_c(c.mechanisms.unwrap()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_acquire() {
        Cred::acquire(None, None, CredUsage::Both, None)
            .expect("Failed to acquire credential");
    }

    #[test]
    fn test_gss_store() {
        let c = unsafe { Cred::from_c(NO_CRED) };
        c.store_default(true, true, CredUsage::Both, None)
            .expect_err("Expected error when storing empty credential");
    }
}
