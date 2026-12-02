# Patched third-party crates

Crates copied here are used through `[patch.crates-io]` in `rust/Cargo.toml`, because the
published version has a defect that the port cannot work around. Each one stays as close to
the published crate as possible, so that it can be dropped as soon as a fixed release exists.
See ADR 0016 (not published), "Faisabilité".

## `ldap3` 0.12.1 (MIT or Apache-2.0, Ivan Nejgebauer)

Source: crates.io `ldap3-0.12.1`. Kept: `src/`, `Cargo.toml`, licences, README, changelog.
Removed: `examples/`, `data/`, `Cargo.lock`, the `[[example]]` and `[dev-dependencies]` tables
of `Cargo.toml` (not built from here).

Changes, all in `ldap3-sasl.patch` (diff against the published sources):

1. **SASL confidentiality layer, receiving side** (`src/protocol.rs`, `src/conn.rs`). The
   published decoder assumes that one SASL buffer holds exactly one LDAP message: extra
   messages in a buffer are dropped, and a message spanning several buffers is lost. Samba
   does both, so a paged search over a GSSAPI-sealed connection stops after a few pages with
   `EndOfStream`. The decoder now accumulates the unwrapped plaintext in its own buffer
   (`LdapCodec::plain`), returns messages from it one at a time, and unwraps another SASL
   buffer only when a message is incomplete; a SASL buffer received in part waits for the
   rest instead of failing with "invalid SASL buffer".
2. **Security layer check** (`src/ldap.rs`). `buf[0] | needed_layer == 0` (always false) is
   now `buf[0] & needed_layer == 0`: a server that does not offer the needed layer fails the
   bind instead of being wrapped anyway. No effect on Active Directory, which offers all three.

3. **macOS** (`Cargo.toml`, in `ldap3-macos.patch`, applied after the first one). The
   `iov` feature of `cross-krb5` is left out when the target is macOS: with it, a received
   SASL buffer goes to `gss_unwrap_iov` as a STREAM buffer, which GSS.framework refuses
   (`gss_unwrap error: Miscellaneous failure (see text) (unknown mech-code 22 …)`, the
   connection drops at the first answer after the bind). Without it `cross-krb5` calls
   `gss_unwrap`, at the price of one copy per buffer. Nothing changes on Linux.

Measured on the lab (Samba 4.22, Windows Server 2025): 22 016 entries in pages of 1 000 over a
sealed connection, identical to python-ldap.

Upstream (2026-10-15): change 1 is already proposed by someone else in
<https://github.com/inejge/ldap3/pull/160>, with the same design and unit tests; a comment there
adds the Samba case. Change 2 is <https://github.com/inejge/ldap3/pull/161>. The last upstream
commit dates from September 2025 and older pull requests are still unanswered.

## `libgssapi` 0.9.1 (MIT, Eric Stokes)

Source: crates.io `libgssapi-0.9.1`. Kept: `src/`, `Cargo.toml`, README. Removed: `examples/`,
`Cargo.lock`, `.cargo_vcs_info.json`, `.gitignore`, `Cargo.toml.orig`, the `[[example]]` and
`[dev-dependencies]` tables of `Cargo.toml`.

Two patches, applied in this order: `libgssapi-session-key.patch` (diff against the published
sources), then `libgssapi-macos.patch`.

Change of `libgssapi-session-key.patch`:
`ClientCtx::inquire_sec_context_by_oid`, a safe wrapper of `gss_inquire_sec_context_by_oid`
(`src/context.rs`, about forty lines in the style of the crate's other calls). SMB signs and
encrypts with keys derived from the session key of the Kerberos context
(`GSS_C_INQ_SSPI_SESSION_KEY`), which the published crate does not expose; the `unsafe` call
stays here, out of the crates of the project, which forbid it (ADR 0017, § 2). The same crate
is used by `ldap3` through `cross-krb5`: nothing else changes for it.

Upstream (2026-10-15): <https://github.com/estokes/libgssapi/pull/40>, written against 0.11.0,
where the method is `SecurityContext::inquire_sec_context_by_oid` (client and server contexts)
rather than an inherent method of `ClientCtx`. Dropping this copy will therefore also mean
moving to 0.11 and importing the trait.

Changes of `libgssapi-macos.patch`, for GSS.framework, the Heimdal of macOS that
`libgssapi-sys` binds there (measured on macOS 27.2 against Windows Server 2025). All of them
are behind the `apple_gss` configuration flag, which the new `build.rs` sets when the target
is macOS and `LIBGSSAPI_IMPL` does not force `mit` or `heimdal` (the variable that
`libgssapi-sys` reads): nothing changes on Linux.

1. **`iov`** (`src/context.rs`). The public headers of GSS.framework declare the IOV types
   and constants but not the calls, so the generated bindings lack them and the published
   crate does not compile with the feature. The library exports them as
   `__ApplePrivate_gss_wrap_iov`, `__ApplePrivate_gss_unwrap_iov` and
   `__ApplePrivate_gss_wrap_iov_length`: declared by hand under these link names. DCE style
   works (sealed DCE/RPC, GKDI `GetKey`). These are private symbols of Apple: a risk on a
   system update, and a refusal in the Mac App Store.
2. **`store`** (`src/credential.rs`). GSS.framework has no `gss_store_cred`; a credential
   obtained from a password is already in the cache collection of the session (`API:`), and
   stays there after `gss_release_cred`. `Cred::store` does nothing there.
3. **`Cred::acquire_initial`** (`src/credential.rs`), on every platform: a Kerberos credential
   from a password, with the text of the failure when the status codes do not carry it. On
   GSS.framework it calls `gss_aapl_initial_cred` (CoreFoundation declared by hand) and returns
   the description of its `CFError` (`… - Preauthentication failed`, `… - Client (x@REALM)
   unknown`); `gss_acquire_cred_with_password` only answers `GSS_S_NO_CRED` with a null minor
   status there, and with no mechanism named it even succeeds on a wrong password (another
   mechanism takes it). Elsewhere it is `acquire_with_password` and no text.
4. **`credential::principal_of_realm`** (`src/credential.rs`), on every platform: the principal
   of a valid Kerberos credential of a realm in the cache collection, for the libraries that
   do not choose a credential by the realm of the service. GSS.framework always takes the
   default one (`Server (krbtgt/LAB.TEST@WIN.TEST) unknown while looking up
   'ldap/dc1.lab.test@LAB.TEST'` with a default ticket of another realm): its credentials
   are listed with `gss_iter_creds_f`, unless `KRB5CCNAME` names one cache. MIT chooses by
   itself: `None` there.

Upstream: not proposed yet.
