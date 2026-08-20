//! macOS Keychain storage — the counterpart of DPAPI on Windows.
//!
//! Windows wraps a vault's mirrored key material with `CryptProtectData`
//! before it goes into the registry, because the registry is not itself an
//! encrypted store: its hive file can be read directly by anything with
//! offline access, which would hand over the master key. The same reasoning
//! applies here, more so — `vaults.plist` is an ordinary file in the user's
//! Application Support folder.
//!
//! The Keychain is the right macOS answer: OS-managed encryption at rest,
//! tied to this login, and unreadable from a copied file. So the plist holds
//! only non-secret bookkeeping (paths, labels, mount state) and every secret
//! lives here instead.
//!
//! # Which keychain
//!
//! macOS has two, and the difference is the whole reason this module talks to
//! the C API rather than a safe wrapper.
//!
//! The *file-based* login keychain is the old one. Each item carries an ACL
//! naming the binaries allowed to read it, identified by code signature. Any
//! other binary asking gets the "wants to use your confidential information"
//! dialog. That sounds like a security feature and is not much of one here:
//! the signature changes on every rebuild, so during development the engine
//! is a stranger to its own items and the user is trained to click Allow on a
//! dialog that looks identical to the one an attacker would produce.
//!
//! The *data-protection* keychain, selected with kSecUseDataProtectionKeychain
//! below, is the iOS design brought across. There are no per-item ACLs and no
//! prompts; what may read an item is decided by the keychain access group,
//! which comes from the code signature's entitlements and cannot be faked by
//! another binary. It is also the only one of the two that supports Touch ID
//! (kSecAttrAccessControl with biometry), so this is the prerequisite for
//! biometric unlock rather than a detour from it.
//!
//! It requires the caller to be properly signed. An ad-hoc build gets
//! errSecMissingEntitlement, so reads and writes fall back to the file-based
//! keychain rather than failing - a developer build keeps working, and pays
//! for it with the prompts. Items written by an older version are migrated on
//! first read.

use core_foundation::base::{CFType, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::string::CFString;
use security_framework_sys::base::{errSecDuplicateItem, errSecItemNotFound, errSecSuccess};
use security_framework_sys::item::{
    kSecAttrAccount, kSecAttrService, kSecClass, kSecClassGenericPassword, kSecMatchLimit,
    kSecReturnData, kSecValueData,
};
use security_framework_sys::keychain_item::{
    SecItemAdd, SecItemCopyMatching, SecItemDelete, SecItemUpdate,
};

// Not re-exported by security-framework-sys at the version pinned here.
#[link(name = "Security", kind = "framework")]
extern "C" {
    static kSecMatchLimitOne: core_foundation::string::CFStringRef;
    static kSecUseAuthenticationUI: core_foundation::string::CFStringRef;
    static kSecUseAuthenticationUISkip: core_foundation::string::CFStringRef;
    static kSecUseDataProtectionKeychain: core_foundation::string::CFStringRef;
    static kSecAttrAccessible: core_foundation::string::CFStringRef;
    static kSecAttrAccessibleWhenUnlockedThisDeviceOnly: core_foundation::string::CFStringRef;
}

/// Returned when the process is not signed with an entitlement granting a
/// keychain access group - every ad-hoc developer build.
const ERR_SEC_MISSING_ENTITLEMENT: i32 = -34018;

/// The user dismissed the file-based keychain's permission dialog.
const ERR_SEC_USER_CANCELED: i32 = -128;
/// The dialog was answered wrongly, or the keychain is locked.
const ERR_SEC_AUTH_FAILED: i32 = -25293;

/// Set when a read failed because macOS refused, rather than because there
/// was nothing there.
///
/// The two are worlds apart to the caller: nothing there means the vault has
/// no stored keys, which is grounds for the loud "refusing to overwrite"
/// bail-out, while refused means the keys are fine and the dialog was
/// dismissed. Telling someone to restore from backup when all they did was
/// click Deny is the kind of advice that loses data.
static ACCESS_DENIED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether any read so far was refused by macOS rather than coming up empty.
pub fn access_was_denied() -> bool {
    ACCESS_DENIED.load(std::sync::atomic::Ordering::Relaxed)
}

fn cfstr(s: core_foundation::string::CFStringRef) -> CFString {
    unsafe { CFString::wrap_under_get_rule(s) }
}

/// Which of the two keychains a call is aimed at. Always stated explicitly,
/// never left to the default.
///
/// Leaving it out is not harmless. kSecUseDataProtectionKeychain absent does
/// not mean "the old one" for an entitled process - a SecItemDelete built
/// that way matched and removed an item that had just been written to the
/// modern keychain, so a freshly created vault lost its key material between
/// one run of the engine and the next. The engine had already deleted the
/// on-disk copies by then, on the strength of a write that reported success.
/// Hence: every query below names its keychain.
#[derive(Clone, Copy, PartialEq)]
enum Store {
    /// Modern, entitlement-scoped, no prompts. Supports Touch ID.
    DataProtection,
    /// The file-based login keychain, with its per-item ACL prompts. Only for
    /// ad-hoc builds and for reading what older versions left behind.
    FileBased,
}

/// The attributes identifying one item. Deliberately no kSecAttrAccessGroup:
/// omitting it puts the item in the caller's default group, which is the
/// first entry of its keychain-access-groups entitlement. The app and the
/// engine are signed with the same group and so share their items, without
/// the team identifier being compiled in - a different team can rebuild this
/// without touching the source.
fn identity(account: &str, store: Store) -> Vec<(CFString, CFType)> {
    vec![
        (cfstr(unsafe { kSecClass }), cfstr(unsafe { kSecClassGenericPassword }).as_CFType()),
        (cfstr(unsafe { kSecAttrService }), CFString::new(SERVICE).as_CFType()),
        (cfstr(unsafe { kSecAttrAccount }), CFString::new(account).as_CFType()),
        (
            cfstr(unsafe { kSecUseDataProtectionKeychain }),
            if store == Store::DataProtection {
                CFBoolean::true_value().as_CFType()
            } else {
                CFBoolean::false_value().as_CFType()
            },
        ),
    ]
}

/// Writes an item, replacing any existing value. Returns the OSStatus so the
/// caller can tell "this build cannot use that keychain" from "the write
/// failed".
fn item_store(account: &str, data: &[u8], store: Store) -> i32 {
    let value = CFData::from_buffer(data);

    let mut attrs = identity(account, store);
    attrs.push((cfstr(unsafe { kSecValueData }), value.as_CFType()));
    // Never leaves this Mac and is unreadable while the screen is locked.
    // A vault key has no business in an iCloud backup.
    attrs.push((
        cfstr(unsafe { kSecAttrAccessible }),
        cfstr(unsafe { kSecAttrAccessibleWhenUnlockedThisDeviceOnly }).as_CFType(),
    ));

    let dict = CFDictionary::from_CFType_pairs(&attrs);
    let status = unsafe { SecItemAdd(dict.as_concrete_TypeRef(), std::ptr::null_mut()) };
    if status != errSecDuplicateItem {
        return status;
    }

    // Already there: update in place. Adding again would fail forever, which
    // is how a changed password would silently keep opening with the old key.
    let query = CFDictionary::from_CFType_pairs(&identity(account, store));
    let update = CFDictionary::from_CFType_pairs(&[(
        cfstr(unsafe { kSecValueData }),
        value.as_CFType(),
    )]);
    unsafe { SecItemUpdate(query.as_concrete_TypeRef(), update.as_concrete_TypeRef()) }
}

fn item_load(account: &str, store: Store) -> Result<Option<Vec<u8>>, i32> {
    let mut query = identity(account, store);
    query.push((cfstr(unsafe { kSecReturnData }), CFBoolean::true_value().as_CFType()));
    query.push((cfstr(unsafe { kSecMatchLimit }), cfstr(unsafe { kSecMatchLimitOne }).as_CFType()));

    let dict = CFDictionary::from_CFType_pairs(&query);
    let mut out: core_foundation::base::CFTypeRef = std::ptr::null();
    let status = unsafe { SecItemCopyMatching(dict.as_concrete_TypeRef(), &mut out) };

    match status {
        s if s == errSecSuccess && !out.is_null() => {
            let data = unsafe { CFData::wrap_under_create_rule(out as _) };
            Ok(Some(data.to_vec()))
        }
        s if s == errSecItemNotFound => Ok(None),
        s => Err(s),
    }
}

fn item_delete(account: &str, store: Store) -> i32 {
    let dict = CFDictionary::from_CFType_pairs(&identity(account, store));
    unsafe { SecItemDelete(dict.as_concrete_TypeRef()) }
}

/// Whether a status means "this build has no keychain access group", the one
/// failure that should fall back rather than be reported.
fn unentitled(status: i32) -> bool {
    status == ERR_SEC_MISSING_ENTITLEMENT
}

/// One service name for everything this product stores, so the items are
/// identifiable in Keychain Access and removable as a group.
const SERVICE: &str = "com.datalocker.SafeCrypt";

/// The one item this product stores: the profile key everything else is
/// wrapped with. Named so it is obvious in Keychain Access what it is and
/// that there is only meant to be one.
const PROFILE_KEY_ACCOUNT: &str = "profile.key";

fn store(account: &str, data: &[u8]) -> bool {
    let status = item_store(account, data, Store::DataProtection);
    if status == errSecSuccess {
        // An older version may have left the same secret in the file-based
        // keychain. Drop it: two copies means the weaker one decides how well
        // the secret is protected.
        let _ = item_delete(account, Store::FileBased);
        return true;
    }

    if unentitled(status) {
        // Ad-hoc build. Keep working against the old keychain rather than
        // failing every write.
        let legacy = item_store(account, data, Store::FileBased);
        if legacy != errSecSuccess {
            eprintln!("keychain: could not store {account}: OSStatus {legacy}");
            return false;
        }
        return true;
    }

    eprintln!("keychain: could not store {account}: OSStatus {status}");
    false
}

fn load(account: &str) -> Option<Vec<u8>> {
    match item_load(account, Store::DataProtection) {
        Ok(Some(data)) => return Some(data),
        Ok(None) => {}
        Err(status) if unentitled(status) => {
            return item_load(account, Store::FileBased).ok().flatten();
        }
        Err(status) => {
            eprintln!("keychain: could not read {account}: OSStatus {status}");
            return None;
        }
    }

    // Not in the modern keychain. Written by an older version, then - move it
    // across on the way out, so the permission dialog is paid once rather
    // than on every run from here on.
    //
    // The old copy is removed only once the new one is known to be readable.
    // Deleting on the strength of a successful write is what destroyed two
    // test vaults while this was being written.
    let legacy = match item_load(account, Store::FileBased) {
        Ok(Some(data)) => data,
        Ok(None) => return None,
        Err(status) => {
            // Deny, or a dismissed dialog. Say so precisely: this is the one
            // failure the user can fix themselves, and only by choosing
            // *Always* Allow - plain Allow grants this run alone, so the
            // material is never migrated and the dialog returns next time.
            if status == ERR_SEC_USER_CANCELED || status == ERR_SEC_AUTH_FAILED {
                ACCESS_DENIED.store(true, std::sync::atomic::Ordering::Relaxed);
                eprintln!(
                    "keychain: macOS refused access to {account} (OSStatus {status}). \
                     These keys were stored by an older version and have to be read \
                     once to move them. Choose \"Always Allow\" when asked."
                );
            } else {
                eprintln!("keychain: could not read {account}: OSStatus {status}");
            }
            return None;
        }
    };
    if item_store(account, &legacy, Store::DataProtection) == errSecSuccess
        && matches!(item_load(account, Store::DataProtection), Ok(Some(_)))
    {
        let _ = item_delete(account, Store::FileBased);
        eprintln!("keychain: migrated {account} to the data-protection keychain");
    }
    Some(legacy)
}

fn purge(account: &str) {
    // Absent is success: this is called on vault removal, which must be
    // idempotent. Both keychains, since a migration may have been interrupted
    // and leaving the old copy behind would leave the secret recoverable.
    let _ = item_delete(account, Store::DataProtection);
    let _ = item_delete(account, Store::FileBased);
}

/// The user's profile key, created on first use.
///
/// This is the whole of what the keychain holds. Vault secrets are wrapped
/// with it and stored in `vaults.plist`, the way Windows wraps with DPAPI and
/// stores in the registry - so there is one item to authorise and keep track
/// of however many vaults exist, and a deleted vault cannot leave live key
/// material orphaned behind it.
///
/// Returns None if the key can neither be read nor created, which callers
/// must treat as "do not discard the plaintext" rather than as "no key
/// material".
///
/// One thing to know while developing: an ad-hoc build cannot reach the
/// data-protection keychain, so it falls back to the file-based one and
/// creates its *own* profile key there. A vault created by a signed build is
/// therefore unopenable by an ad-hoc one and vice versa - not corruption,
/// just two different keys. Build signed (build.sh does) when working with
/// real vaults.
pub fn profile_key() -> Option<[u8; 32]> {
    if let Some(existing) = load(PROFILE_KEY_ACCOUNT) {
        if existing.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&existing);
            return Some(key);
        }
        // Wrong length means something other than this wrote it. Refuse
        // rather than replace: generating a new key here would render every
        // wrapped vault secret on this machine permanently unreadable.
        eprintln!(
            "keychain: the profile key is {} bytes, expected 32 - refusing to replace it",
            existing.len()
        );
        return None;
    }

    let mut key = [0u8; 32];
    if aws_lc_rs::rand::fill(&mut key).is_err() {
        eprintln!("keychain: could not generate a profile key");
        return None;
    }
    if !store(PROFILE_KEY_ACCOUNT, &key) {
        return None;
    }
    eprintln!("keychain: created this profile's SafeCrypt key");
    Some(key)
}

/// What `profile_key_state` found, without creating anything.
#[derive(PartialEq)]
pub enum ProfileKeyState {
    Present,
    /// Nothing stored yet - the state of a machine with no vaults.
    Absent,
    /// The keychain could not be asked at all.
    Unreachable,
}

/// Whether the profile key exists, asked without creating one and without any
/// possibility of a prompt.
///
/// `profile_key` creates the key when it is missing, which is right for the
/// code paths that are about to wrap something and wrong for anything merely
/// reporting. `doctor` called it and hung for nearly two hours on a CI runner:
/// unsigned, so the data-protection keychain was refused, then the file-based
/// fallback tried to *write* an item to a locked login keychain and waited on
/// a dialog no one was there to answer.
///
/// So this reads only, and suppresses UI outright: with
/// kSecUseAuthenticationUISkip there is no prompt to wait on, and the worst
/// case is an answer of "cannot tell" returned immediately.
pub fn profile_key_state() -> ProfileKeyState {
    fn exists(store: Store) -> Result<bool, i32> {
        let mut query = identity(PROFILE_KEY_ACCOUNT, store);
        query.push((
            cfstr(unsafe { kSecUseAuthenticationUI }),
            cfstr(unsafe { kSecUseAuthenticationUISkip }).as_CFType(),
        ));
        let dict = CFDictionary::from_CFType_pairs(&query);
        let status = unsafe { SecItemCopyMatching(dict.as_concrete_TypeRef(), std::ptr::null_mut()) };
        match status {
            s if s == errSecSuccess => Ok(true),
            s if s == errSecItemNotFound => Ok(false),
            s => Err(s),
        }
    }

    match exists(Store::DataProtection) {
        Ok(true) => ProfileKeyState::Present,
        Ok(false) => ProfileKeyState::Absent,
        // Unsigned build: the modern keychain is closed to it, so ask the one
        // it can reach before giving up.
        Err(status) if unentitled(status) => match exists(Store::FileBased) {
            Ok(true) => ProfileKeyState::Present,
            Ok(false) => ProfileKeyState::Absent,
            Err(_) => ProfileKeyState::Unreachable,
        },
        Err(_) => ProfileKeyState::Unreachable,
    }
}

/// Reads a secret stored by an older version under its own keychain item.
/// Only used to migrate those away; nothing writes items like this any more.
pub fn legacy_blob(account: &str) -> Option<Vec<u8>> {
    load(account)
}

/// Removes a legacy per-vault item once its contents have been rewritten
/// into the plist.
pub fn forget_legacy_blob(account: &str) {
    purge(account);
}


