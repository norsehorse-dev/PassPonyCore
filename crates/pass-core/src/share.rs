//! Sharing one entry with another person (3.0, PassPonyiOS #6).
//!
//! What travels is an age file, encrypted by the sender's platform engine
//! to a key the receiver made for this one share. This module is the part
//! inside that file: a one-line header naming the entry, then the entry's
//! own bytes, exactly what `pass show` prints. Nothing here encrypts.
//!
//! ```text
//! passpony-entry-v1 web/example.com
//! hunter2
//! username: someone
//! ```
//!
//! So `age -d` with the receive key shows the header and the entry, and a
//! reader that knows nothing of PassPony loses only the first line.
//!
//! Passkey lines are left out unless the sender asks for them: a shared
//! passkey is the same credential in two people's hands.

use crate::entry::Entry;
use crate::passkey::FIELD_KEY as PASSKEY_KEY;

/// The file name ending the apps register for.
pub const FILE_EXTENSION: &str = "passpony-entry";

const HEADER_STEM: &str = "passpony-entry-v";
const VERSION: u32 = 1;
/// The name an entry gets when the header's name cannot be used.
const FALLBACK_NAME: &str = "shared-entry";

/// What a share file holds once decrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedEntry {
    /// The sender's name for the entry, made safe to use as a store path.
    /// A suggestion: the receiver picks the name it is saved under.
    pub name: String,
    pub content: Vec<u8>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ShareError {
    #[error("this is not a shared PassPony entry")]
    NotAShare,
    #[error("this entry was shared by a newer PassPony (format {0})")]
    NewerVersion(u32),
}

/// A name that is one line and a plain relative store path: no control
/// characters, a backslash read as a separator, and no empty, `.` or
/// `..` component.
fn clean_name(name: &str) -> String {
    let parts: Vec<String> = name
        .split(['/', '\\'])
        .map(|part| {
            part.chars()
                .filter(|c| !c.is_control())
                .collect::<String>()
                .trim()
                .to_owned()
        })
        .filter(|part| !part.is_empty() && part != "." && part != "..")
        .collect();
    if parts.is_empty() {
        FALLBACK_NAME.to_owned()
    } else {
        parts.join("/")
    }
}

/// The bytes to encrypt: the header, then the entry. With
/// `include_passkeys` false every `passkey:` line is removed first and
/// nothing else about the entry changes.
pub fn pack(name: &str, content: &[u8], include_passkeys: bool) -> Vec<u8> {
    let mut entry = Entry::from_bytes(content.to_vec());
    if !include_passkeys {
        while entry.remove_field_where(PASSKEY_KEY, |_| true) {}
    }
    let mut out = format!("{HEADER_STEM}{VERSION} {}\n", clean_name(name)).into_bytes();
    out.extend_from_slice(entry.to_bytes());
    out
}

/// Read decrypted share bytes back into a name and an entry.
pub fn unpack(payload: &[u8]) -> Result<SharedEntry, ShareError> {
    let end = payload
        .iter()
        .position(|&b| b == b'\n')
        .ok_or(ShareError::NotAShare)?;
    let header = std::str::from_utf8(&payload[..end]).map_err(|_| ShareError::NotAShare)?;
    let header = header.strip_suffix('\r').unwrap_or(header);
    let rest = header
        .strip_prefix(HEADER_STEM)
        .ok_or(ShareError::NotAShare)?;
    let (version, name) = rest.split_once(' ').ok_or(ShareError::NotAShare)?;
    let version: u32 = version.parse().map_err(|_| ShareError::NotAShare)?;
    if version == 0 {
        return Err(ShareError::NotAShare);
    }
    if version > VERSION {
        return Err(ShareError::NewerVersion(version));
    }
    Ok(SharedEntry {
        name: clean_name(name),
        content: payload[end + 1..].to_vec(),
    })
}

/// A file name for the share: the entry's last path component, with
/// anything a file system or a share sheet might trip on replaced, and
/// the PassPony ending.
pub fn file_name(name: &str) -> String {
    let cleaned = clean_name(name);
    let leaf = cleaned.rsplit('/').next().unwrap_or(FALLBACK_NAME);
    let safe: String = leaf
        .chars()
        .map(|c| match c {
            ':' | '*' | '?' | '"' | '<' | '>' | '|' => '-',
            other => other,
        })
        .collect();
    let safe = safe.trim_matches(|c| c == '.' || c == ' ');
    let stem = if safe.is_empty() { FALLBACK_NAME } else { safe };
    format!("{stem}.{FILE_EXTENSION}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENTRY: &[u8] =
        b"hunter2\nusername: someone\npasskey: AAAA\nurl: a.example\npasskey: BBBB\nplain note\n";

    #[test]
    fn a_packed_entry_unpacks_to_the_same_name_and_bytes() {
        let packed = pack("web/example.com", ENTRY, true);
        assert!(packed.starts_with(b"passpony-entry-v1 web/example.com\n"));
        let shared = unpack(&packed).unwrap();
        assert_eq!(shared.name, "web/example.com");
        assert_eq!(shared.content, ENTRY);
    }

    #[test]
    fn passkeys_stay_behind_unless_asked_for() {
        let shared = unpack(&pack("x", ENTRY, false)).unwrap();
        assert_eq!(
            shared.content,
            b"hunter2\nusername: someone\nurl: a.example\nplain note\n"
        );
    }

    #[test]
    fn an_entry_with_no_password_keeps_its_empty_first_line() {
        let shared = unpack(&pack("note", b"\nseed: one two\n", false)).unwrap();
        assert_eq!(shared.content, b"\nseed: one two\n");
        let empty = unpack(&pack("empty", b"", false)).unwrap();
        assert_eq!(empty.content, b"");
    }

    #[test]
    fn names_cannot_climb_out_of_the_store_or_carry_a_second_line() {
        assert_eq!(clean_name("../../etc/passwd"), "etc/passwd");
        assert_eq!(clean_name("/a//b/./c/"), "a/b/c");
        assert_eq!(clean_name("a\nb: injected"), "ab: injected");
        assert_eq!(clean_name("  "), "shared-entry");
        let packed = pack("a\nhunter2", b"pw\n", false);
        let shared = unpack(&packed).unwrap();
        assert_eq!(shared.name, "ahunter2");
        assert_eq!(shared.content, b"pw\n");
        let hostile = unpack(b"passpony-entry-v1 ../..\\x/y\npw\n").unwrap();
        assert_eq!(hostile.name, "x/y");
    }

    #[test]
    fn what_is_not_a_share_is_refused() {
        assert_eq!(
            unpack(b"hunter2\nusername: x\n"),
            Err(ShareError::NotAShare)
        );
        assert_eq!(
            unpack(b"passpony-entry-v1 no newline"),
            Err(ShareError::NotAShare)
        );
        assert_eq!(
            unpack(b"passpony-entry-v1\npw\n"),
            Err(ShareError::NotAShare)
        );
        assert_eq!(
            unpack(b"passpony-entry-vX a\npw\n"),
            Err(ShareError::NotAShare)
        );
        assert_eq!(
            unpack(b"passpony-entry-v0 a\npw\n"),
            Err(ShareError::NotAShare)
        );
        assert_eq!(unpack(b""), Err(ShareError::NotAShare));
    }

    #[test]
    fn a_newer_format_says_so() {
        assert_eq!(
            unpack(b"passpony-entry-v2 a\npw\n"),
            Err(ShareError::NewerVersion(2))
        );
    }

    #[test]
    fn file_names_use_the_leaf_and_the_ending() {
        assert_eq!(file_name("web/example.com"), "example.com.passpony-entry");
        assert_eq!(file_name("work/a:b?c"), "a-b-c.passpony-entry");
        assert_eq!(file_name("../.."), "shared-entry.passpony-entry");
        assert_eq!(file_name("x/..hidden."), "hidden.passpony-entry");
    }
}
