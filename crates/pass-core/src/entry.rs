//! Entry codec: first line is the password, subsequent `key: value` lines,
//! `otpauth://` lines per pass-otp.
//!
//! Hard gate (section 3 of the plan): byte-faithful rewriting. An entry is
//! stored as its raw bytes; parsed views borrow from them, and serializing an
//! unmodified entry returns the identical bytes. Unknown lines are preserved
//! verbatim, ordering untouched. Never normalize line endings or trailing
//! newlines. Every edit operation below touches only the bytes of the thing
//! being edited.

/// A decrypted entry, held as raw bytes. Parsing produces views; only an
/// explicit field edit rewrites bytes, and it rewrites nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    raw: Vec<u8>,
}

/// A parsed `key: value` view into an entry line. Byte offsets refer to the
/// entry's raw buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field<'a> {
    pub key: &'a str,
    pub value: &'a str,
}

const OTPAUTH_PREFIX: &[u8] = b"otpauth://";

impl Entry {
    pub fn from_bytes(raw: Vec<u8>) -> Self {
        Entry { raw }
    }

    /// Build a new entry from a password (no trailing newline is added when
    /// `password` is the whole content; callers append fields as needed).
    pub fn from_password(password: &[u8]) -> Self {
        let mut raw = password.to_vec();
        raw.push(b'\n');
        Entry { raw }
    }

    /// Byte-identical serialization: the round-trip guarantee.
    pub fn to_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// The password: everything on the first line, excluding the newline.
    /// An empty entry yields an empty password, matching `pass show`.
    pub fn password(&self) -> &[u8] {
        match self.raw.iter().position(|&b| b == b'\n') {
            Some(idx) => &self.raw[..idx],
            None => &self.raw,
        }
    }

    /// Replace the first line only; every byte after the first newline is
    /// untouched. Mirrors `pass generate --in-place`.
    pub fn set_password(&mut self, new_password: &[u8]) {
        match self.raw.iter().position(|&b| b == b'\n') {
            Some(idx) => {
                let tail = self.raw.split_off(idx); // tail starts with '\n'
                self.raw = new_password.to_vec();
                self.raw.extend_from_slice(&tail);
            }
            None => {
                self.raw = new_password.to_vec();
            }
        }
    }

    /// Lines after the first, split on the *first* `": "` or `":"`, matching
    /// how pass ecosystem tools read `key: value` metadata. Lines without a
    /// colon, and `otpauth://` lines, are not fields.
    pub fn fields(&self) -> Vec<Field<'_>> {
        let mut out = Vec::new();
        for line in self.lines().skip(1) {
            let Ok(text) = std::str::from_utf8(line) else {
                continue;
            };
            if text.starts_with("otpauth://") {
                continue;
            }
            if let Some((key, value)) = text.split_once(':') {
                out.push(Field {
                    key: key.trim_end(),
                    value: value.strip_prefix(' ').unwrap_or(value),
                });
            }
        }
        out
    }

    /// First `otpauth://` line, if any, line 1 included. This is
    /// `pass otp code`'s rule: it scans every line of the plaintext and the
    /// first match wins, so an entry created by `pass otp insert` (whose only
    /// content is the URI) resolves here exactly as it does there. A `\r`
    /// left by a CRLF editor is not part of the URI and is dropped.
    pub fn otpauth(&self) -> Option<&str> {
        let (start, end) = self.otpauth_span()?;
        std::str::from_utf8(&self.raw[start..end]).ok()
    }

    /// True when the password line itself is the `otpauth://` URI, which is
    /// what `pass otp insert` writes for a brand-new entry. `password()` still
    /// returns that line, because that is what `pass show` prints; callers
    /// use this to decide how to present the entry.
    pub fn is_otp_only(&self) -> bool {
        self.raw.starts_with(OTPAUTH_PREFIX)
    }

    /// Set the entry's `otpauth://` URI. If a URI line exists (any line,
    /// first match, line 1 included), only that line's text is replaced: its
    /// line ending, `\r` included, is kept. If none exists, a missing final
    /// newline is supplied (the same single byte `set_field` may add) and
    /// `uri` is appended as its own line. This is `pass otp append` with
    /// `--force`, except that pass-otp rewrites every URI line it finds and
    /// this touches only the first.
    pub fn set_otpauth(&mut self, uri: &str) {
        if let Some((start, end)) = self.otpauth_span() {
            let mut new_raw = Vec::with_capacity(self.raw.len() - (end - start) + uri.len());
            new_raw.extend_from_slice(&self.raw[..start]);
            new_raw.extend_from_slice(uri.as_bytes());
            new_raw.extend_from_slice(&self.raw[end..]);
            self.raw = new_raw;
            return;
        }
        if !self.raw.is_empty() && !self.raw.ends_with(b"\n") {
            self.raw.push(b'\n');
        }
        self.raw.extend_from_slice(uri.as_bytes());
        self.raw.push(b'\n');
    }

    /// Remove the first `otpauth://` line together with its line ending.
    /// Returns false and leaves the bytes untouched when there is no URI, or
    /// when the URI is line 1: deleting the password line would promote the
    /// next line to password, so an OTP-only entry is removed as a whole
    /// (delete the entry), never edited into something else.
    pub fn remove_otpauth(&mut self) -> bool {
        let Some((start, text_end)) = self.otpauth_span() else {
            return false;
        };
        if start == 0 {
            return false;
        }
        let mut end = text_end;
        if end < self.raw.len() && self.raw[end] == b'\r' {
            end += 1;
        }
        if end < self.raw.len() && self.raw[end] == b'\n' {
            end += 1;
        }
        self.raw.drain(start..end);
        true
    }

    /// Set `key` to `value`: rewrites only the value bytes of the first
    /// matching field line (key match is exact on the pre-colon text, after
    /// trailing-space trim). If no such field exists, appends a `key: value`
    /// line at the end; existing bytes are preserved as an exact prefix
    /// (a missing final newline is supplied before appending, which is the
    /// only byte ever added outside the new line itself).
    pub fn set_field(&mut self, key: &str, value: &str) {
        let mut offset = 0usize;
        let mut line_no = 0usize;
        let raw_len = self.raw.len();
        while offset < raw_len {
            let end = self.raw[offset..]
                .iter()
                .position(|&b| b == b'\n')
                .map(|i| offset + i)
                .unwrap_or(raw_len);
            if line_no > 0 {
                if let Ok(text) = std::str::from_utf8(&self.raw[offset..end]) {
                    if !text.starts_with("otpauth://") {
                        if let Some((k, v)) = text.split_once(':') {
                            if k.trim_end() == key {
                                // Preserve the key text and the colon exactly;
                                // keep one space unless the old value had none.
                                let colon = offset + k.len(); // index of ':'
                                let value_start = if v.starts_with(' ') {
                                    colon + 2
                                } else {
                                    colon + 1
                                };
                                let mut new_raw =
                                    Vec::with_capacity(raw_len - (end - value_start) + value.len());
                                new_raw.extend_from_slice(&self.raw[..value_start]);
                                new_raw.extend_from_slice(value.as_bytes());
                                new_raw.extend_from_slice(&self.raw[end..]);
                                self.raw = new_raw;
                                return;
                            }
                        }
                    }
                }
            }
            if end == raw_len {
                break;
            }
            offset = end + 1;
            line_no += 1;
        }
        // Append.
        if !self.raw.is_empty() && !self.raw.ends_with(b"\n") {
            self.raw.push(b'\n');
        }
        self.raw.extend_from_slice(key.as_bytes());
        self.raw.extend_from_slice(b": ");
        self.raw.extend_from_slice(value.as_bytes());
        self.raw.push(b'\n');
    }

    /// Append a `key: value` line even when the key already exists (a second
    /// passkey is a second line). Existing bytes stay an exact prefix; a
    /// missing final newline is supplied first, as in `set_field`.
    pub fn append_field(&mut self, key: &str, value: &str) {
        if !self.raw.is_empty() && !self.raw.ends_with(b"\n") {
            self.raw.push(b'\n');
        }
        self.raw.extend_from_slice(key.as_bytes());
        self.raw.extend_from_slice(b": ");
        self.raw.extend_from_slice(value.as_bytes());
        self.raw.push(b'\n');
    }

    /// Remove the first field line after line 1 whose key is `key` and
    /// whose value satisfies `matches`, together with its line ending.
    /// Returns false and leaves the bytes untouched when nothing matches.
    /// Line 1 is the password and is never removed.
    pub fn remove_field_where(&mut self, key: &str, matches: impl Fn(&str) -> bool) -> bool {
        let mut offset = 0usize;
        let mut line_no = 0usize;
        let raw_len = self.raw.len();
        while offset < raw_len {
            let end = self.raw[offset..]
                .iter()
                .position(|&b| b == b'\n')
                .map(|i| offset + i)
                .unwrap_or(raw_len);
            if line_no > 0 {
                if let Ok(text) = std::str::from_utf8(&self.raw[offset..end]) {
                    let text = text.strip_suffix('\r').unwrap_or(text);
                    if let Some((k, v)) = text.split_once(':') {
                        let v = v.strip_prefix(' ').unwrap_or(v);
                        if !text.starts_with("otpauth://") && k.trim_end() == key && matches(v) {
                            let stop = if end < raw_len { end + 1 } else { end };
                            self.raw.drain(offset..stop);
                            return true;
                        }
                    }
                }
            }
            if end == raw_len {
                break;
            }
            offset = end + 1;
            line_no += 1;
        }
        false
    }

    /// Make the field lines for `key` hold exactly `values`, in order
    /// (3.0: several `url:` lines on one entry). Does nothing, byte for
    /// byte, when they already do, spaces around a value aside. Otherwise the lines that exist keep
    /// their place and their key text and take the new values in order,
    /// surplus lines are removed, and further values are appended at the
    /// end as `key: value`. Blank values are dropped and a value is one
    /// line: anything after a line break is not written. Other lines
    /// keep their bytes and their order. Line 1 is never touched.
    pub fn set_field_values(&mut self, key: &str, values: &[&str]) {
        let wanted: Vec<&str> = values
            .iter()
            .map(|v| v.split(['\n', '\r']).next().unwrap_or("").trim())
            .filter(|v| !v.is_empty())
            .collect();
        let current: Vec<&str> = self
            .fields()
            .into_iter()
            .filter(|f| f.key == key)
            .map(|f| f.value.trim())
            .collect();
        if current == wanted {
            return;
        }
        let mut out: Vec<u8> = Vec::with_capacity(self.raw.len() + 16);
        let raw_len = self.raw.len();
        let mut offset = 0usize;
        let mut line_no = 0usize;
        let mut next = 0usize;
        while offset < raw_len {
            let end = self.raw[offset..]
                .iter()
                .position(|&b| b == b'\n')
                .map(|i| offset + i)
                .unwrap_or(raw_len);
            let stop = if end < raw_len { end + 1 } else { end };
            let line = &self.raw[offset..end];
            let mut handled = false;
            if line_no > 0 {
                if let Ok(text) = std::str::from_utf8(line) {
                    if !text.starts_with("otpauth://") {
                        if let Some((k, v)) = text.split_once(':') {
                            if k.trim_end() == key {
                                handled = true;
                                if let Some(value) = wanted.get(next) {
                                    // The key text and the colon stay as
                                    // they are; one space unless the old
                                    // value had none. A CRLF line keeps
                                    // its carriage return.
                                    out.extend_from_slice(k.as_bytes());
                                    out.push(b':');
                                    if v.starts_with(' ') || v.trim_end_matches('\r').is_empty() {
                                        out.push(b' ');
                                    }
                                    out.extend_from_slice(value.as_bytes());
                                    if v.ends_with('\r') {
                                        out.push(b'\r');
                                    }
                                    out.extend_from_slice(&self.raw[end..stop]);
                                    next += 1;
                                }
                            }
                        }
                    }
                }
            }
            if !handled {
                out.extend_from_slice(&self.raw[offset..stop]);
            }
            offset = stop;
            line_no += 1;
        }
        self.raw = out;
        for value in &wanted[next.min(wanted.len())..] {
            self.append_field(key, value);
        }
    }

    /// Notes (3.0): the lines after the first that are neither a
    /// `key: value` field nor an `otpauth://` line, which is the free text
    /// `pass insert -m` users put under the password. Returned joined with
    /// `\n`, without a `\r` from a CRLF editor and without blank lines at
    /// either end. A line with a colon in it is a field, not a note; that
    /// is the price of keeping notes as plain lines every pass tool shows.
    pub fn notes(&self) -> String {
        let mut lines: Vec<&str> = self.lines().skip(1).filter_map(Self::note_text).collect();
        while lines.first().is_some_and(|l| l.trim().is_empty()) {
            lines.remove(0);
        }
        while lines.last().is_some_and(|l| l.trim().is_empty()) {
            lines.pop();
        }
        lines.join("\n")
    }

    /// Replace the notes with `text`. Does nothing, byte for byte, when
    /// `text` is what `notes()` already returns. Otherwise every note line
    /// is removed (blank lines after the first line are notes too) and
    /// `text` is appended at the end, one line per line. Fields, the
    /// `otpauth://` line, the password line and any line that is not valid
    /// UTF-8 keep their bytes and their order. Empty `text` just removes
    /// the notes. An empty entry gets an empty password line first, so a
    /// note never becomes the password.
    pub fn set_notes(&mut self, text: &str) {
        let mut wanted: Vec<&str> = text
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect();
        while wanted.first().is_some_and(|l| l.trim().is_empty()) {
            wanted.remove(0);
        }
        while wanted.last().is_some_and(|l| l.trim().is_empty()) {
            wanted.pop();
        }
        if wanted.join("\n") == self.notes() {
            return;
        }
        let mut out: Vec<u8> = Vec::with_capacity(self.raw.len() + text.len() + 2);
        let raw_len = self.raw.len();
        let mut offset = 0usize;
        let mut line_no = 0usize;
        while offset < raw_len {
            let end = self.raw[offset..]
                .iter()
                .position(|&b| b == b'\n')
                .map(|i| offset + i)
                .unwrap_or(raw_len);
            let stop = if end < raw_len { end + 1 } else { end };
            let is_note = line_no > 0 && Self::note_text(&self.raw[offset..end]).is_some();
            if !is_note {
                out.extend_from_slice(&self.raw[offset..stop]);
            }
            offset = stop;
            line_no += 1;
        }
        if !wanted.is_empty() {
            // An empty entry gets an empty password line; a last line
            // with no newline gets its newline.
            if out.is_empty() || !out.ends_with(b"\n") {
                out.push(b'\n');
            }
            for line in wanted {
                out.extend_from_slice(line.as_bytes());
                out.push(b'\n');
            }
        }
        self.raw = out;
    }

    /// The text of a line when it is a note line: valid UTF-8, no colon,
    /// not an `otpauth://` URI. A trailing `\r` is not part of the text.
    fn note_text(line: &[u8]) -> Option<&str> {
        let text = std::str::from_utf8(line).ok()?;
        let text = text.strip_suffix('\r').unwrap_or(text);
        if text.starts_with("otpauth://") || text.contains(':') {
            return None;
        }
        Some(text)
    }

    /// Byte range of the first `otpauth://` line's text: from the line start
    /// up to, but not including, its `\n` and any `\r` right before it.
    fn otpauth_span(&self) -> Option<(usize, usize)> {
        let raw_len = self.raw.len();
        let mut offset = 0usize;
        loop {
            let end = self.raw[offset..]
                .iter()
                .position(|&b| b == b'\n')
                .map(|i| offset + i)
                .unwrap_or(raw_len);
            let line = &self.raw[offset..end];
            if line.starts_with(OTPAUTH_PREFIX) {
                let text_end = if line.ends_with(b"\r") { end - 1 } else { end };
                return Some((offset, text_end));
            }
            if end == raw_len {
                return None;
            }
            offset = end + 1;
        }
    }

    fn lines(&self) -> impl Iterator<Item = &[u8]> {
        self.raw.split(|&b| b == b'\n')
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn append_field_keeps_existing_lines() {
        let mut e = Entry::from_bytes(b"pw\npasskey: a".to_vec());
        e.append_field("passkey", "b");
        assert_eq!(e.to_bytes(), b"pw\npasskey: a\npasskey: b\n");
        let mut empty_password = Entry::from_bytes(b"\n".to_vec());
        empty_password.append_field("passkey", "c");
        assert_eq!(empty_password.password(), b"");
        assert_eq!(empty_password.to_bytes(), b"\npasskey: c\n");
    }

    #[test]
    fn remove_field_where_touches_one_line_only() {
        let mut e = Entry::from_bytes(b"pw\r\npasskey: a\r\npasskey: b\r\nurl: x\r\n".to_vec());
        assert!(e.remove_field_where("passkey", |v| v == "b"));
        assert_eq!(e.to_bytes(), b"pw\r\npasskey: a\r\nurl: x\r\n");
        assert!(!e.remove_field_where("passkey", |v| v == "zzz"));
        let mut first = Entry::from_bytes(b"passkey: a\n".to_vec());
        assert!(
            !first.remove_field_where("passkey", |_| true),
            "line 1 is the password"
        );
        let mut last = Entry::from_bytes(b"pw\npasskey: a".to_vec());
        assert!(last.remove_field_where("passkey", |_| true));
        assert_eq!(last.to_bytes(), b"pw\n");
    }
    use super::*;

    #[test]
    fn notes_are_the_plain_lines() {
        let e = Entry::from_bytes(
            b"pw\nusername: kevin\n\nfirst line\nsecond line\r\n\notpauth://totp/x?secret=AAAA\nurl: example.com\nlast\n\n"
                .to_vec(),
        );
        assert_eq!(e.notes(), "first line\nsecond line\n\nlast");
        assert_eq!(
            Entry::from_bytes(b"pw\nusername: kevin\n".to_vec()).notes(),
            ""
        );
        assert_eq!(Entry::from_bytes(b"only a password".to_vec()).notes(), "");
        // The first line is the password even when it looks like a note.
        assert_eq!(
            Entry::from_bytes(b"looks like a note\nreal note\n".to_vec()).notes(),
            "real note"
        );
    }

    #[test]
    fn set_notes_touches_only_note_lines() {
        let original =
            b"pw\nusername: kevin\nold note\nurl: example.com\notpauth://totp/x?secret=AAAA\n"
                .to_vec();
        let mut same = Entry::from_bytes(original.clone());
        same.set_notes("old note");
        assert_eq!(
            same.to_bytes(),
            original.as_slice(),
            "unchanged notes change nothing"
        );

        let mut e = Entry::from_bytes(original.clone());
        e.set_notes("new note\nsecond line");
        assert_eq!(
            e.to_bytes(),
            b"pw\nusername: kevin\nurl: example.com\notpauth://totp/x?secret=AAAA\nnew note\nsecond line\n"
        );
        assert_eq!(e.notes(), "new note\nsecond line");
        assert_eq!(e.password(), b"pw");
        assert_eq!(e.fields().len(), 2);

        e.set_notes("");
        assert_eq!(
            e.to_bytes(),
            b"pw\nusername: kevin\nurl: example.com\notpauth://totp/x?secret=AAAA\n"
        );

        let mut bare = Entry::from_bytes(b"pw".to_vec());
        bare.set_notes("a note");
        assert_eq!(bare.to_bytes(), b"pw\na note\n");

        let mut empty = Entry::from_bytes(Vec::new());
        empty.set_notes("a note");
        assert_eq!(empty.to_bytes(), b"\na note\n");
        assert_eq!(empty.password(), b"");

        // CRLF lines that are not notes keep their endings; a binary line
        // is neither read nor removed.
        let mut crlf = Entry::from_bytes(b"pw\r\nurl: x\r\nnote\r\n\xff\xfe\n".to_vec());
        assert_eq!(crlf.notes(), "note");
        crlf.set_notes("other");
        assert_eq!(crlf.to_bytes(), b"pw\r\nurl: x\r\n\xff\xfe\nother\n");
    }

    const URI: &str = "otpauth://totp/Example:kevin?secret=JBSWY3DPEHPK3PXP&issuer=Example";
    const URI2: &str = "otpauth://totp/Other:kevin?secret=NBSWY3DPO5XXE3DE&issuer=Other";

    #[test]
    fn round_trip_is_byte_identical() {
        let cases: &[&[u8]] = &[
            b"hunter2\nusername: kevin\nurl: example.com\n",
            b"no trailing newline",
            b"",
            b"\n\nweird: but preserved\r\n\xff\xfe binary tail",
        ];
        for &raw in cases {
            let entry = Entry::from_bytes(raw.to_vec());
            assert_eq!(entry.to_bytes(), raw);
        }
    }

    #[test]
    fn password_is_first_line() {
        assert_eq!(
            Entry::from_bytes(b"hunter2\nusername: kevin\n".to_vec()).password(),
            b"hunter2"
        );
        assert_eq!(Entry::from_bytes(b"bare".to_vec()).password(), b"bare");
        assert_eq!(Entry::from_bytes(b"".to_vec()).password(), b"");
        assert_eq!(Entry::from_bytes(b"\nsecond\n".to_vec()).password(), b"");
    }

    #[test]
    fn set_password_touches_only_first_line() {
        let tail = b"username: kevin\nnote:   weird   spacing kept\nno colon line\n\ntrailing";
        let mut raw = b"old-pw\n".to_vec();
        raw.extend_from_slice(tail);
        let mut e = Entry::from_bytes(raw);
        e.set_password(b"new-pw!");
        let mut expected = b"new-pw!\n".to_vec();
        expected.extend_from_slice(tail);
        assert_eq!(e.to_bytes(), expected.as_slice());
    }

    #[test]
    fn set_password_no_newline_case() {
        let mut e = Entry::from_bytes(b"only-password".to_vec());
        e.set_password(b"replaced");
        assert_eq!(e.to_bytes(), b"replaced");
    }

    #[test]
    fn fields_parse_and_otpauth_detected() {
        let e = Entry::from_bytes(
            b"pw\nusername: kevin\nurl:example.com\notpauth://totp/x?secret=ABC\nplain line\n"
                .to_vec(),
        );
        let fields = e.fields();
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].key, "username");
        assert_eq!(fields[0].value, "kevin");
        assert_eq!(fields[1].key, "url");
        assert_eq!(fields[1].value, "example.com");
        assert_eq!(e.otpauth(), Some("otpauth://totp/x?secret=ABC"));
        assert!(!e.is_otp_only());
    }

    #[test]
    fn otpauth_on_line_one_is_the_pass_otp_insert_case() {
        // `pass otp insert` writes the URI as the entry's only content.
        let e = Entry::from_bytes(format!("{URI}\n").into_bytes());
        assert_eq!(e.otpauth(), Some(URI));
        assert!(e.is_otp_only());
        assert_eq!(e.password(), URI.as_bytes());
        assert!(e.fields().is_empty());
        // First match wins, line 1 included, when a second URI follows.
        let e = Entry::from_bytes(format!("{URI}\n{URI2}\n").into_bytes());
        assert_eq!(e.otpauth(), Some(URI));
    }

    #[test]
    fn otpauth_drops_a_trailing_cr() {
        let e = Entry::from_bytes(format!("pw\r\n{URI}\r\nurl: x\r\n").into_bytes());
        assert_eq!(e.otpauth(), Some(URI));
    }

    #[test]
    fn otpauth_absent() {
        assert_eq!(Entry::from_bytes(b"pw\nurl: x\n".to_vec()).otpauth(), None);
        assert_eq!(Entry::from_bytes(b"".to_vec()).otpauth(), None);
        assert!(!Entry::from_bytes(b"".to_vec()).is_otp_only());
    }

    #[test]
    fn set_otpauth_replaces_only_the_uri_text() {
        let mut e =
            Entry::from_bytes(format!("pw\nusername: kevin\n{URI}\nnote: keep me\n").into_bytes());
        e.set_otpauth(URI2);
        assert_eq!(
            e.to_bytes(),
            format!("pw\nusername: kevin\n{URI2}\nnote: keep me\n").as_bytes()
        );
        // Line 1 (OTP-only entry) is replaced in place too.
        let mut e = Entry::from_bytes(format!("{URI}\n").into_bytes());
        e.set_otpauth(URI2);
        assert_eq!(e.to_bytes(), format!("{URI2}\n").as_bytes());
        // A CRLF line keeps its CRLF.
        let mut e = Entry::from_bytes(format!("pw\r\n{URI}\r\nurl: x\r\n").into_bytes());
        e.set_otpauth(URI2);
        assert_eq!(
            e.to_bytes(),
            format!("pw\r\n{URI2}\r\nurl: x\r\n").as_bytes()
        );
        // Last line without a trailing newline stays without one.
        let mut e = Entry::from_bytes(format!("pw\n{URI}").into_bytes());
        e.set_otpauth(URI2);
        assert_eq!(e.to_bytes(), format!("pw\n{URI2}").as_bytes());
    }

    #[test]
    fn set_otpauth_appends_when_missing() {
        let mut e = Entry::from_bytes(b"pw\nusername: kevin\n".to_vec());
        e.set_otpauth(URI);
        assert_eq!(
            e.to_bytes(),
            format!("pw\nusername: kevin\n{URI}\n").as_bytes()
        );
        // Missing trailing newline: prefix preserved exactly, one '\n' supplied.
        let mut e = Entry::from_bytes(b"pw\nusername: kevin".to_vec());
        e.set_otpauth(URI);
        assert_eq!(
            e.to_bytes(),
            format!("pw\nusername: kevin\n{URI}\n").as_bytes()
        );
        // An empty entry becomes an OTP-only entry, as `pass otp insert` makes.
        let mut e = Entry::from_bytes(Vec::new());
        e.set_otpauth(URI);
        assert_eq!(e.to_bytes(), format!("{URI}\n").as_bytes());
        assert!(e.is_otp_only());
    }

    #[test]
    fn remove_otpauth_takes_the_line_and_its_ending() {
        let mut e =
            Entry::from_bytes(format!("pw\nusername: kevin\n{URI}\nnote: keep me\n").into_bytes());
        assert!(e.remove_otpauth());
        assert_eq!(e.to_bytes(), b"pw\nusername: kevin\nnote: keep me\n");
        // CRLF line: both bytes of the ending go with it.
        let mut e = Entry::from_bytes(format!("pw\r\n{URI}\r\nurl: x\r\n").into_bytes());
        assert!(e.remove_otpauth());
        assert_eq!(e.to_bytes(), b"pw\r\nurl: x\r\n");
        // Last line without a newline: the newline before it stays, as the
        // terminator of the previous line.
        let mut e = Entry::from_bytes(format!("pw\n{URI}").into_bytes());
        assert!(e.remove_otpauth());
        assert_eq!(e.to_bytes(), b"pw\n");
    }

    #[test]
    fn remove_otpauth_refuses_line_one_and_absence() {
        let original = format!("{URI}\nurl: x\n").into_bytes();
        let mut e = Entry::from_bytes(original.clone());
        assert!(!e.remove_otpauth());
        assert_eq!(e.to_bytes(), original.as_slice());
        let mut e = Entry::from_bytes(b"pw\nurl: x\n".to_vec());
        assert!(!e.remove_otpauth());
        assert_eq!(e.to_bytes(), b"pw\nurl: x\n");
    }

    #[test]
    fn set_field_rewrites_only_value_bytes() {
        let mut e = Entry::from_bytes(
            b"pw\nusername: kevin\nurl: old.example.com\nnote: keep me\n".to_vec(),
        );
        e.set_field("url", "new.example.com");
        assert_eq!(
            e.to_bytes(),
            b"pw\nusername: kevin\nurl: new.example.com\nnote: keep me\n"
        );
        // No-space style preserved:
        let mut e = Entry::from_bytes(b"pw\nurl:tight.example\n".to_vec());
        e.set_field("url", "still.tight");
        assert_eq!(e.to_bytes(), b"pw\nurl:still.tight\n");
    }

    #[test]
    fn set_field_appends_when_missing() {
        let mut e = Entry::from_bytes(b"pw\nexisting: yes\n".to_vec());
        e.set_field("username", "kevin");
        assert_eq!(e.to_bytes(), b"pw\nexisting: yes\nusername: kevin\n");
        // Missing trailing newline: prefix preserved exactly, one '\n' supplied.
        let mut e = Entry::from_bytes(b"pw\nexisting: yes".to_vec());
        e.set_field("username", "kevin");
        assert_eq!(e.to_bytes(), b"pw\nexisting: yes\nusername: kevin\n");
    }

    #[test]
    fn set_field_never_matches_password_line() {
        let mut e = Entry::from_bytes(b"looks: like a field\nreal: field\n".to_vec());
        e.set_field("looks", "changed");
        // First line is the password even when it contains a colon; a new
        // field line is appended instead.
        assert_eq!(
            e.to_bytes(),
            b"looks: like a field\nreal: field\nlooks: changed\n"
        );
    }

    #[test]
    fn set_field_never_touches_the_otpauth_line() {
        // A field edit next to a URI leaves the URI's bytes alone, and a key
        // that happens to be `otpauth` is a field, not the URI.
        let mut e = Entry::from_bytes(format!("pw\n{URI}\nurl: a\n").into_bytes());
        e.set_field("url", "b");
        assert_eq!(e.to_bytes(), format!("pw\n{URI}\nurl: b\n").as_bytes());
        e.set_field("otpauth", "not a uri");
        assert_eq!(
            e.to_bytes(),
            format!("pw\n{URI}\nurl: b\notpauth: not a uri\n").as_bytes()
        );
        assert_eq!(e.otpauth(), Some(URI));
    }

    fn urls(e: &Entry) -> Vec<String> {
        e.fields()
            .into_iter()
            .filter(|f| f.key == "url")
            .map(|f| f.value.to_owned())
            .collect()
    }

    #[test]
    fn set_field_values_that_match_change_no_byte() {
        let raw = b"pw\nurl:a.example\nuser: k\nurl:  b.example\nlast".to_vec();
        let mut e = Entry::from_bytes(raw.clone());
        e.set_field_values("url", &["a.example", " b.example"]);
        assert_eq!(e.to_bytes(), raw.as_slice());
    }

    #[test]
    fn set_field_values_rewrites_in_place_then_appends() {
        let mut e =
            Entry::from_bytes(b"pw\nurl: a\nuser: k\nURL : keep\nurl:b\nnote line\n".to_vec());
        e.set_field_values("url", &["one", "two", "three", "", "  "]);
        assert_eq!(
            e.to_bytes(),
            b"pw\nurl: one\nuser: k\nURL : keep\nurl:two\nnote line\nurl: three\n"
        );
        assert_eq!(urls(&e), ["one", "two", "three"]);
    }

    #[test]
    fn set_field_values_removes_surplus_lines_and_can_remove_all() {
        let mut e = Entry::from_bytes(b"pw\nurl: a\nuser: k\nurl: b\nurl: c".to_vec());
        e.set_field_values("url", &["only"]);
        assert_eq!(e.to_bytes(), b"pw\nurl: only\nuser: k\n");
        e.set_field_values("url", &[]);
        assert_eq!(e.to_bytes(), b"pw\nuser: k\n");
        e.set_field_values("url", &["back"]);
        assert_eq!(e.to_bytes(), b"pw\nuser: k\nurl: back\n");
    }

    #[test]
    fn set_field_values_leaves_line_one_the_code_and_crlf_alone() {
        let mut e = Entry::from_bytes(
            format!("url: not a field\r\nurl: a\r\n{URI}\r\npasskey: x\r\n").into_bytes(),
        );
        e.set_field_values("url", &["b\nsmuggled: line"]);
        assert_eq!(
            e.to_bytes(),
            format!("url: not a field\r\nurl: b\r\n{URI}\r\npasskey: x\r\n").as_bytes()
        );
    }
}
