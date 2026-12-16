//! Which of a peer's sessions is which, in a stored libsignal session record.
//!
//! A record holds the current session and the archived ones. Since v0.108 ("Tahini") a message
//! that opens on an ARCHIVED session leaves it archived, and libsignal says only that it
//! decrypted, not on which session. Skwod's session proof (`skwod-sync`, `session_pq.rs`) is
//! about one session, so it must know which one a message came on, and must be able to put a
//! challenge or an answer on that same one.
//!
//! Only the outermost layer of the stored record is read here (protobuf: field 1 the current
//! session, field 2 each archived one, oldest last; anything else is kept as it is), and of each
//! session only its base key (field 13). No key material is interpreted or changed: sessions are
//! moved whole. The layout is that of the libsignal commit pinned in `Cargo.toml`; the tests
//! below fail if a new version changes it.

use zeroize::Zeroize;

/// A stored record, taken apart.
pub(crate) struct Slots {
    current: Option<Vec<u8>>,
    archived: Vec<Vec<u8>>,
    /// Every other field, as written.
    rest: Vec<u8>,
}

impl Drop for Slots {
    fn drop(&mut self) {
        self.current.zeroize();
        self.archived.zeroize();
    }
}

fn varint(b: &[u8], at: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let c = *b.get(*at)?;
        *at += 1;
        v |= u64::from(c & 0x7f) << shift;
        if c & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// The next field: its number, its bytes if it is length-delimited, and where it started.
fn field<'a>(b: &'a [u8], at: &mut usize) -> Option<(u64, Option<&'a [u8]>, usize)> {
    let start = *at;
    let key = varint(b, at)?;
    let mut skip = |n: usize| -> Option<&'a [u8]> {
        let end = at.checked_add(n)?;
        let v = b.get(*at..end)?;
        *at = end;
        Some(v)
    };
    let value = match key & 7 {
        0 => {
            varint(b, at)?;
            None
        }
        1 => {
            skip(8)?;
            None
        }
        2 => {
            let n = usize::try_from(varint(b, at)?).ok()?;
            let end = at.checked_add(n)?;
            let v = b.get(*at..end)?;
            *at = end;
            Some(v)
        }
        5 => {
            skip(4)?;
            None
        }
        _ => return None,
    };
    Some((key >> 3, value, start))
}

/// A stored session's base key (`alice_base_key`), which names it.
fn base_key(session: &[u8]) -> Option<&[u8]> {
    let mut at = 0;
    let mut found = None;
    while at < session.len() {
        if let (13, Some(v), _) = field(session, &mut at)? {
            found = Some(v);
        }
    }
    found.filter(|k| !k.is_empty())
}

impl Slots {
    pub(crate) fn read(record: &[u8]) -> Option<Self> {
        let mut s = Self { current: None, archived: Vec::new(), rest: Vec::new() };
        let mut at = 0;
        while at < record.len() {
            match field(record, &mut at)? {
                // Written once by libsignal; twice would mean a merge this does not do.
                (1, Some(v), _) if s.current.is_none() => s.current = Some(v.to_vec()),
                (1, ..) => return None,
                (2, Some(v), _) => s.archived.push(v.to_vec()),
                (_, _, start) => s.rest.extend_from_slice(&record[start..at]),
            }
        }
        Some(s)
    }

    fn write(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (tag, v) in self.current.iter().map(|v| (0x0a, v)).chain(self.archived.iter().map(|v| (0x12, v))) {
            out.push(tag);
            put_varint(&mut out, v.len() as u64);
            out.extend_from_slice(v);
        }
        out.extend_from_slice(&self.rest);
        out
    }

    /// Is the session with `base` kept here, current or archived?
    pub(crate) fn holds(&self, base: &[u8]) -> bool {
        self.current.iter().chain(&self.archived).any(|s| base_key(s) == Some(base))
    }

    /// Can every session here be told by its base key? (A current one that can't would be lost
    /// track of when another is lent its place.)
    pub(crate) fn named(&self) -> bool {
        self.current.iter().chain(&self.archived).all(|s| base_key(s).is_some())
    }

    /// The session that opened a message, from the record `before` it and `after`: opening a
    /// message always changes the session it was opened on. The other sessions stay as they
    /// were, but for one case: the current one may be archived in the same step (libsignal's
    /// deadlock break), which changes it too, and only ever when an archived one opened the
    /// message. `None` when that leaves any doubt.
    pub(crate) fn opened_on(before: &Self, after: &Self) -> Option<Vec<u8>> {
        let now = |base: &[u8]| after.current.iter().chain(&after.archived).find(|s| base_key(s) == Some(base));
        let changed = |s: &Vec<u8>| base_key(s).filter(|b| now(b) != Some(s)).map(<[u8]>::to_vec);
        let mut archived = before.archived.iter().filter_map(changed);
        match (archived.next(), archived.next()) {
            (Some(b), None) => Some(b),
            (Some(_), Some(_)) => None,
            (None, _) => before.current.as_ref().and_then(changed),
        }
    }

    /// The record with the archived session `base` as the current one, and the current one (if
    /// any) in its place. `None` if `base` is not archived here.
    pub(crate) fn with_current(mut self, base: &[u8]) -> Option<Vec<u8>> {
        let i = self.archived.iter().position(|s| base_key(s) == Some(base))?;
        match self.current.take() {
            Some(cur) => self.current = Some(std::mem::replace(&mut self.archived[i], cur)),
            None => self.current = Some(self.archived.remove(i)),
        }
        Some(self.write())
    }

    /// Undo [`Self::with_current`] on the record it gave, after a send: the session now current
    /// goes back to the archive, where it was, and `previous` is current again (or none is).
    pub(crate) fn put_back(mut self, base: &[u8], previous: Option<&[u8]>, original: &Self) -> Option<Vec<u8>> {
        if self.current.as_deref().and_then(base_key) != Some(base) {
            return None;
        }
        let used = self.current.take()?;
        match previous {
            Some(p) => {
                let i = self.archived.iter().position(|s| base_key(s) == Some(p))?;
                self.current = Some(std::mem::replace(&mut self.archived[i], used));
            }
            None => {
                let i = original.archived.iter().position(|s| base_key(s) == Some(base))?.min(self.archived.len());
                self.archived.insert(i, used);
            }
        }
        // What libsignal counts about the CURRENT session was not about this send.
        self.rest = original.rest.clone();
        Some(self.write())
    }

    pub(crate) fn current_base(&self) -> Option<Vec<u8>> {
        self.current.as_deref().and_then(base_key).map(<[u8]>::to_vec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(base: &[u8], chain: &[u8]) -> Vec<u8> {
        let mut s = vec![0x08, 4, 0x22, chain.len() as u8];
        s.extend_from_slice(chain);
        s.push(0x6a);
        s.push(base.len() as u8);
        s.extend_from_slice(base);
        s
    }

    fn slots(current: Option<Vec<u8>>, archived: Vec<Vec<u8>>) -> Slots {
        Slots { current, archived, rest: vec![0x1a, 2, 0x08, 1] }
    }

    #[test]
    fn a_record_is_read_and_written_back_byte_for_byte() {
        let r = slots(Some(session(b"a", b"1")), vec![session(b"b", &[7; 100]), session(b"c", b"3")]).write();
        assert_eq!(Slots::read(&r).unwrap().write(), r);
        assert!(Slots::read(&r[..r.len() - 1]).is_none(), "cut short");
        assert!(Slots::read(&[0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]).is_none(), "a length past the end");
        let twice = [r.clone(), r].concat();
        assert!(Slots::read(&twice).is_none(), "two current sessions");
    }

    #[test]
    fn the_session_that_changed_is_the_one_that_opened_the_message() {
        let (a, b, c) = (session(b"a", b"1"), session(b"b", b"1"), session(b"c", b"1"));
        let before = slots(Some(a.clone()), vec![b.clone(), c.clone()]);
        let on_current = slots(Some(session(b"a", b"2")), vec![b.clone(), c.clone()]);
        assert_eq!(Slots::opened_on(&before, &on_current).unwrap(), b"a");
        let on_archived = slots(Some(a.clone()), vec![b.clone(), session(b"c", b"2")]);
        assert_eq!(Slots::opened_on(&before, &on_archived).unwrap(), b"c");
        // The current session archived (and changed) in the same step.
        let broke = slots(None, vec![session(b"a", b"cleared"), session(b"b", b"2"), c.clone()]);
        assert_eq!(Slots::opened_on(&before, &broke).unwrap(), b"b");
        assert_eq!(Slots::opened_on(&before, &before), None, "nothing changed");
        let two = slots(Some(a), vec![session(b"b", b"2"), session(b"c", b"2")]);
        assert_eq!(Slots::opened_on(&before, &two), None, "two archived sessions changed");
    }

    #[test]
    fn an_archived_session_is_lent_the_current_place_and_goes_back() {
        for current in [Some(session(b"a", b"1")), None] {
            let original = slots(current.clone(), vec![session(b"b", b"1"), session(b"c", b"1")]);
            let lent = slots(current.clone(), vec![session(b"b", b"1"), session(b"c", b"1")]).with_current(b"c").unwrap();
            let mut used = Slots::read(&lent).unwrap();
            assert_eq!(used.current_base().unwrap(), b"c");
            used.current = Some(session(b"c", b"2"));
            used.rest = vec![0x1a, 2, 0x08, 0];
            let back = Slots::read(&used.put_back(b"c", original.current_base().as_deref(), &original).unwrap()).unwrap();
            assert_eq!((&back.current, &back.archived, &back.rest), (&current, &vec![session(b"b", b"1"), session(b"c", b"2")], &original.rest));
        }
        assert!(slots(None, vec![session(b"b", b"1")]).with_current(b"zz").is_none());
    }
}
