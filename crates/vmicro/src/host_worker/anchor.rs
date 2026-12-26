//! Read-only exact journal-prefix/anchor framing evidence.
//! This does not replay v3 state transitions and is never a dispatch permit.

use crate::Sha256State;
use std::io;

const MAGIC: &[u8; 8] = b"VHTIP003";
const HEADER: usize = 24;
const ROW: usize = 108;
const MAX_EVENTS: usize = 65_536;
const MAX_JOURNAL: usize = 16 * 1024 * 1024;

fn refused() -> io::Error {
    io::Error::other("HOLD: anchored worker dispatch prefix differs")
}

fn hash(bytes: &[u8]) -> [u8; 32] {
    let mut state = Sha256State::new();
    state.update(bytes);
    state.finish_bytes()
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Tip {
    pub(super) index: u32,
    pub(super) journal_sha256: [u8; 32],
    pub(super) frame_sha256: [u8; 32],
    pub(super) anchor_sha256: [u8; 32],
}

/// Verify each exact journal line's length, hash and cumulative prefix against
/// the separately retained anchor row, in order. Semantic v3 replay and the
/// immutable dispatch ticket remain an independent requirement.
pub(super) fn verify(journal: &[u8], anchor: &[u8], installation: [u8; 16]) -> io::Result<Tip> {
    if journal.is_empty()
        || journal.len() > MAX_JOURNAL
        || anchor.len() < HEADER + ROW
        || &anchor[..8] != MAGIC
        || anchor[8..HEADER] != installation
        || installation == [0; 16]
    {
        return Err(refused());
    }
    let (rows, remain) = anchor[HEADER..].as_chunks::<ROW>();
    let body = journal.strip_suffix(b"\n").ok_or_else(refused)?;
    let lines: Vec<_> = body
        .split(|byte| *byte == b'\n')
        .take(MAX_EVENTS + 2)
        .collect();
    if !remain.is_empty() || rows.len() != lines.len() || rows.len() > MAX_EVENTS + 1 {
        return Err(refused());
    }
    let mut previous = hash(&anchor[..HEADER]);
    let mut prefix = Sha256State::new();
    let mut len = 0_usize;
    let mut last = [0; 32];
    let mut index = 0_u32;
    for (i, (row, line)) in rows.iter().zip(lines).enumerate() {
        if line.is_empty() {
            return Err(refused());
        }
        len = len.checked_add(line.len() + 1).ok_or_else(refused)?;
        index = u32::try_from(i).map_err(io::Error::other)?;
        last = hash(line);
        prefix.update(line);
        prefix.update(b"\n");
        if row[..4] != index.to_be_bytes()
            || row[4..12] != (len as u64).to_be_bytes()
            || row[12..44] != last
            || row[44..76] != prefix.clone().finish_bytes()
            || row[76..] != previous
        {
            return Err(refused());
        }
        previous = hash(row);
    }
    if len != journal.len() {
        return Err(refused());
    }
    Ok(Tip {
        index,
        journal_sha256: hash(journal),
        frame_sha256: last,
        anchor_sha256: hash(anchor),
    })
}

#[cfg(test)]
mod tests {
    use super::{MAGIC, hash, verify};
    fn pair() -> (Vec<u8>, Vec<u8>) {
        let journal = b"header\nframe\n".to_vec();
        let mut anchor = [MAGIC.as_slice(), &[1; 16]].concat();
        let mut previous = hash(&anchor);
        let mut len = 0_usize;
        for (index, line) in [b"header".as_slice(), b"frame"].into_iter().enumerate() {
            len += line.len() + 1;
            let row = [
                (index as u32).to_be_bytes().as_slice(),
                &(len as u64).to_be_bytes(),
                &hash(line),
                &hash(&journal[..len]),
                &previous,
            ]
            .concat();
            previous = hash(&row);
            anchor.extend(row);
        }
        (journal, anchor)
    }
    #[test]
    fn independent_anchor_matches_all_prefix_rows_and_rejects_replacement() {
        let (mut journal, mut anchor) = pair();
        let tip = verify(&journal, &anchor, [1; 16]).unwrap();
        assert_eq!(tip.index, 1);
        assert_eq!(tip.frame_sha256, hash(b"frame"));
        journal[7] = b'X';
        assert!(verify(&journal, &anchor, [1; 16]).is_err());
        journal[7] = b'f';
        anchor[24 + 108 + 44] ^= 1;
        assert!(verify(&journal, &anchor, [1; 16]).is_err());
    }
    #[test]
    fn independent_anchor_accepts_bounded_history_larger_than_sixty_four_kib() {
        let mut journal = Vec::new();
        let mut anchor = [MAGIC.as_slice(), &[1; 16]].concat();
        let mut previous = hash(&anchor);
        for index in 0_u32..700 {
            let line = format!("fixture-{index}");
            journal.extend(line.as_bytes());
            journal.push(b'\n');
            let row = [
                index.to_be_bytes().as_slice(),
                &(journal.len() as u64).to_be_bytes(),
                &hash(line.as_bytes()),
                &hash(&journal),
                &previous,
            ]
            .concat();
            previous = hash(&row);
            anchor.extend(row);
        }
        assert!(anchor.len() > 64 * 1024);
        assert_eq!(verify(&journal, &anchor, [1; 16]).unwrap().index, 699);
        anchor[65_536] ^= 1;
        assert!(verify(&journal, &anchor, [1; 16]).is_err());
    }

    #[test]
    fn independent_anchor_refuses_torn_tip_or_wrong_installation() {
        let (journal, mut anchor) = pair();
        assert!(verify(&journal, &anchor, [2; 16]).is_err());
        anchor.pop();
        assert!(verify(&journal, &anchor, [1; 16]).is_err());
        let (journal, anchor) = pair();
        assert!(verify(&journal[..journal.len() - 1], &anchor, [1; 16]).is_err());
    }
}
