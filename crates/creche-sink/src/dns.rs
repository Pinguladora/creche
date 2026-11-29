//! The question of a DNS query, read from the start of a UDP datagram a guest
//! process sent to port 53 (ADR 0022). The bytes are the process's: anything
//! but a plain query with one question gives no question.

use std::fmt::Write as _;

/// Bytes of a DNS header.
const HEADER: usize = 12;
/// Longest name on the wire, its root byte included (RFC 1035, 2.3.4).
const NAME_MAX: usize = 255;
/// Longest label (RFC 1035, 2.3.4). Larger lengths are compression pointers or
/// reserved label types, which a query's question does not use.
const LABEL_MAX: usize = 63;

/// The question of a query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Question<'a> {
    /// The name as on the wire: length-prefixed labels, then the root byte.
    wire: &'a [u8],
    /// The record type asked for.
    pub qtype: u16,
}

/// The question of `msg`, when it is a standard query (not a response, opcode
/// 0, the reserved Z bit clear) with exactly one question, no answer or
/// authority records, and at most one additional record (EDNS). The name must
/// be plain labels within the lengths RFC 1035 sets.
#[must_use]
pub fn question(msg: &[u8]) -> Option<Question<'_>> {
    let header = msg.get(..HEADER)?;
    let word = |at: usize| {
        header
            .get(at..at + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
    };
    let flags = word(2)?;
    let (response, opcode) = (flags & 0x8000 != 0, (flags >> 11) & 0xf);
    // Z, reserved: zero in every query (RFC 1035, 4.1.1).
    if response || opcode != 0 || flags & 0x0040 != 0 {
        return None;
    }
    if (word(4)?, word(6)?, word(8)?) != (1, 0, 0) || word(10)? > 1 {
        return None;
    }
    let mut at = HEADER;
    loop {
        let len = usize::from(*msg.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        if len > LABEL_MAX {
            return None;
        }
        at += len;
        if at - HEADER > NAME_MAX - 1 {
            return None;
        }
    }
    let wire = msg.get(HEADER..at)?;
    let qtype = msg
        .get(at..at + 4)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))?;
    Some(Question { wire, qtype })
}

impl Question<'_> {
    /// The name in presentation form, without the final dot, "." for the
    /// root. Letters, digits, `-`, `_` and `*` are kept as sent, case included.
    /// Every other byte is escaped as `\DDD` (RFC 1035, 5.1), so the name is
    /// ASCII and shows exactly what was sent.
    #[must_use]
    pub fn name(&self) -> String {
        let mut out = String::with_capacity(self.wire.len());
        let mut rest = self.wire;
        while let Some((&len, tail)) = rest.split_first() {
            let Some((label, next)) = tail.split_at_checked(usize::from(len)) else {
                break;
            };
            if label.is_empty() {
                break;
            }
            if !out.is_empty() {
                out.push('.');
            }
            for &b in label {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'*') {
                    out.push(char::from(b));
                } else {
                    let _ = write!(out, "\\{b:03}");
                }
            }
            rest = next;
        }
        if out.is_empty() {
            out.push('.');
        }
        out
    }

    /// The type's mnemonic for common ones, else `TYPEn` (RFC 3597).
    #[must_use]
    pub fn type_name(&self) -> String {
        let known = match self.qtype {
            1 => "A",
            2 => "NS",
            5 => "CNAME",
            6 => "SOA",
            12 => "PTR",
            15 => "MX",
            16 => "TXT",
            28 => "AAAA",
            33 => "SRV",
            35 => "NAPTR",
            64 => "SVCB",
            65 => "HTTPS",
            255 => "ANY",
            n => return format!("TYPE{n}"),
        };
        known.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// A query for `labels` of type `qtype`, as a resolver sends it.
    fn query(labels: &[&[u8]], qtype: u16) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in labels {
            m.push(u8::try_from(l.len()).unwrap());
            m.extend_from_slice(l);
        }
        m.push(0);
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&1_u16.to_be_bytes());
        m
    }

    /// The name and type of a query for `labels` of type `qtype`.
    fn asked(labels: &[&[u8]], qtype: u16) -> (String, String) {
        let m = query(labels, qtype);
        let q = question(&m).unwrap();
        (q.name(), q.type_name())
    }

    #[test]
    fn a_plain_query_gives_its_name_and_type() {
        assert_eq!(
            asked(&[b"api", b"Example", b"com"], 28),
            ("api.Example.com".to_owned(), "AAAA".to_owned())
        );
        assert_eq!(asked(&[], 2), (".".to_owned(), "NS".to_owned()));
        assert_eq!(asked(&[b"_dns", b"x"], 4242).1, "TYPE4242");
    }

    #[test]
    fn other_bytes_in_a_label_are_escaped() {
        assert_eq!(
            asked(&[b"a.b\\c", b"\x00\xff \"", b"*"], 16).0,
            "a\\046b\\092c.\\000\\255\\032\\034.*"
        );
    }

    #[test]
    fn the_ad_and_cd_bits_are_allowed() {
        let mut m = query(&[b"example", b"org"], 1);
        m[3] = 0x30;
        assert_eq!(question(&m).unwrap().name(), "example.org");
    }

    #[test]
    fn an_edns_record_after_the_question_is_allowed() {
        let mut m = query(&[b"example", b"org"], 1);
        m[11] = 1;
        m.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        assert_eq!(question(&m).unwrap().name(), "example.org");
    }

    #[test]
    fn responses_other_opcodes_and_other_counts_give_no_question() {
        let good = query(&[b"example", b"org"], 1);
        for (at, value) in [
            (2, 0x81), // a response
            (2, 0x29), // opcode 5, update
            (3, 0x40), // the reserved Z bit
            (5, 2),    // two questions
            (5, 0),    // none
            (7, 1),    // an answer
            (9, 1),    // an authority record
            (11, 2),   // two additional records
        ] {
            let mut m = good.clone();
            m[at] = value;
            assert_eq!(question(&m), None, "byte {at} = {value:#x}");
        }
    }

    #[test]
    fn compression_long_labels_and_long_names_give_no_question() {
        let mut m = query(&[b"example", b"org"], 1);
        m[12] = 0xc0;
        assert_eq!(question(&m), None);
        assert_eq!(question(&query(&[&[b'a'; 64]], 1)), None);
        assert!(question(&query(&[&[b'a'; 63]], 1)).is_some());
        // 4 labels of 63 bytes are 256 wire bytes with the root: one too many.
        let long = [b'a'; 63];
        assert_eq!(question(&query(&[&long, &long, &long, &long], 1)), None);
        let fits = [b'a'; 61];
        assert!(question(&query(&[&long, &long, &long, &fits], 1)).is_some());
        // One byte more: 256 with the root.
        let over = [b'a'; 62];
        assert_eq!(question(&query(&[&long, &long, &long, &over], 1)), None);
    }

    #[test]
    fn a_query_cut_short_gives_no_question() {
        let m = query(&[b"example", b"org"], 1);
        for len in 0..m.len() {
            assert_eq!(question(&m[..len]), None, "{len} bytes");
        }
    }

    proptest! {
        #[test]
        fn any_bytes_give_a_question_or_none_without_panicking(msg in proptest::collection::vec(any::<u8>(), 0..300)) {
            if let Some(q) = question(&msg) {
                let name = q.name();
                prop_assert!(name.is_ascii());
                prop_assert!(name.len() <= 4 * NAME_MAX);
            }
        }

        #[test]
        fn plain_labels_come_back_as_sent(labels in proptest::collection::vec("[a-zA-Z0-9_-]{1,20}", 1..8)) {
            let wire: Vec<&[u8]> = labels.iter().map(String::as_bytes).collect();
            prop_assert_eq!(asked(&wire, 1).0, labels.join("."));
        }
    }
}
