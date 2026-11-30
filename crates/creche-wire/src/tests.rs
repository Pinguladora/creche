extern crate std;

use std::vec;
use std::vec::Vec;

use proptest::prelude::*;

use super::*;

const HDR: usize = size_of::<Header>();

fn header(kind: u16, len: usize) -> Header {
    Header {
        kind,
        len: u16::try_from(len).unwrap(),
        pid: 42,
        ts_ns: 7,
    }
}

/// A record of `len` bytes with `fields` written at their offsets.
fn record(kind: Kind, len: usize, fields: &[(usize, &[u8])]) -> Vec<u8> {
    let mut rec = vec![0; len];
    rec[..HDR].copy_from_slice(header(kind.code(), len).as_bytes());
    for (offset, bytes) in fields {
        rec[*offset..offset + bytes.len()].copy_from_slice(bytes);
    }
    rec
}

fn decode_one(buf: &[u8]) -> Record<'_> {
    let (record, len) = decode(buf).unwrap().unwrap();
    assert_eq!(len, buf.len());
    record
}

#[test]
fn kind_codes_round_trip() {
    for kind in [
        Kind::Exec,
        Kind::Fork,
        Kind::Exit,
        Kind::Connect,
        Kind::OpenWrite,
        Kind::Task,
        Kind::UdpSend,
        Kind::Hello,
        Kind::Heartbeat,
        Kind::Cgroup,
        Kind::Verdict,
        Kind::PolicyApplied,
        Kind::PolicyRefused,
        Kind::Rule,
        Kind::Policy,
    ] {
        assert_eq!(Kind::from_code(kind.code()), Some(kind));
    }
    assert_eq!(Kind::from_code(0), None);
    assert_eq!(Kind::from_code(9), None);
}

/// The context the test task and exec records carry.
const CONTEXT: Context<'static> = Context {
    ppid: 1,
    uid: 1000,
    cgroup_id: 9,
    comm: b"sh",
};

/// The context fields of a record, at the offsets task and exec records share.
fn context_fields(comm: &[u8]) -> [(usize, Vec<u8>); 4] {
    [
        (offset_of!(TaskRecord, ppid), 1_u32.to_ne_bytes().to_vec()),
        (offset_of!(TaskRecord, uid), 1000_u32.to_ne_bytes().to_vec()),
        (
            offset_of!(TaskRecord, cgroup_id),
            9_u64.to_ne_bytes().to_vec(),
        ),
        (offset_of!(TaskRecord, comm), comm.to_vec()),
    ]
}

/// An exec record with `path` and `args` packed after each other.
fn exec(path: &[u8], args: &[u8]) -> Vec<u8> {
    let data = offset_of!(ExecRecord, data);
    let path_len = u16::try_from(path.len()).unwrap().to_ne_bytes();
    let args_len = u16::try_from(args.len()).unwrap().to_ne_bytes();
    let ctx = context_fields(b"sh\0");
    record(
        Kind::Exec,
        data + path.len() + args.len(),
        &[
            (ctx[0].0, &ctx[0].1),
            (ctx[1].0, &ctx[1].1),
            (ctx[2].0, &ctx[2].1),
            (ctx[3].0, &ctx[3].1),
            (offset_of!(ExecRecord, path_len), &path_len),
            (offset_of!(ExecRecord, args_len), &args_len),
            (data, path),
            (data + path.len(), args),
        ],
    )
}

#[test]
fn exec_path_and_args_are_packed() {
    let rec = exec(b"/bin/ls\0", b"ls\0-l\0/tmp\0");
    let r = decode_one(&rec);
    assert_eq!(r.header.pid, 42);
    assert_eq!(
        r.body,
        Body::Exec {
            context: CONTEXT,
            path: b"/bin/ls",
            args: b"ls\0-l\0/tmp",
        }
    );
}

#[test]
fn exec_without_args_or_path() {
    assert_eq!(
        decode_one(&exec(b"/bin/true\0", b"")).body,
        Body::Exec {
            context: CONTEXT,
            path: b"/bin/true",
            args: b""
        }
    );
    assert_eq!(
        decode_one(&exec(b"", b"")).body,
        Body::Exec {
            context: CONTEXT,
            path: b"",
            args: b""
        }
    );
}

#[test]
fn exec_lengths_beyond_the_record_are_truncated() {
    let mut rec = exec(b"/bin/ls\0", b"ls\0");
    rec.pop();
    let len = u16::try_from(rec.len()).unwrap();
    rec[2..4].copy_from_slice(&len.to_ne_bytes());
    assert_eq!(
        decode(&rec),
        Err(DecodeError::Truncated {
            kind: Kind::Exec,
            len,
        })
    );
    for len in [offset_of!(ExecRecord, path_len) + 3, HDR + 4] {
        let rec = record(Kind::Exec, len, &[]);
        assert!(
            matches!(
                decode(&rec),
                Err(DecodeError::Truncated {
                    kind: Kind::Exec,
                    ..
                })
            ),
            "len {len}"
        );
    }
}

/// A task record with its cgroup name cut after the NUL.
fn task(comm: &[u8], cgroup: &[u8]) -> Vec<u8> {
    let at = offset_of!(TaskRecord, cgroup);
    let ctx = context_fields(comm);
    record(
        Kind::Task,
        at + cgroup.len(),
        &[
            (ctx[0].0, &ctx[0].1),
            (ctx[1].0, &ctx[1].1),
            (ctx[2].0, &ctx[2].1),
            (ctx[3].0, &ctx[3].1),
            (at, cgroup),
        ],
    )
}

#[test]
fn task_records_carry_the_context() {
    assert_eq!(
        decode_one(&task(b"sh\0", b"cri-containerd-abc.scope\0")).body,
        Body::Task {
            context: CONTEXT,
            cgroup: b"cri-containerd-abc.scope",
        }
    );
    // A full 16-byte name has no NUL, and the cgroup name may be empty.
    let rec = task(b"0123456789abcdef", b"");
    let r = decode_one(&rec);
    assert!(matches!(
        r.body,
        Body::Task {
            context: Context {
                comm: b"0123456789abcdef",
                ..
            },
            cgroup: b"",
        }
    ));
    let rec = record(Kind::Task, offset_of!(TaskRecord, cgroup) - 1, &[]);
    assert!(matches!(
        decode(&rec),
        Err(DecodeError::Truncated {
            kind: Kind::Task,
            ..
        })
    ));
}

/// An open record whose `path_len` says `path_len` and that carries `path`.
fn open(path_len: usize, path: &[u8]) -> Vec<u8> {
    let off = offset_of!(OpenRecord, path);
    let len = u32::try_from(path_len).unwrap().to_ne_bytes();
    record(
        Kind::OpenWrite,
        off + path.len(),
        &[(offset_of!(OpenRecord, path_len), &len), (off, path)],
    )
}

fn bad_field(rec: &[u8]) -> Result<Option<(Record<'_>, usize)>, DecodeError> {
    Err(DecodeError::BadField {
        kind: Kind::from_code(u16::from_ne_bytes([rec[0], rec[1]])).unwrap(),
        len: u16::from_ne_bytes([rec[2], rec[3]]),
    })
}

#[test]
fn open_write_path() {
    let path = b"/workspace/notes.txt\0";
    assert_eq!(
        decode_one(&open(path.len(), path)).body,
        Body::OpenWrite {
            path: b"/workspace/notes.txt"
        }
    );
    // A failed path lookup sends no path.
    assert_eq!(
        decode_one(&open(0, b"")).body,
        Body::OpenWrite { path: b"" }
    );
    let rec = record(Kind::OpenWrite, offset_of!(OpenRecord, path) - 1, &[]);
    assert!(matches!(
        decode(&rec),
        Err(DecodeError::Truncated {
            kind: Kind::OpenWrite,
            ..
        })
    ));
}

#[test]
fn fields_are_bounded_by_their_maximum() {
    // At the maximum, with a NUL-free path or name.
    let path = [b'p'; PATH_LEN];
    assert_eq!(
        decode_one(&open(PATH_LEN, &path)).body,
        Body::OpenWrite { path: &path }
    );
    let cgroup = [b'c'; CGROUP_LEN];
    assert!(matches!(
        decode_one(&task(b"sh\0", &cgroup)).body,
        Body::Task { cgroup: c, .. } if c == cgroup
    ));
    let args = [b'a'; ARGS_LEN];
    assert!(matches!(
        decode_one(&exec(&path, &args)).body,
        Body::Exec { path: p, args: a, .. } if p == path && a == args
    ));
    // One byte past it.
    let long = [b'x'; PATH_LEN + 1];
    for rec in [
        open(PATH_LEN + 1, &long),
        task(b"sh\0", &long[..=CGROUP_LEN]),
        exec(&long, b""),
        exec(b"/bin/ls\0", &[b'a'; ARGS_LEN + 1]),
    ] {
        assert_eq!(decode(&rec), bad_field(&rec));
    }
}

#[test]
fn open_path_length_must_match_the_record() {
    let path = b"/tmp/y\0";
    for path_len in [0, path.len() - 1, path.len() + 1, PATH_LEN] {
        let rec = open(path_len, path);
        assert_eq!(decode(&rec), bad_field(&rec), "path_len {path_len}");
    }
}

#[test]
fn fork_and_exit() {
    let rec = record(
        Kind::Fork,
        size_of::<ForkRecord>(),
        &[(offset_of!(ForkRecord, ppid), &5_u32.to_ne_bytes())],
    );
    assert_eq!(decode_one(&rec).body, Body::Fork { ppid: 5 });
    let rec = record(Kind::Fork, HDR, &[]);
    assert!(matches!(
        decode(&rec),
        Err(DecodeError::Truncated {
            kind: Kind::Fork,
            ..
        })
    ));

    let code = (-3_i32).to_ne_bytes();
    let rec = record(
        Kind::Exit,
        size_of::<ExitRecord>(),
        &[(offset_of!(ExitRecord, exit_code), &code)],
    );
    assert_eq!(decode_one(&rec).body, Body::Exit { code: -3 });

    let rec = record(Kind::Exit, HDR + 2, &[]);
    assert!(matches!(
        decode(&rec),
        Err(DecodeError::Truncated {
            kind: Kind::Exit,
            ..
        })
    ));
}

fn connect(family: u16, daddr: [u8; 16], port: u16) -> Vec<u8> {
    record(
        Kind::Connect,
        size_of::<ConnectRecord>(),
        &[
            (offset_of!(ConnectRecord, family), &family.to_ne_bytes()),
            (offset_of!(ConnectRecord, dport), &port.to_ne_bytes()),
            (offset_of!(ConnectRecord, daddr), &daddr),
        ],
    )
}

#[test]
fn connect_ipv4_ipv6_and_other_families() {
    let mut v4 = [0; 16];
    v4[..4].copy_from_slice(&[10, 43, 0, 10]);
    assert_eq!(
        decode_one(&connect(AF_INET, v4, 53)).body,
        Body::Connect {
            addr: Some(IpAddr::V4(Ipv4Addr::new(10, 43, 0, 10))),
            port: 53,
        }
    );

    let v6 = Ipv6Addr::LOCALHOST.octets();
    assert_eq!(
        decode_one(&connect(AF_INET6, v6, 443)).body,
        Body::Connect {
            addr: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            port: 443,
        }
    );

    assert_eq!(
        decode_one(&connect(1, v4, 9)).body,
        Body::Connect {
            addr: None,
            port: 9
        }
    );
}

fn udp_send(family: u16, daddr: [u8; 16], port: u16, payload: &[u8]) -> Vec<u8> {
    let at = offset_of!(UdpSendRecord, payload);
    let len = u16::try_from(payload.len()).unwrap();
    record(
        Kind::UdpSend,
        at + payload.len(),
        &[
            (offset_of!(UdpSendRecord, family), &family.to_ne_bytes()),
            (offset_of!(UdpSendRecord, dport), &port.to_ne_bytes()),
            (offset_of!(UdpSendRecord, daddr), &daddr),
            (offset_of!(UdpSendRecord, payload_len), &len.to_ne_bytes()),
            (at, payload),
        ],
    )
}

#[test]
fn udp_sends_carry_their_destination_and_payload() {
    let mut v4 = [0; 16];
    v4[..4].copy_from_slice(&[10, 43, 0, 10]);
    assert_eq!(
        decode_one(&udp_send(AF_INET, v4, 53, b"query")).body,
        Body::UdpSend {
            addr: Some(IpAddr::V4(Ipv4Addr::new(10, 43, 0, 10))),
            port: 53,
            payload: b"query",
        }
    );
    let v6 = Ipv6Addr::LOCALHOST.octets();
    assert_eq!(
        decode_one(&udp_send(AF_INET6, v6, 443, b"")).body,
        Body::UdpSend {
            addr: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            port: 443,
            payload: b"",
        }
    );
    // The longest payload decodes, one more byte does not.
    let full = [7; DNS_LEN];
    assert!(matches!(
        decode_one(&udp_send(AF_INET, v4, 53, &full)).body,
        Body::UdpSend { payload, .. } if payload.len() == DNS_LEN
    ));
    let over = [7; DNS_LEN + 1];
    assert!(matches!(
        decode(&udp_send(AF_INET, v4, 53, &over)),
        Err(DecodeError::BadField {
            kind: Kind::UdpSend,
            ..
        })
    ));
}

#[test]
fn a_udp_send_whose_lengths_disagree_or_is_cut_short_is_refused() {
    let mut rec = udp_send(AF_INET, [0; 16], 53, b"abcd");
    let at = offset_of!(UdpSendRecord, payload_len);
    rec[at..at + 2].copy_from_slice(&3_u16.to_ne_bytes());
    assert!(matches!(
        decode(&rec),
        Err(DecodeError::BadField {
            kind: Kind::UdpSend,
            ..
        })
    ));
    let short = record(Kind::UdpSend, offset_of!(UdpSendRecord, payload) - 1, &[]);
    assert!(matches!(
        decode(&short),
        Err(DecodeError::Truncated {
            kind: Kind::UdpSend,
            ..
        })
    ));
}

#[test]
fn observer_records_round_trip() {
    let hello = HelloRecord {
        header: Header::for_observer(Kind::Hello, HELLO_LEN, 7, 11),
        version: VERSION,
        flags: HelloFlags::DEDUP.with(HelloFlags::PROCESS_ONLY),
    };
    let r = decode_one(hello.as_bytes());
    assert_eq!(r.header, hello.header);
    assert_eq!(
        r.body,
        Body::Hello {
            version: VERSION,
            flags: hello.flags
        }
    );
    assert!(hello.flags.contains(HelloFlags::DEDUP));
    assert!(!HelloFlags::default().contains(HelloFlags::DEDUP));
    assert_eq!(hello.flags.bits(), 3);

    let hb = HeartbeatRecord {
        header: Header::for_observer(Kind::Heartbeat, HEARTBEAT_LEN, 7, 12),
        ringbuf_drops: 1,
        sent_bytes: 2,
        dropped_bytes: 3,
        rss_kb: 4,
        cpu_ms: 5,
        bpf_run_ns: 6,
        bpf_run_cnt: 7,
    };
    assert_eq!(decode_one(hb.as_bytes()).body, Body::Heartbeat(hb));
}

#[test]
fn observer_headers_carry_their_fields() {
    let h = Header::for_observer(Kind::Hello, HELLO_LEN, 7, 11);
    assert_eq!(
        (h.kind, h.len, h.pid, h.ts_ns),
        (Kind::Hello.code(), HELLO_LEN, 7, 11)
    );
    assert_eq!(
        Header::default(),
        Header {
            kind: 0,
            len: 0,
            pid: 0,
            ts_ns: 0
        }
    );
}

#[test]
fn flags_combine_idempotently() {
    assert_eq!(HelloFlags::DEDUP.with(HelloFlags::DEDUP), HelloFlags::DEDUP);
    assert!(
        HelloFlags::DEDUP
            .with(HelloFlags::PROCESS_ONLY)
            .contains(HelloFlags::DEDUP)
    );
    assert!(!HelloFlags::DEDUP.contains(HelloFlags::PROCESS_ONLY));
}

/// A cgroup record, encoded as the observer does.
fn cgroup(path: &[u8], labels: &[(&[u8], &[u8])]) -> Option<Vec<u8>> {
    let mut out = vec![0; MAX_RECORD_LEN];
    let len = encode_cgroup(42, 7, 9, 1000, path, labels, &mut out)?;
    out.truncate(len);
    Some(out)
}

#[test]
fn cgroup_records_carry_path_owner_and_labels() {
    let rec = cgroup(
        b"/kubepods/pod1/cri-containerd-x.scope/planner",
        &[(b"name", b"planner"), (b"session.id", b"s-1 \xc3\xa9")],
    )
    .unwrap();
    let decoded = decode_one(&rec);
    assert_eq!(decoded.header, header(Kind::Cgroup.code(), rec.len()));
    let Body::Cgroup {
        cgroup_id,
        owner_uid,
        path,
        labels,
    } = decoded.body
    else {
        panic!("{decoded:?}");
    };
    assert_eq!((cgroup_id, owner_uid), (9, 1000));
    assert_eq!(path, b"/kubepods/pod1/cri-containerd-x.scope/planner");
    assert!(!labels.is_empty());
    let labels: Vec<_> = labels.iter().collect();
    assert_eq!(labels, [("name", "planner"), ("session.id", "s-1 \u{e9}")]);
    // No labels at all.
    let rec = cgroup(b"/", &[]).unwrap();
    let Body::Cgroup { path, labels, .. } = decode_one(&rec).body else {
        panic!();
    };
    assert_eq!(
        (path, labels.is_empty(), labels.iter().count()),
        (&b"/"[..], true, 0)
    );
}

#[test]
fn cgroup_records_refuse_what_they_cannot_carry() {
    let long_value = [b'v'; LABEL_VALUE_LEN + 1];
    let keys: Vec<[u8; 2]> = (0..=MAX_LABELS)
        .map(|i| [b'k', b'0' + u8::try_from(i).unwrap()])
        .collect();
    let too_many: Vec<(&[u8], &[u8])> = keys.iter().map(|k| (&k[..], &b"v"[..])).collect();
    for (path, labels) in [
        (&[b'p'; CGROUP_PATH_LEN + 1][..], vec![]),
        (&b"/a\0b"[..], vec![]),
        (&b"/"[..], vec![(&b""[..], &b"v"[..])]),
        (&b"/"[..], vec![(&b"Name"[..], &b"v"[..])]),
        (&b"/"[..], vec![(&b"-a"[..], &b"v"[..])]),
        (&b"/"[..], vec![(&b"a"[..], &b"line\nbreak"[..])]),
        (&b"/"[..], vec![(&b"a"[..], &b"\xff"[..])]),
        (&b"/"[..], vec![(&b"a"[..], &long_value[..])]),
        (&b"/"[..], too_many),
        (
            &b"/"[..],
            vec![
                (&b"role"[..], &b"viewer"[..]),
                (&b"role"[..], &b"admin"[..]),
            ],
        ),
    ] {
        assert_eq!(cgroup(path, &labels), None, "{path:?} {labels:?}");
    }
    assert!(
        cgroup(
            &[b'p'; CGROUP_PATH_LEN],
            &[(b"a", &[b'v'; LABEL_VALUE_LEN])]
        )
        .is_some()
    );
    // An output buffer too short for the record.
    let mut short = [0; 40];
    assert_eq!(
        encode_cgroup(1, 1, 1, 1, b"/a/long/path", &[], &mut short),
        None
    );
}

#[test]
fn the_longest_labels_fill_labels_len_and_the_shortest_record_decodes() {
    let keys: Vec<[u8; LABEL_KEY_LEN]> = (0..MAX_LABELS)
        .map(|i| {
            let mut key = [b'k'; LABEL_KEY_LEN];
            key[0] = b'a' + u8::try_from(i).unwrap();
            key
        })
        .collect();
    let value = [b'v'; LABEL_VALUE_LEN];
    let labels: Vec<(&[u8], &[u8])> = keys.iter().map(|k| (&k[..], &value[..])).collect();
    let rec = cgroup(b"/", &labels).unwrap();
    assert_eq!(rec.len(), size_of::<CgroupPrefix>() + 1 + LABELS_LEN);
    assert!(matches!(
        decode_one(&rec).body,
        Body::Cgroup { path: b"/", labels, .. } if labels.iter().count() == MAX_LABELS
    ));
    // No path and no labels: the prefix alone.
    let bare = cgroup(b"", &[]).unwrap();
    assert_eq!(bare.len(), size_of::<CgroupPrefix>());
    assert!(matches!(
        decode_one(&bare).body,
        Body::Cgroup { path: b"", labels, .. } if labels.is_empty()
    ));
}

#[test]
fn cgroup_records_with_bad_fields_are_corrupt() {
    let good = cgroup(b"/a", &[(b"name", b"x")]).unwrap();
    let at_labels_len = offset_of!(CgroupPrefix, labels_len);
    let at_path_len = offset_of!(CgroupPrefix, path_len);
    let with = |at: usize, value: u16| {
        let mut rec = good.clone();
        rec[at..at + 2].copy_from_slice(&value.to_ne_bytes());
        rec
    };
    // Lengths that do not add up to the record, or exceed their maximum.
    for rec in [
        with(at_labels_len, 6),
        with(at_path_len, 1),
        with(at_path_len, u16::try_from(CGROUP_PATH_LEN + 1).unwrap()),
        with(at_labels_len, u16::try_from(LABELS_LEN + 1).unwrap()),
    ] {
        assert!(
            matches!(
                decode(&rec),
                Err(DecodeError::BadField {
                    kind: Kind::Cgroup,
                    ..
                })
            ),
            "{rec:?}"
        );
    }
    // Labels that are not key and value pairs, or not valid ones.
    let body = size_of::<CgroupPrefix>() + 2;
    for labels in [
        &b"name\0"[..],
        b"name\0x",
        b"Name\0x\0",
        b"n\0\x07\0",
        b"role\0viewer\0role\0admin\0",
    ] {
        let mut rec = good[..body].to_vec();
        rec.extend_from_slice(labels);
        let len = rec.len();
        rec[..HDR].copy_from_slice(header(Kind::Cgroup.code(), len).as_bytes());
        rec[at_labels_len..at_labels_len + 2]
            .copy_from_slice(&u16::try_from(labels.len()).unwrap().to_ne_bytes());
        assert!(
            matches!(decode(&rec), Err(DecodeError::BadField { .. })),
            "{labels:?}"
        );
    }
    // A path over its maximum, though the lengths add up, and one at it.
    let raw = |path_len: usize| {
        let len = size_of::<CgroupPrefix>() + path_len;
        let prefix = CgroupPrefix {
            header: header(Kind::Cgroup.code(), len),
            cgroup_id: 9,
            owner_uid: 0,
            path_len: u16::try_from(path_len).unwrap(),
            labels_len: 0,
        };
        [prefix.as_bytes(), &vec![b'p'; path_len]].concat()
    };
    assert!(matches!(
        decode(&raw(CGROUP_PATH_LEN + 1)),
        Err(DecodeError::BadField { .. })
    ));
    let at_max = raw(CGROUP_PATH_LEN);
    assert!(
        matches!(decode_one(&at_max).body, Body::Cgroup { path, .. } if path.len() == CGROUP_PATH_LEN)
    );
    // Shorter than the fixed part.
    let rec = record(Kind::Cgroup, size_of::<CgroupPrefix>() - 1, &[]);
    assert!(matches!(
        decode(&rec),
        Err(DecodeError::Truncated {
            kind: Kind::Cgroup,
            ..
        })
    ));
}

#[test]
fn the_cgroup_id_is_peeked_from_task_and_exec_records_only() {
    assert_eq!(peek_cgroup_id(&task(b"sh", b"cg")), Some(9));
    assert_eq!(peek_cgroup_id(&exec(b"/bin/sh\0", b"")), Some(9));
    assert_eq!(
        peek_cgroup_id(&record(Kind::Fork, size_of::<ForkRecord>(), &[])),
        None
    );
    assert_eq!(peek_cgroup_id(&cgroup(b"/", &[]).unwrap()), None);
    assert_eq!(peek_cgroup_id(&task(b"sh", b"cg")[..20]), None);
}

#[test]
fn unknown_kinds_are_skipped_by_length() {
    let mut rec = vec![0; HDR + 5];
    rec[..HDR].copy_from_slice(header(999, HDR + 5).as_bytes());
    rec[HDR..].copy_from_slice(b"extra");
    assert_eq!(decode_one(&rec).body, Body::Unknown { body: b"extra" });
}

#[test]
fn incomplete_input_needs_more_bytes() {
    let rec = record(Kind::Fork, size_of::<ForkRecord>(), &[]);
    assert_eq!(decode(&rec[..HDR - 1]), Ok(None));
    assert_eq!(decode(&[]), Ok(None));

    let rec = record(Kind::Exit, size_of::<ExitRecord>(), &[]);
    assert_eq!(decode(&rec[..=HDR]), Ok(None));
}

#[test]
fn out_of_bounds_lengths_are_corrupt() {
    for len in [0, 1, HDR - 1, MAX_RECORD_LEN + 1, usize::from(u16::MAX)] {
        let mut rec = vec![0; HDR];
        let mut h = header(Kind::Fork.code(), HDR);
        h.len = u16::try_from(len).unwrap();
        rec.copy_from_slice(h.as_bytes());
        assert_eq!(
            decode(&rec),
            Err(DecodeError::BadLength { len: h.len }),
            "len {len}"
        );
    }
}

#[test]
fn peek_len_reads_only_the_length_field() {
    let rec = record(Kind::Exit, size_of::<ExitRecord>(), &[]);
    assert_eq!(peek_len(&rec), Some(size_of::<ExitRecord>()));
    // The length field is enough, the rest of the record need not be there.
    assert_eq!(peek_len(&rec[..4]), Some(size_of::<ExitRecord>()));
    assert_eq!(peek_len(&rec[..3]), None);
    assert_eq!(peek_len(&[]), None);
    for len in [0, HDR - 1, MAX_RECORD_LEN + 1] {
        let mut h = header(Kind::Fork.code(), HDR);
        h.len = u16::try_from(len).unwrap();
        assert_eq!(peek_len(h.as_bytes()), None, "len {len}");
    }
    let h = header(Kind::Fork.code(), MAX_RECORD_LEN);
    assert_eq!(peek_len(h.as_bytes()), Some(MAX_RECORD_LEN));
}

#[test]
fn boundary_lengths_are_accepted() {
    let rec = header(500, HDR);
    assert!(decode(rec.as_bytes()).unwrap().is_some());

    let mut rec = vec![0; MAX_RECORD_LEN];
    rec[..HDR].copy_from_slice(header(500, MAX_RECORD_LEN).as_bytes());
    assert_eq!(decode(&rec).unwrap().unwrap().1, MAX_RECORD_LEN);
}

#[test]
fn records_iterator_stops_at_partial_record_and_reports_consumed() {
    let fork = record(Kind::Fork, size_of::<ForkRecord>(), &[]);
    let exit = record(Kind::Exit, size_of::<ExitRecord>(), &[]);
    let mut stream = [fork.as_slice(), exit.as_slice()].concat();
    stream.extend_from_slice(&fork[..10]);

    let mut records = Records::new(&stream);
    assert_eq!((&mut records).count(), 2);
    assert_eq!(records.consumed(), fork.len() + exit.len());
}

#[test]
fn records_iterator_yields_one_error_then_stops() {
    let fork = record(Kind::Fork, size_of::<ForkRecord>(), &[]);
    let mut bad = fork.clone();
    bad[2..4].copy_from_slice(&1_u16.to_ne_bytes());
    let stream = [fork.as_slice(), bad.as_slice(), fork.as_slice()].concat();

    let results: Vec<_> = Records::new(&stream).collect();
    assert_eq!(results.len(), 2);
    assert!(results[0].is_ok());
    assert_eq!(results[1], Err(DecodeError::BadLength { len: 1 }));
}

#[test]
fn errors_display() {
    use std::string::ToString;
    assert_eq!(
        DecodeError::BadLength { len: 3 }.to_string(),
        "record length 3 out of bounds"
    );
    assert_eq!(
        DecodeError::Truncated {
            kind: Kind::Exit,
            len: 20
        }
        .to_string(),
        "Exit record truncated to 20 bytes"
    );
    assert_eq!(
        DecodeError::BadField {
            kind: Kind::Task,
            len: 200
        }
        .to_string(),
        "Task record of 200 bytes has a field out of bounds"
    );
}

#[test]
fn until_nul_and_trailing_nuls() {
    assert_eq!(until_nul(b"ab\0cd"), b"ab");
    assert_eq!(until_nul(b"abc"), b"abc");
    assert_eq!(until_nul(b"\0"), b"");
    assert_eq!(trim_trailing_nuls(b"a\0b\0\0"), b"a\0b");
    assert_eq!(trim_trailing_nuls(b"\0\0"), b"");
    assert_eq!(trim_trailing_nuls(b""), b"");
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic_or_over_consume(buf in proptest::collection::vec(any::<u8>(), 0..8192)) {
        if let Ok(Some((_, len))) = decode(&buf) {
            prop_assert!(len <= buf.len());
            prop_assert!(len >= HDR);
        }
        // peek_len agrees with decode on every record decode accepts.
        if let Ok(Some((_, len))) = decode(&buf) {
            prop_assert_eq!(peek_len(&buf), Some(len));
        }
        let mut records = Records::new(&buf);
        for _ in &mut records {}
        prop_assert!(records.consumed() <= buf.len());
    }

    #[test]
    fn heartbeats_round_trip(values in any::<[u64; 7]>(), pid in any::<u32>(), ts in any::<u64>()) {
        let [a, b, c, d, e, f, g] = values;
        let hb = HeartbeatRecord {
            header: Header::for_observer(Kind::Heartbeat, HEARTBEAT_LEN, pid, ts),
            ringbuf_drops: a, sent_bytes: b, dropped_bytes: c, rss_kb: d, cpu_ms: e, bpf_run_ns: f, bpf_run_cnt: g,
        };
        let stream = [hb.as_bytes(), hb.as_bytes()].concat();
        let mut records = Records::new(&stream);
        for record in &mut records {
            prop_assert_eq!(record.unwrap().body, Body::Heartbeat(hb));
        }
        prop_assert_eq!(records.consumed(), stream.len());
    }

    #[test]
    fn cgroup_records_round_trip(
        path in "/[a-z0-9/._-]{0,200}",
        labels in proptest::collection::btree_map("[a-z0-9][a-z0-9_.-]{0,30}[a-z0-9]", "[^\\p{Cc}]{0,40}", 0..=MAX_LABELS),
    ) {
        let labels: Vec<(&[u8], &[u8])> = labels
            .iter()
            .filter(|(_, v)| v.len() <= LABEL_VALUE_LEN)
            .map(|(k, v)| (k.as_bytes(), v.as_bytes()))
            .collect();
        let rec = cgroup(path.as_bytes(), &labels).unwrap();
        let Body::Cgroup { path: got, labels: got_labels, .. } = decode_one(&rec).body else {
            panic!();
        };
        prop_assert_eq!(got, path.as_bytes());
        let got_labels: Vec<(&[u8], &[u8])> =
            got_labels.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())).collect();
        prop_assert_eq!(got_labels, labels);
    }

    #[test]
    fn open_paths_round_trip(path in "/[a-z0-9/._-]{0,200}") {
        let mut bytes = path.clone().into_bytes();
        bytes.push(0);
        let rec = open(bytes.len(), &bytes);
        prop_assert_eq!(decode_one(&rec).body, Body::OpenWrite { path: path.as_bytes() });
    }

    #[test]
    fn exec_records_round_trip(path in "/[a-z0-9/._-]{0,200}", args in proptest::collection::vec("[a-z0-9-]{1,20}", 0..10)) {
        let mut p = path.clone().into_bytes();
        p.push(0);
        let a: Vec<u8> = args.iter().flat_map(|s| s.bytes().chain([0])).collect();
        let joined = args.join("\0");
        let rec = exec(&p, &a);
        prop_assert_eq!(
            decode_one(&rec).body,
            Body::Exec { context: CONTEXT, path: path.as_bytes(), args: joined.as_bytes() }
        );
    }
}

#[test]
fn encoded_task_records_decode_to_their_fields() {
    let mut out = [0; MAX_RECORD_LEN];
    let header = Header::for_observer(Kind::Exit, 0, 42, 7);
    let context = |comm| Context {
        ppid: 1,
        uid: 1000,
        cgroup_id: 9,
        comm,
    };
    let len = encode_task(header, &context(b"sh"), b"planner", &mut out).unwrap();
    let rec = decode_one(&out[..len]);
    assert_eq!(
        (rec.header.kind, rec.header.pid, rec.header.ts_ns),
        (Kind::Task.code(), 42, 7)
    );
    let Body::Task {
        context: got,
        cgroup,
    } = rec.body
    else {
        panic!("not a task record");
    };
    assert_eq!(
        (got.ppid, got.uid, got.cgroup_id, got.comm, cgroup),
        (1, 1000, 9, &b"sh"[..], &b"planner"[..])
    );
    // Names longer than their fields are cut, still NUL-terminated.
    let len = encode_task(header, &context(&[b'c'; 40]), &[b'g'; 200], &mut out).unwrap();
    let Body::Task {
        context: got,
        cgroup,
    } = decode_one(&out[..len]).body
    else {
        panic!("not a task record");
    };
    assert_eq!(
        (got.comm.len(), cgroup.len()),
        (COMM_LEN - 1, CGROUP_LEN - 1)
    );
    // Too short an output.
    assert_eq!(
        encode_task(header, &context(b"a"), b"b", &mut [0; 20]),
        None
    );
}

mod policy_records {
    use super::*;
    use crate::policy::*;
    use core::net::Ipv4Addr;

    fn net(addr: IpAddr, prefix_bits: u8, port_lo: u16, port_hi: u16) -> Rule<'static> {
        Rule {
            action: Action::Deny,
            target: Target::Connect,
            matcher: Matcher::Net {
                addr,
                prefix_bits,
                port_lo,
                port_hi,
            },
        }
    }

    fn path(target: Target, path: &'static [u8]) -> Rule<'static> {
        Rule {
            action: Action::Allow,
            target,
            matcher: Matcher::Path(path),
        }
    }

    fn encoded_rule(rule: &Rule<'_>) -> Option<Vec<u8>> {
        let mut out = [0; MAX_RECORD_LEN];
        encode_rule(rule, &mut out).map(|len| out[..len].to_vec())
    }

    #[test]
    fn rules_round_trip() {
        let v6 = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
        for rule in [
            path(Target::Exec, b"/usr/bin/"),
            path(Target::Open, b"/etc/shadow"),
            net(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8, 0, u16::MAX),
            net(v6, 128, 443, 443),
        ] {
            let bytes = encoded_rule(&rule).unwrap();
            let rec = decode_one(&bytes);
            assert_eq!(rec.header.kind, Kind::Rule.code());
            assert_eq!(rec.body, Body::Rule(rule));
        }
    }

    #[test]
    fn invalid_rules_are_not_encoded() {
        let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for rule in [
            path(Target::Exec, b"bin/sh"),
            path(Target::Exec, b"/usr/../bin/sh"),
            path(Target::Open, b"/a\0b"),
            path(Target::Open, b""),
            path(Target::Open, &[b'/'; PATH_LEN]),
            net(v4, 33, 0, 1),
            net(v4, 8, 2, 1),
            Rule {
                target: Target::Connect,
                ..path(Target::Exec, b"/bin/sh")
            },
            Rule {
                target: Target::Exec,
                ..net(v4, 8, 0, 1)
            },
        ] {
            assert_eq!(encoded_rule(&rule), None, "{rule:?}");
        }
    }

    #[test]
    fn invalid_rule_records_are_corrupt() {
        let good = encoded_rule(&path(Target::Exec, b"/bin/sh")).unwrap();
        let mut bad_action = good.clone();
        bad_action[offset_of!(RulePrefix, action)] = 3;
        let mut bad_target = good.clone();
        bad_target[offset_of!(RulePrefix, target)] = 9;
        let mut reserved = good.clone();
        reserved[offset_of!(RulePrefix, reserved)] = 1;
        let mut relative = good.clone();
        relative[size_of::<RulePrefix>()] = b'x';
        for rec in [bad_action, bad_target, reserved, relative] {
            assert!(
                matches!(decode(&rec), Err(DecodeError::BadField { .. })),
                "{rec:?}"
            );
        }
        // Cut inside the fixed part.
        let mut short = good[..20].to_vec();
        short[2..4].copy_from_slice(&20_u16.to_ne_bytes());
        assert!(matches!(decode(&short), Err(DecodeError::Truncated { .. })));
    }

    fn policy(scope: &'static [u8]) -> Policy<'static> {
        Policy {
            default: Action::Deny,
            mode: Mode::Audit,
            flags: PolicyFlags::REFUSE_CHANGED_CODE,
            rules: 3,
            scope,
        }
    }

    #[test]
    fn policies_round_trip_and_bad_ones_are_refused() {
        let mut out = [0; MAX_RECORD_LEN];
        let len = encode_policy(&policy(b"/kubepods"), &mut out).unwrap();
        assert_eq!(
            decode_one(&out[..len]).body,
            Body::Policy(policy(b"/kubepods"))
        );
        for bad in [
            Policy {
                default: Action::Audit,
                ..policy(b"/")
            },
            Policy {
                flags: PolicyFlags::read_from_bytes(&4_u16.to_ne_bytes()).unwrap(),
                ..policy(b"/")
            },
            Policy {
                rules: MAX_RULES + 1,
                ..policy(b"/")
            },
            policy(b"kubepods"),
            policy(b"/a\0"),
            policy(b"/work/."),
            policy(b"/work/../other"),
            policy(b"/work//a"),
            policy(b"/work/"),
        ] {
            assert_eq!(encode_policy(&bad, &mut out), None, "{bad:?}");
        }
        // A mode the decoder does not know.
        let len = encode_policy(&policy(b"/"), &mut out).unwrap();
        out[offset_of!(PolicyPrefix, mode)] = 2;
        assert!(matches!(
            decode(&out[..len]),
            Err(DecodeError::BadField { .. })
        ));
    }

    #[test]
    fn verdicts_and_applied_policies_decode() {
        let path = b"/tmp/x\0";
        let len = offset_of!(VerdictRecord, path) + path.len();
        let rec = record(
            Kind::Verdict,
            len,
            &[
                (offset_of!(VerdictRecord, target), &[Target::Exec.code()]),
                (offset_of!(VerdictRecord, outcome), &[2]),
                (offset_of!(VerdictRecord, rule), &u16::MAX.to_ne_bytes()),
                (offset_of!(VerdictRecord, path_len), &7_u32.to_ne_bytes()),
                (offset_of!(VerdictRecord, path), path),
            ],
        );
        assert_eq!(
            decode_one(&rec).body,
            Body::Verdict(Verdict {
                target: Target::Exec,
                outcome: Outcome::WouldRefuse,
                rule: Matched::Default,
                path: b"/tmp/x",
                addr: None,
                port: 0,
            })
        );
        // A path length that disagrees with the record's.
        let mut bad = rec.clone();
        bad[offset_of!(VerdictRecord, path_len)] = 9;
        assert!(matches!(decode(&bad), Err(DecodeError::BadField { .. })));
        let connect = record(
            Kind::Verdict,
            offset_of!(VerdictRecord, path),
            &[
                (offset_of!(VerdictRecord, target), &[Target::Connect.code()]),
                (offset_of!(VerdictRecord, outcome), &[1]),
                (offset_of!(VerdictRecord, rule), &4_u16.to_ne_bytes()),
                (offset_of!(VerdictRecord, family), &AF_INET.to_ne_bytes()),
                (offset_of!(VerdictRecord, port), &443_u16.to_ne_bytes()),
                (offset_of!(VerdictRecord, addr), &[10, 0, 0, 1]),
            ],
        );
        let Body::Verdict(v) = decode_one(&connect).body else {
            panic!("not a verdict");
        };
        assert_eq!(
            (v.outcome, v.rule, v.addr, v.port),
            (
                Outcome::Refused,
                Matched::Rule(4),
                Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
                443
            )
        );
        let applied = PolicyAppliedRecord {
            header: Header::for_observer(Kind::PolicyApplied, POLICY_APPLIED_LEN, 1, 2),
            digest: [7; 32],
        };
        assert_eq!(
            decode_one(applied.as_bytes()).body,
            Body::PolicyApplied { digest: [7; 32] }
        );
        let refused = PolicyRefusedRecord {
            header: Header::for_observer(Kind::PolicyRefused, POLICY_REFUSED_LEN, 1, 2),
            digest: [8; 32],
            reason: Refusal::HashCollision.code(),
            reserved: [0; 6],
        };
        assert_eq!(
            decode_one(refused.as_bytes()).body,
            Body::PolicyRefused {
                digest: [8; 32],
                reason: 5
            }
        );
        // The unresolved-path rule index.
        let mut unresolved = rec.clone();
        unresolved[offset_of!(VerdictRecord, rule)..][..2]
            .copy_from_slice(&UNRESOLVED_RULE.to_ne_bytes());
        let Body::Verdict(v) = decode_one(&unresolved).body else {
            panic!("not a verdict");
        };
        assert_eq!(v.rule, Matched::Unresolved);
    }

    /// Whether a rule may carry `path`, stated apart from the code under test.
    fn valid_path(path: &[u8]) -> bool {
        path.first() == Some(&b'/')
            && path.len() < PATH_LEN
            && !path.contains(&0)
            && !path.split(|&b| b == b'/').any(|c| c == b"..")
    }

    proptest! {
        #[test]
        fn path_rules_encode_exactly_when_valid_and_decode_to_themselves(
            path in proptest::collection::vec(
                prop_oneof![Just(b'/'), Just(b'.'), Just(0_u8), b'a'..=b'c'],
                0..300,
            ),
            exec in any::<bool>(),
        ) {
            let target = if exec { Target::Exec } else { Target::Open };
            let rule = Rule { action: Action::Deny, target, matcher: Matcher::Path(&path) };
            let mut out = [0; MAX_RECORD_LEN];
            match encode_rule(&rule, &mut out) {
                Some(len) => {
                    prop_assert!(valid_path(&path));
                    prop_assert_eq!(decode_one(&out[..len]).body, Body::Rule(rule));
                }
                None => prop_assert!(!valid_path(&path)),
            }
        }

        #[test]
        fn policies_encode_exactly_when_valid_and_decode_to_themselves(
            scope in proptest::collection::vec(prop_oneof![Just(b'/'), Just(b'.'), Just(0_u8), b'a'..=b'c'], 0..600),
            default in 0_u8..3,
            enforce in any::<bool>(),
            flags in any::<u16>(),
            rules in 0..=MAX_RULES + 1,
        ) {
            let p = Policy {
                default: Action::from_code(default).unwrap(),
                mode: if enforce { Mode::Enforce } else { Mode::Audit },
                flags: PolicyFlags::read_from_bytes(&flags.to_ne_bytes()).unwrap(),
                rules,
                scope: &scope,
            };
            let plain = scope == b"/"
                || (scope.first() == Some(&b'/')
                    && scope.len() <= CGROUP_PATH_LEN
                    && !scope.contains(&0)
                    && scope[1..]
                        .split(|&b| b == b'/')
                        .all(|c| !c.is_empty() && c != b"." && c != b".."));
            let valid = default < 2 && flags < 4 && rules <= MAX_RULES && plain;
            let mut out = [0; MAX_RECORD_LEN];
            match encode_policy(&p, &mut out) {
                Some(len) => {
                    prop_assert!(valid);
                    prop_assert_eq!(decode_one(&out[..len]).body, Body::Policy(p));
                }
                None => prop_assert!(!valid),
            }
        }

        #[test]
        fn encoded_net_rules_decode_to_themselves(
            v6 in any::<bool>(),
            bytes in any::<[u8; 16]>(),
            bits in any::<u8>(),
            lo in any::<u16>(),
            hi in any::<u16>(),
        ) {
            let addr = if v6 {
                IpAddr::V6(Ipv6Addr::from(bytes))
            } else {
                let [a, b, c, d, ..] = bytes;
                IpAddr::V4(Ipv4Addr::new(a, b, c, d))
            };
            let rule = net(addr, bits, lo, hi);
            let most = if v6 { 128 } else { 32 };
            if let Some(rec) = encoded_rule(&rule) {
                prop_assert_eq!(decode_one(&rec).body, Body::Rule(rule));
            } else {
                prop_assert!(bits > most || lo > hi);
            }
        }
    }

    #[test]
    fn refusal_codes_round_trip_and_have_names() {
        for r in Refusal::ALL {
            assert_eq!(Refusal::from_code(r.code()), Some(r));
        }
        assert_eq!(Refusal::from_code(0), None);
        let names: Vec<_> = Refusal::ALL.iter().map(|r| r.name()).collect();
        let mut unique = names.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), names.len());
    }

    #[test]
    fn codes_and_flags_round_trip() {
        for a in [Action::Allow, Action::Deny, Action::Audit] {
            assert_eq!(Action::from_code(a.code()), Some(a));
        }
        for t in [Target::Exec, Target::Open, Target::Connect] {
            assert_eq!(Target::from_code(t.code()), Some(t));
        }
        for o in [Outcome::Refused, Outcome::WouldRefuse, Outcome::Audited] {
            assert_eq!(Outcome::from_code(o.code()), Some(o));
        }
        assert_eq!(
            (
                Action::from_code(3),
                Target::from_code(0),
                Outcome::from_code(0)
            ),
            (None, None, None)
        );
        let both = PolicyFlags::REFUSE_CHANGED_CODE.with(PolicyFlags::REFUSE_ANON_CODE);
        assert_eq!(both.bits(), 3);
        assert_eq!(both.with(PolicyFlags::REFUSE_ANON_CODE), both);
        assert!(both.contains(PolicyFlags::REFUSE_ANON_CODE));
        assert!(!PolicyFlags::REFUSE_CHANGED_CODE.contains(PolicyFlags::REFUSE_ANON_CODE));
        assert!(!PolicyFlags::default().contains(PolicyFlags::REFUSE_CHANGED_CODE));
    }

    #[test]
    fn enforcing_policies_round_trip() {
        let mut out = [0; MAX_RECORD_LEN];
        let p = Policy {
            mode: Mode::Enforce,
            default: Action::Allow,
            ..policy(b"/")
        };
        let len = encode_policy(&p, &mut out).unwrap();
        assert_eq!(decode_one(&out[..len]).body, Body::Policy(p));
        // Reserved bytes must be zero.
        out[offset_of!(PolicyPrefix, reserved)] = 1;
        assert!(matches!(
            decode(&out[..len]),
            Err(DecodeError::BadField { .. })
        ));
    }

    #[test]
    fn connect_rules_carry_no_path_and_a_valid_network() {
        let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let good = encoded_rule(&net(v4, 8, 1, 2)).unwrap();
        // A path after a connect rule.
        let mut with_path = good.clone();
        with_path.push(b'/');
        let len = u16::try_from(with_path.len()).unwrap();
        with_path[2..4].copy_from_slice(&len.to_ne_bytes());
        with_path[offset_of!(RulePrefix, path_len)] = 1;
        // Too many prefix bits for IPv4, with valid ports.
        let mut wide = good.clone();
        wide[offset_of!(RulePrefix, prefix_bits)] = 33;
        for rec in [with_path, wide] {
            assert!(
                matches!(decode(&rec), Err(DecodeError::BadField { .. })),
                "{rec:?}"
            );
        }
    }

    #[test]
    fn verdict_paths_are_bounded() {
        let verdict = |n: usize| {
            let len = offset_of!(VerdictRecord, path) + n;
            let path = vec![b'a'; n];
            record(
                Kind::Verdict,
                len,
                &[
                    (offset_of!(VerdictRecord, target), &[1]),
                    (offset_of!(VerdictRecord, outcome), &[1]),
                    (
                        offset_of!(VerdictRecord, path_len),
                        &u32::try_from(n).unwrap().to_ne_bytes(),
                    ),
                    (offset_of!(VerdictRecord, path), &path),
                ],
            )
        };
        assert!(matches!(
            decode_one(&verdict(PATH_LEN)).body,
            Body::Verdict(_)
        ));
        assert!(matches!(
            decode(&verdict(PATH_LEN + 1)),
            Err(DecodeError::BadField { .. })
        ));
    }
}
