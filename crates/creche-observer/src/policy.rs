//! The policy the host sends (ADR 0021): assembled from its records, hashed,
//! and compiled into the entries the BPF programs look up.
//!
//! The layouts below match `bpf/observer.bpf.c` byte for byte. They are handed
//! to the maps as byte arrays.

use std::collections::{HashMap, hash_map::Entry};
use std::mem::size_of;
use std::net::IpAddr;

use creche_wire::PATH_LEN;
use creche_wire::policy::{Action, MAX_RULES, Matcher, Mode, Policy, Rule, Target};
use creche_wire::{Body, Record};
use sha2::{Digest as _, Sha256};
use zerocopy::{Immutable, IntoBytes, KnownLayout};

/// Longest scope path the BPF side compares, NUL excluded.
pub const SCOPE_LEN: usize = 255;
/// Most distinct prefix rule lengths: the BPF side looks a path up at each.
pub const PREFIX_LENS: usize = 32;
/// Rule index the BPF side reports for the policy's default.
pub const DEFAULT_RULE: u16 = u16::MAX;

const HASH_SEED: u64 = 0xcbf2_9ce4_8422_2325;
const WORD_MUL: u64 = 0x9e37_79b9_7f4a_7c15;

/// The hash the BPF side computes over a path: 8 bytes at a time, as
/// little-endian words, each folded into the state with one multiply, then the
/// zero-padded bytes of a partial last word, then the length, through a full
/// mix. A path can be chosen to hash like a rule's, so the BPF side compares the
/// bytes on a hit, and the hash only has to spread paths.
#[must_use]
pub fn path_hash(path: &[u8]) -> u64 {
    let (words, rest) = path.as_chunks::<8>();
    let mut h = HASH_SEED;
    for word in words {
        h = (h ^ u64::from_le_bytes(*word)).wrapping_mul(WORD_MUL);
    }
    if !rest.is_empty() {
        let mut w = [0; 8];
        w[..rest.len()].copy_from_slice(rest);
        h = (h ^ u64::from_le_bytes(w)).wrapping_mul(WORD_MUL);
    }
    mix(h ^ path.len() as u64)
}

const fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x
}

// The BPF side loads the words in the machine's order.
#[cfg(target_endian = "big")]
compile_error!("path_hash assumes a little-endian guest");

/// Key of a path rule: a whole path, or a directory prefix ending in `/`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, IntoBytes, KnownLayout, Immutable)]
pub struct PathKey {
    /// See [`Target`].
    pub target: u8,
    /// 1 for a whole path, 0 for a prefix.
    pub exact: u8,
    /// Bytes of path hashed, NUL excluded.
    pub len: u16,
    /// Zero.
    pub pad: u32,
    /// [`path_hash`] of those bytes.
    pub hash: u64,
}

/// What a matching rule does, and which rule it is.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable)]
pub struct RuleValue {
    /// See [`Action`].
    pub action: u8,
    /// Zero.
    pub pad: u8,
    /// Index of the rule in the policy.
    pub rule: u16,
    /// Lowest port matched, for network rules.
    pub port_lo: u16,
    /// Highest port matched, for network rules.
    pub port_hi: u16,
}

/// A path rule's map value: what it does, and its path, which the BPF side
/// compares on a hash hit.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable)]
pub struct PathValue {
    /// What it does.
    pub rule: RuleValue,
    /// Bytes of `path`.
    pub len: u16,
    /// Zero.
    pub pad: [u8; 6],
    /// The path, zero-padded.
    pub path: [u8; PATH_LEN],
}

/// Data of a network rule's LPM trie key: the IP version, then the address.
pub type NetData = [u8; 20];

/// The policy settings the BPF programs read first.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, IntoBytes, KnownLayout, Immutable)]
pub struct Config {
    /// cgroup id of the scope, 0 until it exists.
    pub scope_id: u64,
    /// Depth of the scope below the cgroup root.
    pub scope_level: u32,
    /// Bytes of `scope`, NUL excluded.
    pub scope_len: u32,
    /// 1 while a policy is in force.
    pub active: u8,
    /// 1 to refuse, 0 to report only.
    pub enforce: u8,
    /// 1 when what no rule matches is denied.
    pub default_deny: u8,
    /// A bit per [`Target`] code with path rules.
    pub path_targets: u8,
    /// 1 when there are network rules.
    pub net_rules: u8,
    /// Zero.
    pub pad: [u8; 3],
    /// The scope's path from the cgroup root, NUL-padded.
    pub scope: [u8; SCOPE_LEN + 1],
    /// The lengths of the prefix rules, longest first, then zeros.
    pub prefix_lens: [u16; PREFIX_LENS],
    /// A bit per length of a whole-path rule, bit `len % 8` of byte `len / 8`.
    pub exact_lens: [u8; PATH_LEN / 8],
}

const _: () = assert!(size_of::<PathKey>() == 16);
const _: () = assert!(size_of::<RuleValue>() == 8);
const _: () = assert!(size_of::<PathValue>() == 272);
const _: () = assert!(size_of::<Config>() == 376);

/// A policy ready for the maps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Compiled {
    /// SHA-256 of the bytes of the policy's records.
    pub digest: [u8; 32],
    /// Settings, with `scope_id` still 0: the loader finds it.
    pub config: Config,
    /// Path rules.
    pub paths: Vec<(PathKey, PathValue)>,
    /// Network rules: prefix length in bits, key data, value.
    pub nets: Vec<(u32, NetData, RuleValue)>,
}

impl Compiled {
    /// Which of exec, open and connect the policy checks: those it has rules
    /// for, or all when it denies by default.
    #[must_use]
    pub fn hooks(&self) -> [bool; 3] {
        let deny = self.config.default_deny == 1;
        let paths = |target: Target| self.config.path_targets & (1 << target.code()) != 0;
        [
            deny || paths(Target::Exec),
            deny || paths(Target::Open),
            deny || self.config.net_rules == 1,
        ]
    }

    /// Whether the policy has nothing to check: no rule and allow by default.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty() && self.nets.is_empty() && self.config.default_deny == 0
    }
}

/// Why the host's records did not make a policy. The partial policy is dropped.
#[derive(Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// More than [`MAX_RULES`] rules.
    TooManyRules,
    /// The policy record counts other rules than were sent.
    RuleCount {
        /// Rules the policy record counts.
        claimed: u32,
        /// Rules sent.
        sent: u32,
    },
    /// The scope does not fit the BPF side's buffer.
    ScopeTooLong,
    /// The prefix rules have more than [`PREFIX_LENS`] distinct lengths.
    TooManyPrefixLengths,
    /// A record the host does not send.
    Unexpected(u16),
}

/// Collects rule records until the policy record that ends them.
#[derive(Default)]
pub struct Assembler {
    hasher: Sha256,
    rules: u32,
    paths: HashMap<PathKey, PathValue>,
    nets: HashMap<(u32, NetData), RuleValue>,
}

impl Assembler {
    /// Takes the next record from the host, `bytes` being all of it. Returns the
    /// policy once its policy record arrives.
    ///
    /// # Errors
    ///
    /// A [`PolicyError`] when the records do not make a policy. What was
    /// collected is dropped, and the next record starts a new policy.
    pub fn push(
        &mut self,
        record: &Record<'_>,
        bytes: &[u8],
    ) -> Result<Option<Compiled>, PolicyError> {
        let result = match record.body {
            Body::Rule(rule) => self.rule(&rule, bytes).map(|()| None),
            Body::Policy(policy) => self.finish(&policy, bytes).map(Some),
            _ => Err(PolicyError::Unexpected(record.header.kind)),
        };
        if !matches!(result, Ok(None)) {
            *self = Self::default();
        }
        result
    }

    fn rule(&mut self, rule: &Rule<'_>, bytes: &[u8]) -> Result<(), PolicyError> {
        if self.rules >= MAX_RULES {
            return Err(PolicyError::TooManyRules);
        }
        self.hasher.update(bytes);
        let index = u16::try_from(self.rules).map_err(|_| PolicyError::TooManyRules)?;
        self.rules = self.rules.saturating_add(1);
        let mut value = RuleValue {
            action: rule.action.code(),
            pad: 0,
            rule: index,
            port_lo: 0,
            port_hi: 0,
        };
        // The first rule for a key wins.
        match rule.matcher {
            Matcher::Path(path) => {
                if let Entry::Vacant(slot) = self.paths.entry(path_key(rule.target, path)) {
                    // Rule paths are shorter than PATH_LEN (creche-wire checks it).
                    let mut stored = [0; PATH_LEN];
                    if let Some(dst) = stored.get_mut(..path.len()) {
                        dst.copy_from_slice(path);
                    }
                    slot.insert(PathValue {
                        rule: value,
                        len: u16::try_from(path.len()).unwrap_or(u16::MAX),
                        pad: [0; 6],
                        path: stored,
                    });
                }
            }
            Matcher::Net {
                addr,
                prefix_bits,
                port_lo,
                port_hi,
            } => {
                (value.port_lo, value.port_hi) = (port_lo, port_hi);
                if let Entry::Vacant(slot) = self.nets.entry(net_key(addr, prefix_bits)) {
                    slot.insert(value);
                }
            }
        }
        Ok(())
    }

    fn finish(&mut self, policy: &Policy<'_>, bytes: &[u8]) -> Result<Compiled, PolicyError> {
        if policy.rules != self.rules {
            return Err(PolicyError::RuleCount {
                claimed: policy.rules,
                sent: self.rules,
            });
        }
        let mut scope = [0; SCOPE_LEN + 1];
        scope
            .get_mut(..policy.scope.len())
            .filter(|_| policy.scope.len() <= SCOPE_LEN)
            .ok_or(PolicyError::ScopeTooLong)?
            .copy_from_slice(policy.scope);
        self.hasher.update(bytes);
        let mut lens: Vec<u16> = self
            .paths
            .keys()
            .filter(|k| k.exact == 0)
            .map(|k| k.len)
            .collect();
        lens.sort_unstable_by(|a, b| b.cmp(a));
        lens.dedup();
        let mut prefix_lens = [0; PREFIX_LENS];
        prefix_lens
            .get_mut(..lens.len())
            .ok_or(PolicyError::TooManyPrefixLengths)?
            .copy_from_slice(&lens);
        let mut exact_lens = [0_u8; PATH_LEN / 8];
        for k in self.paths.keys().filter(|k| k.exact == 1) {
            let len = usize::from(k.len);
            if let Some(byte) = exact_lens.get_mut(len / 8) {
                *byte |= 1 << (len % 8);
            }
        }
        let path_targets = self.paths.keys().fold(0_u8, |bits, k| {
            bits | 1_u8.checked_shl(k.target.into()).unwrap_or(0)
        });
        let config = Config {
            scope_id: 0,
            scope_level: scope_level(policy.scope),
            scope_len: u32::try_from(policy.scope.len()).unwrap_or(u32::MAX),
            active: 1,
            enforce: u8::from(policy.mode == Mode::Enforce),
            default_deny: u8::from(policy.default == Action::Deny),
            path_targets,
            net_rules: u8::from(!self.nets.is_empty()),
            pad: [0; 3],
            scope,
            prefix_lens,
            exact_lens,
        };
        let mut paths: Vec<_> = self.paths.drain().collect();
        paths.sort_by_key(|(_, v)| v.rule.rule);
        let mut nets: Vec<_> = self.nets.drain().map(|((b, d), v)| (b, d, v)).collect();
        nets.sort_by_key(|(_, _, v)| v.rule);
        Ok(Compiled {
            digest: std::mem::take(&mut self.hasher).finalize().into(),
            config,
            paths,
            nets,
        })
    }
}

/// The key of a path rule on `target`.
#[must_use]
pub fn path_key(target: Target, path: &[u8]) -> PathKey {
    PathKey {
        target: target.code(),
        exact: u8::from(path.last() != Some(&b'/')),
        len: u16::try_from(path.len()).unwrap_or(u16::MAX),
        pad: 0,
        hash: path_hash(path),
    }
}

/// The LPM trie key of a network: its prefix length in bits, counting the
/// version byte, and its data.
#[must_use]
pub fn net_key(addr: IpAddr, prefix_bits: u8) -> (u32, NetData) {
    let mut data = [0; 20];
    let (version, bytes): (u8, &[u8]) = match addr {
        IpAddr::V4(v4) => (4, &v4.octets()[..]),
        IpAddr::V6(v6) => (6, &v6.octets()[..]),
    };
    data[0] = version;
    if let Some(dst) = data.get_mut(1..=bytes.len()) {
        dst.copy_from_slice(bytes);
    }
    (8 + u32::from(prefix_bits), data)
}

/// Depth of `path` below the cgroup root: `/` is 0, `/a/b` is 2.
fn scope_level(path: &[u8]) -> u32 {
    let parts = path.split(|&b| b == b'/').filter(|p| !p.is_empty()).count();
    u32::try_from(parts).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use creche_wire::policy::{PolicyFlags, encode_policy, encode_rule};
    use creche_wire::{MAX_RECORD_LEN, decode};

    fn feed(asm: &mut Assembler, bytes: &[u8]) -> Result<Option<Compiled>, PolicyError> {
        let (record, _) = decode(bytes).unwrap().unwrap();
        asm.push(&record, bytes)
    }

    fn rule(rule: &Rule<'_>) -> Vec<u8> {
        let mut out = [0; MAX_RECORD_LEN];
        let len = encode_rule(rule, &mut out).unwrap();
        out[..len].to_vec()
    }

    fn policy(rules: u32, default: Action, scope: &[u8]) -> Vec<u8> {
        let mut out = [0; MAX_RECORD_LEN];
        let len = encode_policy(
            &Policy {
                default,
                mode: Mode::Audit,
                flags: PolicyFlags::default(),
                rules,
                scope,
            },
            &mut out,
        )
        .unwrap();
        out[..len].to_vec()
    }

    fn path(action: Action, target: Target, p: &'static [u8]) -> Vec<u8> {
        rule(&Rule {
            action,
            target,
            matcher: Matcher::Path(p),
        })
    }

    #[test]
    fn a_policy_compiles_to_its_map_entries_and_digest() {
        let records = [
            path(Action::Allow, Target::Exec, b"/usr/bin/"),
            path(Action::Deny, Target::Open, b"/etc/shadow"),
            // Same key as the first: the first wins.
            path(Action::Deny, Target::Exec, b"/usr/bin/"),
            rule(&Rule {
                action: Action::Audit,
                target: Target::Connect,
                matcher: Matcher::Net {
                    addr: "10.0.0.0".parse().unwrap(),
                    prefix_bits: 8,
                    port_lo: 443,
                    port_hi: 443,
                },
            }),
            policy(4, Action::Deny, b"/kubepods.slice"),
        ];
        let mut asm = Assembler::default();
        for r in &records[..4] {
            assert_eq!(feed(&mut asm, r), Ok(None));
        }
        let compiled = feed(&mut asm, &records[4]).unwrap().unwrap();
        assert_eq!(
            compiled.digest,
            <[u8; 32]>::from(Sha256::digest(records.concat()))
        );
        let rules: Vec<_> = compiled
            .paths
            .iter()
            .map(|(k, v)| {
                (
                    *k,
                    v.rule.action,
                    v.rule.rule,
                    &v.path[..usize::from(v.len)],
                )
            })
            .collect();
        assert_eq!(
            rules,
            [
                (
                    path_key(Target::Exec, b"/usr/bin/"),
                    0,
                    0,
                    &b"/usr/bin/"[..]
                ),
                (
                    path_key(Target::Open, b"/etc/shadow"),
                    1,
                    1,
                    &b"/etc/shadow"[..]
                ),
            ]
        );
        // The stored path is zero-padded past its length.
        assert!(compiled.paths[0].1.path[9..].iter().all(|&b| b == 0));
        assert_eq!(compiled.paths[0].0.exact, 0);
        assert_eq!(compiled.paths[1].0.exact, 1);
        // The one prefix rule's length, then zeros, and the whole path's
        // length, 11, as bit 3 of byte 1.
        assert_eq!(compiled.config.prefix_lens[..2], [9, 0]);
        assert_eq!(compiled.config.exact_lens[..2], [0, 0b1000]);
        let (bits, data, value) = compiled.nets[0];
        assert_eq!((bits, &data[..5]), (16, &[4, 10, 0, 0, 0][..]));
        assert_eq!((value.action, value.rule, value.port_lo), (2, 3, 443));
        let c = compiled.config;
        assert_eq!(
            (
                c.active,
                c.enforce,
                c.default_deny,
                c.path_targets,
                c.net_rules
            ),
            (1, 0, 1, 0b110, 1)
        );
        assert_eq!((c.scope_level, c.scope_len), (1, 15));
        assert_eq!(&c.scope[..16], b"/kubepods.slice\0");
        assert!(!compiled.is_empty());
        // The assembler starts over.
        let empty = feed(&mut asm, &policy(0, Action::Allow, b"/"))
            .unwrap()
            .unwrap();
        assert!(empty.is_empty());
        assert_eq!(empty.config.scope_level, 0);
    }

    #[test]
    fn records_that_do_not_make_a_policy_are_dropped() {
        let mut asm = Assembler::default();
        let r = path(Action::Allow, Target::Exec, b"/bin/sh");
        assert_eq!(feed(&mut asm, &r), Ok(None));
        assert_eq!(
            feed(&mut asm, &policy(2, Action::Allow, b"/")),
            Err(PolicyError::RuleCount {
                claimed: 2,
                sent: 1
            })
        );
        // Nothing carried over.
        assert!(
            feed(&mut asm, &policy(0, Action::Allow, b"/"))
                .unwrap()
                .unwrap()
                .is_empty()
        );
        let long = vec![b'a'; SCOPE_LEN];
        let mut scope = b"/".to_vec();
        scope.extend_from_slice(&long);
        assert_eq!(
            feed(&mut asm, &policy(0, Action::Allow, &scope)),
            Err(PolicyError::ScopeTooLong)
        );
        let hello = creche_wire::HelloRecord {
            header: creche_wire::Header::for_observer(
                creche_wire::Kind::Hello,
                creche_wire::HELLO_LEN,
                1,
                1,
            ),
            version: creche_wire::VERSION,
            flags: creche_wire::HelloFlags::default(),
        };
        assert_eq!(
            feed(&mut asm, hello.as_bytes()),
            Err(PolicyError::Unexpected(creche_wire::Kind::Hello.code()))
        );
    }

    #[test]
    fn rules_past_the_limit_are_refused() {
        let mut asm = Assembler::default();
        let r = path(Action::Allow, Target::Exec, b"/bin/sh");
        for _ in 0..MAX_RULES {
            assert_eq!(feed(&mut asm, &r), Ok(None));
        }
        assert_eq!(feed(&mut asm, &r), Err(PolicyError::TooManyRules));
    }

    #[test]
    fn path_hashes_mix_words_then_the_tail_then_the_length() {
        // Fixed values, computed apart: the BPF side must hash the same (the
        // L2 runs check it end to end).
        for (path, hash) in [
            (&b""[..], 0xecba_3df2_c338_3c52),
            (&b"a"[..], 0x3e1c_c211_0211_b9f9),
            (&b"/usr/bin"[..], 0xabe4_c575_99b9_9397),
            (&b"/usr/bin/"[..], 0x9037_7926_229e_8908),
            (&b"/etc/shadow"[..], 0x35de_747a_df13_2628),
        ] {
            assert_eq!(path_hash(path), hash, "{path:?}");
        }
        assert_eq!(path_hash(b""), mix(HASH_SEED));
        let fold = |h: u64, w: u64| (h ^ w).wrapping_mul(WORD_MUL);
        assert_eq!(path_hash(b"a"), mix(fold(HASH_SEED, 0x61) ^ 1));
        let eight = u64::from_le_bytes(*b"/usr/bin");
        assert_eq!(path_hash(b"/usr/bin"), mix(fold(HASH_SEED, eight) ^ 8));
        assert_eq!(
            path_hash(b"/usr/bin/"),
            mix(fold(fold(HASH_SEED, eight), 0x2f) ^ 9)
        );
        assert_ne!(path_hash(b"/a"), path_hash(b"/a\0"));
    }

    /// The policy made of `rules` and a policy record with `default`.
    fn compiled(rules: &[Vec<u8>], default: Action) -> Compiled {
        let mut asm = Assembler::default();
        for r in rules {
            assert_eq!(feed(&mut asm, r), Ok(None));
        }
        let count = u32::try_from(rules.len()).unwrap();
        feed(&mut asm, &policy(count, default, b"/"))
            .unwrap()
            .unwrap()
    }

    #[test]
    fn a_policy_is_empty_only_without_rules_or_a_deny_default() {
        let exec = path(Action::Allow, Target::Exec, b"/bin/sh");
        let net = rule(&Rule {
            action: Action::Deny,
            target: Target::Connect,
            matcher: Matcher::Net {
                addr: "10.0.0.0".parse().unwrap(),
                prefix_bits: 8,
                port_lo: 0,
                port_hi: 1,
            },
        });
        assert!(compiled(&[], Action::Allow).is_empty());
        assert!(!compiled(&[], Action::Deny).is_empty());
        assert!(!compiled(&[exec], Action::Allow).is_empty());
        assert!(!compiled(&[net], Action::Allow).is_empty());
    }

    #[test]
    fn only_the_hooks_a_policy_needs_are_attached() {
        let exec = path(Action::Allow, Target::Exec, b"/bin/sh");
        let open = path(Action::Deny, Target::Open, b"/etc/");
        let net = rule(&Rule {
            action: Action::Deny,
            target: Target::Connect,
            matcher: Matcher::Net {
                addr: "10.0.0.0".parse().unwrap(),
                prefix_bits: 8,
                port_lo: 0,
                port_hi: 1,
            },
        });
        assert_eq!(
            compiled(std::slice::from_ref(&exec), Action::Allow).hooks(),
            [true, false, false]
        );
        assert_eq!(
            compiled(&[open], Action::Allow).hooks(),
            [false, true, false]
        );
        assert_eq!(
            compiled(&[net], Action::Allow).hooks(),
            [false, false, true]
        );
        assert_eq!(compiled(&[exec], Action::Deny).hooks(), [true; 3]);
        assert_eq!(compiled(&[], Action::Allow).hooks(), [false; 3]);
    }

    #[test]
    fn targets_with_several_path_rules_stay_marked() {
        let rules = [
            path(Action::Allow, Target::Exec, b"/bin/sh"),
            path(Action::Allow, Target::Exec, b"/usr/bin/"),
        ];
        assert_eq!(compiled(&rules, Action::Allow).config.path_targets, 0b10);
    }

    use proptest::prelude::*;

    proptest! {
        #[test]
        fn any_valid_rules_compile_and_hash_their_bytes(
            rules in proptest::collection::vec(
                (0_u8..3, any::<bool>(), proptest::collection::vec(b'a'..=b'c', 0..6), any::<bool>()),
                0..40,
            ),
            deny in any::<bool>(),
        ) {
            let records: Vec<Vec<u8>> = rules
                .iter()
                .map(|(action, exec, name, dir)| {
                    let mut p = b"/".to_vec();
                    p.extend_from_slice(name);
                    if *dir {
                        p.push(b'/');
                    }
                    let target = if *exec { Target::Exec } else { Target::Open };
                    rule(&Rule {
                        action: Action::from_code(*action).unwrap(),
                        target,
                        matcher: Matcher::Path(&p),
                    })
                })
                .collect();
            let default = if deny { Action::Deny } else { Action::Allow };
            let last = policy(u32::try_from(records.len()).unwrap(), default, b"/kubepods");
            let mut asm = Assembler::default();
            for r in &records {
                prop_assert_eq!(feed(&mut asm, r), Ok(None));
            }
            let c = feed(&mut asm, &last).unwrap().unwrap();
            let mut all = records.concat();
            all.extend_from_slice(&last);
            prop_assert_eq!(c.digest, <[u8; 32]>::from(Sha256::digest(&all)));
            prop_assert!(c.paths.len() <= records.len());
            prop_assert!(c.paths.iter().all(|(_, v)| usize::from(v.rule.rule) < records.len()));
            // Rule indices are distinct and in order.
            prop_assert!(c.paths.windows(2).all(|w| w[0].1.rule.rule < w[1].1.rule.rule));
            let targets = rules
                .iter()
                .fold(0_u8, |bits, (_, exec, _, _)| bits | if *exec { 0b10 } else { 0b100 });
            prop_assert_eq!(c.config.path_targets, targets);
            prop_assert_eq!(c.config.default_deny, u8::from(deny));
        }
    }

    #[test]
    fn prefix_lengths_are_listed_longest_first_and_bounded() {
        let dirs: Vec<Vec<u8>> = (1..=PREFIX_LENS + 1)
            .map(|n| {
                let mut p = vec![b'/'; 1];
                p.resize(n, b'a');
                p.push(b'/');
                p
            })
            .collect();
        let records = |n: usize| -> Vec<Vec<u8>> {
            dirs[..n]
                .iter()
                .map(|d| {
                    rule(&Rule {
                        action: Action::Deny,
                        target: Target::Open,
                        matcher: Matcher::Path(d),
                    })
                })
                .collect()
        };
        let c = compiled(&records(3), Action::Allow);
        assert_eq!(c.config.prefix_lens[..4], [4, 3, 2, 0]);
        let full = compiled(&records(PREFIX_LENS), Action::Allow);
        assert_eq!(full.config.prefix_lens[0], 33);
        let mut asm = Assembler::default();
        for r in records(PREFIX_LENS + 1) {
            assert_eq!(feed(&mut asm, &r), Ok(None));
        }
        let count = u32::try_from(PREFIX_LENS + 1).unwrap();
        assert_eq!(
            feed(&mut asm, &policy(count, Action::Allow, b"/")),
            Err(PolicyError::TooManyPrefixLengths)
        );
    }
}
