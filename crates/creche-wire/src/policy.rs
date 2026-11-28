//! Policy records (ADR 0021). The host sends a sandbox's policy to the observer
//! on the stream's own connection: [`RulePrefix`] records, then one
//! [`PolicyPrefix`] that ends the policy and carries how many rules came before
//! it. The observer answers with a [`PolicyAppliedRecord`] once the policy is in
//! force, naming the SHA-256 digest of the bytes of those records, and the guest
//! kernel reports each refusal, or would-be refusal in audit mode, in a
//! [`VerdictRecord`].

use core::mem::{offset_of, size_of};
use core::net::IpAddr;

use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout};

use crate::{
    AF_INET, AF_INET6, Body, CGROUP_PATH_LEN, DecodeError, Header, Kind, MAX_RECORD_LEN, PATH_LEN,
    ip_addr, until_nul,
};

/// Most rules in a policy.
pub const MAX_RULES: u32 = 1024;
/// Most distinct lengths among a policy's prefix rules (paths ending in `/`):
/// the observer looks a path up at each. The host checks it before sending.
pub const MAX_PREFIX_LENGTHS: usize = 32;
/// Rule index a verdict carries for the policy's default.
pub const DEFAULT_RULE: u16 = u16::MAX;
/// Rule index a verdict carries for a path the kernel could not resolve. Such
/// a path is refused, or would be, wherever a rule or the default denies.
pub const UNRESOLVED_RULE: u16 = u16::MAX - 1;

/// What a rule, or a policy's default, does with what it matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Let it happen.
    Allow,
    /// Refuse it, or in audit mode report that it would be refused.
    Deny,
    /// Let it happen and report it.
    Audit,
}

impl Action {
    /// The on-wire value.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::Deny => 1,
            Self::Audit => 2,
        }
    }

    /// The action for an on-wire value, if known.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::Allow,
            1 => Self::Deny,
            2 => Self::Audit,
            _ => return None,
        })
    }
}

/// What a rule applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// Executing a file.
    Exec,
    /// Opening a file.
    Open,
    /// Connecting or sending to an address.
    Connect,
}

impl Target {
    /// The on-wire value.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Exec => 1,
            Self::Open => 2,
            Self::Connect => 3,
        }
    }

    /// The target for an on-wire value, if known.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Exec,
            2 => Self::Open,
            3 => Self::Connect,
            _ => return None,
        })
    }
}

/// Whether a policy refuses or only reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Report what would be refused, refuse nothing.
    Audit,
    /// Refuse.
    Enforce,
}

/// What happened to an action a rule or the default denied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It was refused.
    Refused,
    /// It ran, the policy being in audit mode.
    WouldRefuse,
    /// It ran, an audit rule matching it.
    Audited,
}

impl Outcome {
    /// The on-wire value.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Refused => 1,
            Self::WouldRefuse => 2,
            Self::Audited => 3,
        }
    }

    /// The outcome for an on-wire value, if known.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Refused,
            2 => Self::WouldRefuse,
            3 => Self::Audited,
            _ => return None,
        })
    }
}

/// Options of a policy beyond its rules.
#[repr(transparent)]
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, KnownLayout, Immutable,
)]
pub struct PolicyFlags(u16);

impl PolicyFlags {
    /// Refuse to execute or map as code a file changed since the policy came
    /// into force.
    pub const REFUSE_CHANGED_CODE: Self = Self(1);
    /// Refuse executable anonymous memory.
    pub const REFUSE_ANON_CODE: Self = Self(2);
    const KNOWN: u16 = 3;

    /// Raw bit value.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Whether every flag in `other` is set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// `self` with the flags in `other` set too.
    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// The fixed part of a rule record, from the host. A path follows for exec and
/// open rules.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, KnownLayout, Immutable)]
pub struct RulePrefix {
    /// Common header. `pid` and `ts_ns` are zero.
    pub header: Header,
    /// See [`Action`].
    pub action: u8,
    /// See [`Target`].
    pub target: u8,
    /// 4 or 6 for connect rules, 0 otherwise.
    pub ip_version: u8,
    /// Leading bits of `addr` that must match.
    pub prefix_bits: u8,
    /// Lowest port matched.
    pub port_lo: u16,
    /// Highest port matched.
    pub port_hi: u16,
    /// Network address, the first 4 bytes for IPv4.
    pub addr: [u8; 16],
    /// Bytes of path after this prefix, without a NUL.
    pub path_len: u16,
    /// Zero.
    pub reserved: [u8; 6],
}

/// The record that ends a policy, from the host. The cgroup path the policy
/// binds follows.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, KnownLayout, Immutable)]
pub struct PolicyPrefix {
    /// Common header. `pid` and `ts_ns` are zero.
    pub header: Header,
    /// What happens to what no rule matches: [`Action::Allow`] or
    /// [`Action::Deny`].
    pub default: u8,
    /// 0 for [`Mode::Audit`], 1 for [`Mode::Enforce`].
    pub mode: u8,
    /// See [`PolicyFlags`].
    pub flags: PolicyFlags,
    /// Rule records sent before this one, since the last policy.
    pub rules: u32,
    /// Bytes of scope after this prefix, without a NUL.
    pub scope_len: u16,
    /// Zero.
    pub reserved: [u8; 6],
}

/// Sent by the observer once a policy is in force.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, KnownLayout, Immutable)]
pub struct PolicyAppliedRecord {
    /// Common header. `pid` is the observer's.
    pub header: Header,
    /// SHA-256 of the bytes of the policy's rule records and its policy record.
    pub digest: [u8; 32],
}

/// Layout of a verdict record, from the guest kernel. Sent truncated to the
/// used part of `path`.
#[repr(C)]
#[derive(Clone, Copy, Debug, FromBytes, KnownLayout, Immutable)]
pub struct VerdictRecord {
    /// Common header. `pid` is the process acted upon.
    pub header: Header,
    /// See [`Target`].
    pub target: u8,
    /// See [`Outcome`].
    pub outcome: u8,
    /// Index of the rule that matched, [`DEFAULT_RULE`] or [`UNRESOLVED_RULE`].
    pub rule: u16,
    /// Address family for connect verdicts.
    pub family: u16,
    /// Destination port for connect verdicts.
    pub port: u16,
    /// Destination address, the first 4 bytes for IPv4.
    pub addr: [u8; 16],
    /// Bytes used in `path`, including the NUL terminator.
    pub path_len: u32,
    /// Path of the file for exec and open verdicts.
    pub path: [u8; PATH_LEN],
}

/// Length of a policy-applied record.
pub const POLICY_APPLIED_LEN: u16 = crate::record_len(size_of::<PolicyAppliedRecord>());

const _: () = {
    assert!(size_of::<RulePrefix>() == 48);
    assert!(size_of::<PolicyPrefix>() == 32);
    assert!(size_of::<PolicyAppliedRecord>() == 48);
    assert!(size_of::<PolicyRefusedRecord>() == 56);
    assert!(size_of::<VerdictRecord>() == 304);
    assert!(offset_of!(VerdictRecord, path) == 44);
    assert!(
        matches!(size_of::<RulePrefix>().checked_add(PATH_LEN), Some(n) if n <= MAX_RECORD_LEN)
    );
    assert!(matches!(
        size_of::<PolicyPrefix>().checked_add(CGROUP_PATH_LEN),
        Some(n) if n <= MAX_RECORD_LEN
    ));
};

/// What a rule matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Matcher<'a> {
    /// A file, or with a trailing `/` every file under a directory.
    Path(&'a [u8]),
    /// An address within a network, on a port within a range.
    Net {
        /// Network address.
        addr: IpAddr,
        /// Leading bits of `addr` that must match.
        prefix_bits: u8,
        /// Lowest port matched.
        port_lo: u16,
        /// Highest port matched.
        port_hi: u16,
    },
}

/// A policy rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule<'a> {
    /// What it does with what it matches.
    pub action: Action,
    /// What it applies to.
    pub target: Target,
    /// What it matches: a path for exec and open, a network for connect.
    pub matcher: Matcher<'a>,
}

/// The record ending a policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy<'a> {
    /// What happens to what no rule matches, allow or deny.
    pub default: Action,
    /// Whether it refuses or only reports.
    pub mode: Mode,
    /// Options beyond the rules.
    pub flags: PolicyFlags,
    /// Rule records sent before this one.
    pub rules: u32,
    /// The cgroup path, from the cgroup v2 root, whose subtree it binds.
    pub scope: &'a [u8],
}

/// What decided a verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Matched {
    /// The rule at this index.
    Rule(u16),
    /// The policy's default.
    Default,
    /// The path could not be resolved, so no rule could be matched.
    Unresolved,
}

/// Why the observer did not put a policy in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The policy record counts other rules than were sent.
    RuleCount,
    /// More than [`MAX_RULES`] rules.
    TooManyRules,
    /// The scope is longer than the observer takes.
    ScopeTooLong,
    /// More than [`MAX_PREFIX_LENGTHS`] distinct prefix lengths.
    TooManyPrefixLengths,
    /// Two different rule paths of one target hash alike.
    HashCollision,
    /// More port ranges on one network than the observer takes.
    TooManyPortRanges,
    /// Enforce mode, which the observer does not take yet.
    EnforceUnsupported,
    /// A record the host does not send.
    UnexpectedRecord,
    /// The kernel refused the maps or programs. No policy is in force.
    NotApplied,
}

impl Refusal {
    pub(crate) const ALL: [Self; 9] = [
        Self::RuleCount,
        Self::TooManyRules,
        Self::ScopeTooLong,
        Self::TooManyPrefixLengths,
        Self::HashCollision,
        Self::TooManyPortRanges,
        Self::EnforceUnsupported,
        Self::UnexpectedRecord,
        Self::NotApplied,
    ];

    /// The on-wire value.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::RuleCount => 1,
            Self::TooManyRules => 2,
            Self::ScopeTooLong => 3,
            Self::TooManyPrefixLengths => 4,
            Self::HashCollision => 5,
            Self::TooManyPortRanges => 6,
            Self::EnforceUnsupported => 7,
            Self::UnexpectedRecord => 8,
            Self::NotApplied => 9,
        }
    }

    /// The refusal for an on-wire value, if known.
    #[must_use]
    pub fn from_code(code: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.code() == code)
    }

    /// Its name in output lines.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RuleCount => "rule_count",
            Self::TooManyRules => "too_many_rules",
            Self::ScopeTooLong => "scope_too_long",
            Self::TooManyPrefixLengths => "too_many_prefix_lengths",
            Self::HashCollision => "hash_collision",
            Self::TooManyPortRanges => "too_many_port_ranges",
            Self::EnforceUnsupported => "enforce_unsupported",
            Self::UnexpectedRecord => "unexpected_record",
            Self::NotApplied => "not_applied",
        }
    }
}

/// Sent by the observer when it does not put a policy in force. The policy in
/// force before stays, but for [`Refusal::NotApplied`]: the observer had
/// started replacing it, and none is in force.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, KnownLayout, Immutable)]
pub struct PolicyRefusedRecord {
    /// Common header. `pid` is the observer's.
    pub header: Header,
    /// SHA-256 of the policy's records received, as far as they went.
    pub digest: [u8; 32],
    /// See [`Refusal`].
    pub reason: u16,
    /// Zero.
    pub reserved: [u8; 6],
}

/// Length of a policy-refused record.
pub const POLICY_REFUSED_LEN: u16 = crate::record_len(size_of::<PolicyRefusedRecord>());

/// A refusal, or a would-be or audited one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict<'a> {
    /// What was acted upon.
    pub target: Target,
    /// What happened.
    pub outcome: Outcome,
    /// What decided it.
    pub rule: Matched,
    /// The file for exec and open.
    pub path: &'a [u8],
    /// The destination for connect, `None` for other families.
    pub addr: Option<IpAddr>,
    /// The destination port for connect.
    pub port: u16,
}

/// Whether `path` may name a file in a rule: absolute, without NUL or a `..`
/// component, and short enough for the kernel's path buffer.
fn path_ok(path: &[u8]) -> bool {
    path.first() == Some(&b'/')
        && path.len() < PATH_LEN
        && !path.contains(&0)
        && !path.split(|&b| b == b'/').any(|c| c == b"..")
}

/// The address bytes of `addr` and its IP version.
fn addr_bytes(addr: IpAddr) -> ([u8; 16], u8) {
    match addr {
        IpAddr::V4(v4) => {
            let mut bytes = [0; 16];
            if let Some(head) = bytes.first_chunk_mut::<4>() {
                *head = v4.octets();
            }
            (bytes, 4)
        }
        IpAddr::V6(v6) => (v6.octets(), 6),
    }
}

/// Whether `bits` fits the address family of `addr`.
const fn prefix_ok(addr: IpAddr, bits: u8) -> bool {
    match addr {
        IpAddr::V4(_) => bits <= 32,
        IpAddr::V6(_) => bits <= 128,
    }
}

/// Writes a rule record into `out` and returns its length, or `None` when the
/// rule is invalid, as a decoder would find it, or `out` is too short.
#[must_use]
pub fn encode_rule(rule: &Rule<'_>, out: &mut [u8]) -> Option<usize> {
    let mut prefix = RulePrefix::new_zeroed();
    prefix.action = rule.action.code();
    prefix.target = rule.target.code();
    let path: &[u8] = match (rule.target, rule.matcher) {
        (Target::Exec | Target::Open, Matcher::Path(path)) if path_ok(path) => path,
        (
            Target::Connect,
            Matcher::Net {
                addr,
                prefix_bits,
                port_lo,
                port_hi,
            },
        ) if prefix_ok(addr, prefix_bits) && port_lo <= port_hi => {
            (prefix.addr, prefix.ip_version) = addr_bytes(addr);
            prefix.prefix_bits = prefix_bits;
            prefix.port_lo = port_lo;
            prefix.port_hi = port_hi;
            &[]
        }
        _ => return None,
    };
    prefix.path_len = u16::try_from(path.len()).ok()?;
    let len = size_of::<RulePrefix>().checked_add(path.len())?;
    prefix.header = Header::for_observer(Kind::Rule, u16::try_from(len).ok()?, 0, 0);
    let (head, rest) = out.get_mut(..len)?.split_at_mut(size_of::<RulePrefix>());
    head.copy_from_slice(prefix.as_bytes());
    rest.copy_from_slice(path);
    Some(len)
}

/// Writes a policy record into `out` and returns its length, or `None` when the
/// policy is invalid, as a decoder would find it, or `out` is too short.
#[must_use]
pub fn encode_policy(policy: &Policy<'_>, out: &mut [u8]) -> Option<usize> {
    if !policy_ok(policy) {
        return None;
    }
    let len = size_of::<PolicyPrefix>().checked_add(policy.scope.len())?;
    let prefix = PolicyPrefix {
        header: Header::for_observer(Kind::Policy, u16::try_from(len).ok()?, 0, 0),
        default: policy.default.code(),
        mode: match policy.mode {
            Mode::Audit => 0,
            Mode::Enforce => 1,
        },
        flags: policy.flags,
        rules: policy.rules,
        scope_len: u16::try_from(policy.scope.len()).ok()?,
        reserved: [0; 6],
    };
    let (head, rest) = out.get_mut(..len)?.split_at_mut(size_of::<PolicyPrefix>());
    head.copy_from_slice(prefix.as_bytes());
    rest.copy_from_slice(policy.scope);
    Some(len)
}

fn policy_ok(policy: &Policy<'_>) -> bool {
    matches!(policy.default, Action::Allow | Action::Deny)
        && policy.flags.bits() & !PolicyFlags::KNOWN == 0
        && policy.rules <= MAX_RULES
        && scope_ok(policy.scope)
}

/// Whether `scope` names a cgroup plainly: `/`, or absolute with no empty, `.`
/// or `..` component and no trailing `/`, so its depth is its component count.
fn scope_ok(scope: &[u8]) -> bool {
    scope == b"/"
        || (scope.first() == Some(&b'/')
            && scope.len() <= CGROUP_PATH_LEN
            && !scope.contains(&0)
            && scope
                .get(1..)
                .unwrap_or_default()
                .split(|&b| b == b'/')
                .all(|c| !c.is_empty() && c != b"." && c != b".."))
}

/// The body of a policy, rule, policy-applied or verdict record.
pub(crate) fn decode_body(
    kind: Kind,
    rec: &[u8],
    truncated: DecodeError,
    bad_field: DecodeError,
) -> Result<Body<'_>, DecodeError> {
    let fixed = match kind {
        Kind::Verdict => offset_of!(VerdictRecord, path),
        Kind::Rule => size_of::<RulePrefix>(),
        Kind::Policy => size_of::<PolicyPrefix>(),
        Kind::PolicyApplied => size_of::<PolicyAppliedRecord>(),
        Kind::PolicyRefused => size_of::<PolicyRefusedRecord>(),
        _ => return Err(bad_field),
    };
    if rec.len() < fixed {
        return Err(truncated);
    }
    Ok(match kind {
        Kind::Verdict => Body::Verdict(decode_verdict(rec).ok_or(bad_field)?),
        Kind::Rule => Body::Rule(decode_rule(rec).ok_or(bad_field)?),
        Kind::Policy => Body::Policy(decode_policy(rec).ok_or(bad_field)?),
        Kind::PolicyRefused => {
            let (p, _) = PolicyRefusedRecord::read_from_prefix(rec).map_err(|_| truncated)?;
            Body::PolicyRefused {
                digest: p.digest,
                reason: p.reason,
            }
        }
        Kind::PolicyApplied => {
            let (p, _) = PolicyAppliedRecord::read_from_prefix(rec).map_err(|_| truncated)?;
            Body::PolicyApplied { digest: p.digest }
        }
        _ => return Err(bad_field),
    })
}

/// The rule in a rule record, `None` if it is cut short or invalid.
fn decode_rule(rec: &[u8]) -> Option<Rule<'_>> {
    let (prefix, path) = RulePrefix::read_from_prefix(rec).ok()?;
    if usize::from(prefix.path_len) != path.len() || prefix.reserved != [0; 6] {
        return None;
    }
    let target = Target::from_code(prefix.target)?;
    let matcher = match target {
        Target::Exec | Target::Open if prefix.ip_version == 0 && path_ok(path) => {
            Matcher::Path(path)
        }
        Target::Connect if path.is_empty() => {
            let family = match prefix.ip_version {
                4 => AF_INET,
                6 => AF_INET6,
                _ => return None,
            };
            let addr = ip_addr(family, prefix.addr)?;
            if !prefix_ok(addr, prefix.prefix_bits) || prefix.port_lo > prefix.port_hi {
                return None;
            }
            Matcher::Net {
                addr,
                prefix_bits: prefix.prefix_bits,
                port_lo: prefix.port_lo,
                port_hi: prefix.port_hi,
            }
        }
        _ => return None,
    };
    Some(Rule {
        action: Action::from_code(prefix.action)?,
        target,
        matcher,
    })
}

/// The policy in a policy record, `None` if it is cut short or invalid.
fn decode_policy(rec: &[u8]) -> Option<Policy<'_>> {
    let (prefix, scope) = PolicyPrefix::read_from_prefix(rec).ok()?;
    if usize::from(prefix.scope_len) != scope.len() || prefix.reserved != [0; 6] {
        return None;
    }
    let policy = Policy {
        default: Action::from_code(prefix.default)?,
        mode: match prefix.mode {
            0 => Mode::Audit,
            1 => Mode::Enforce,
            _ => return None,
        },
        flags: prefix.flags,
        rules: prefix.rules,
        scope,
    };
    policy_ok(&policy).then_some(policy)
}

/// The verdict in a verdict record, `None` if it is cut short or a field is out
/// of bounds.
fn decode_verdict(rec: &[u8]) -> Option<Verdict<'_>> {
    let (v, path) = VerdictFixed::read_from_prefix(rec).ok()?;
    // The record ends right after the path, so the two lengths agree.
    if path.len() > PATH_LEN || usize::try_from(v.path_len) != Ok(path.len()) {
        return None;
    }
    Some(Verdict {
        target: Target::from_code(v.target)?,
        outcome: Outcome::from_code(v.outcome)?,
        rule: match v.rule {
            DEFAULT_RULE => Matched::Default,
            UNRESOLVED_RULE => Matched::Unresolved,
            index => Matched::Rule(index),
        },
        path: until_nul(path),
        addr: ip_addr(v.family, v.addr),
        port: v.port,
    })
}

/// The fixed part of a verdict record, without the trailing padding the whole
/// struct carries.
#[repr(C, packed)]
#[derive(FromBytes, KnownLayout, Immutable)]
struct VerdictFixed {
    header: Header,
    target: u8,
    outcome: u8,
    rule: u16,
    family: u16,
    port: u16,
    addr: [u8; 16],
    path_len: u32,
}

const _: () = assert!(size_of::<VerdictFixed>() == offset_of!(VerdictRecord, path));
