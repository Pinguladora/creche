//! Sandbox policies (ADR 0021): JSON files on the node, each selecting pods by
//! namespace and name, or sandboxes by id, and encoded as the wire records the
//! observer takes.
//!
//! ```json
//! {
//!   "select": {"namespace": "agents", "pod": "planner-*"},
//!   "scope": "/kubepods.slice",
//!   "default": "deny",
//!   "mode": "audit",
//!   "rules": [
//!     {"action": "allow", "exec": "/usr/bin/"},
//!     {"action": "deny", "open": "/etc/shadow"},
//!     {"action": "deny", "connect": "10.0.0.0/8", "ports": [1, 65535]}
//!   ]
//! }
//! ```
//!
//! A selector value matches exactly, or as a prefix when it ends in `*`. A
//! path ending in `/` matches every file under it.

use std::fmt;
use std::fs;
use std::io::Read as _;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use creche_wire::MAX_RECORD_LEN;
use creche_wire::policy::{
    Action, MAX_PREFIX_LENGTHS, MAX_RULES, Matcher, Mode, Policy, PolicyFlags, Rule, Target,
    encode_policy, encode_rule,
};
use miniserde::{Deserialize, json};
use sha2::{Digest as _, Sha256};

/// Largest policy file read.
const MAX_FILE_LEN: u64 = 1 << 20;
/// Most policy files read from the directory.
const MAX_FILES: usize = 256;

#[derive(Deserialize)]
struct FileSelect {
    namespace: Option<String>,
    pod: Option<String>,
    sandbox: Option<String>,
}

#[derive(Deserialize)]
struct FileRule {
    action: String,
    exec: Option<String>,
    open: Option<String>,
    connect: Option<String>,
    ports: Option<Vec<u16>>,
}

#[derive(Deserialize)]
struct File {
    select: FileSelect,
    scope: String,
    default: String,
    mode: String,
    rules: Vec<FileRule>,
}

/// Which sandboxes a policy applies to. Each set field must match.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Select {
    namespace: Option<String>,
    pod: Option<String>,
    sandbox: Option<String>,
}

/// What a sandbox is known by, for selecting its policy.
#[derive(Clone, Copy, Debug)]
pub struct Subject<'a> {
    /// The pod's namespace and name, when known.
    pub pod: Option<(&'a str, &'a str)>,
    /// The sandbox id.
    pub sandbox: &'a str,
}

impl Select {
    fn matches(&self, subject: &Subject<'_>) -> bool {
        let (namespace, pod) = subject.pod.unzip();
        let field = |want: &Option<String>, have: Option<&str>| {
            want.as_deref()
                .is_none_or(|w| have.is_some_and(|h| glob(w, h)))
        };
        field(&self.namespace, namespace)
            && field(&self.pod, pod)
            && field(&self.sandbox, Some(subject.sandbox))
    }
}

/// `value` is `pattern`, or starts with it less a trailing `*`.
fn glob(pattern: &str, value: &str) -> bool {
    pattern
        .strip_suffix('*')
        .map_or(pattern == value, |prefix| value.starts_with(prefix))
}

/// A policy, encoded for the observer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Encoded {
    /// The rule records, then the policy record.
    pub records: Vec<u8>,
    /// SHA-256 of `records`, as the observer confirms it.
    pub digest: [u8; 32],
}

/// A policy file, checked and encoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    /// The file it came from.
    pub name: PathBuf,
    select: Select,
    /// Its records.
    pub encoded: Encoded,
}

/// Why a policy file was not taken.
#[derive(Debug, PartialEq, Eq)]
pub struct Invalid(pub String);

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn invalid<T>(why: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid(why.into()))
}

/// Parses and encodes a policy file's text.
///
/// # Errors
///
/// When the text is not a valid policy: see the module for its shape.
pub fn parse(text: &str) -> Result<(Select, Encoded), Invalid> {
    // An unknown key, a misspelled selector above all, would silently widen
    // what the policy selects or matches.
    let value: json::Value = json::from_str(text).or_else(|_| invalid("not a policy document"))?;
    known_keys(
        &value,
        &["select", "scope", "default", "mode", "rules"],
        "the document",
    )?;
    if let json::Value::Object(top) = &value {
        if let Some(select) = top.get("select") {
            known_keys(select, &["namespace", "pod", "sandbox"], "select")?;
        }
        if let Some(json::Value::Array(rules)) = top.get("rules") {
            for (i, r) in rules.iter().enumerate() {
                known_keys(
                    r,
                    &["action", "exec", "open", "connect", "ports"],
                    &format!("rule {i}"),
                )?;
            }
        }
    }
    let file: File = json::from_str(text).or_else(|_| invalid("not a policy document"))?;
    let select = Select {
        namespace: file.select.namespace,
        pod: file.select.pod,
        sandbox: file.select.sandbox,
    };
    if select == Select::default() {
        return invalid("select names no namespace, pod or sandbox");
    }
    let default = match file.default.as_str() {
        "allow" => Action::Allow,
        "deny" => Action::Deny,
        other => return invalid(format!("default {other:?} is not allow or deny")),
    };
    let mode = match file.mode.as_str() {
        "audit" => Mode::Audit,
        // The observer refuses it until a policy can be replaced atomically.
        "enforce" => return invalid("mode enforce is not supported yet"),
        other => return invalid(format!("mode {other:?} is not audit")),
    };
    if file.rules.len() > MAX_RULES as usize {
        return invalid(format!("more than {MAX_RULES} rules"));
    }
    let mut prefix_lens: Vec<usize> = file
        .rules
        .iter()
        .filter_map(|r| r.exec.as_ref().or(r.open.as_ref()))
        .filter(|p| p.ends_with('/'))
        .map(String::len)
        .collect();
    prefix_lens.sort_unstable();
    prefix_lens.dedup();
    if prefix_lens.len() > MAX_PREFIX_LENGTHS {
        return invalid(format!(
            "prefix rules of more than {MAX_PREFIX_LENGTHS} different lengths"
        ));
    }
    let mut records = Vec::new();
    let mut out = [0; MAX_RECORD_LEN];
    for (i, r) in file.rules.iter().enumerate() {
        let rule = rule(r).map_err(|Invalid(why)| Invalid(format!("rule {i}: {why}")))?;
        let len = encode_rule(&rule, &mut out)
            .ok_or_else(|| Invalid(format!("rule {i}: path or network out of bounds")))?;
        records.extend_from_slice(out.get(..len).unwrap_or_default());
    }
    let policy = Policy {
        default,
        mode,
        flags: PolicyFlags::default(),
        rules: u32::try_from(file.rules.len()).unwrap_or(u32::MAX),
        scope: file.scope.as_bytes(),
    };
    let len = encode_policy(&policy, &mut out)
        .ok_or_else(|| Invalid("scope is not an absolute cgroup path".into()))?;
    records.extend_from_slice(out.get(..len).unwrap_or_default());
    let digest = Sha256::digest(&records).into();
    Ok((select, Encoded { records, digest }))
}

/// Whether `value` is an object holding only keys in `allowed`.
fn known_keys(value: &json::Value, allowed: &[&str], what: &str) -> Result<(), Invalid> {
    let json::Value::Object(object) = value else {
        return invalid(format!("{what} is not an object"));
    };
    match object.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(key) => invalid(format!("{what} has an unknown key {key:?}")),
        None => Ok(()),
    }
}

fn rule(r: &FileRule) -> Result<Rule<'_>, Invalid> {
    let action = match r.action.as_str() {
        "allow" => Action::Allow,
        "deny" => Action::Deny,
        "audit" => Action::Audit,
        other => return invalid(format!("action {other:?} is not allow, deny or audit")),
    };
    let (target, matcher) = match (&r.exec, &r.open, &r.connect) {
        (Some(p), None, None) => (Target::Exec, Matcher::Path(p.as_bytes())),
        (None, Some(p), None) => (Target::Open, Matcher::Path(p.as_bytes())),
        (None, None, Some(net)) => (Target::Connect, network(net, r.ports.as_deref())?),
        _ => return invalid("needs exactly one of exec, open or connect"),
    };
    if target != Target::Connect && r.ports.is_some() {
        return invalid("ports apply to connect rules only");
    }
    Ok(Rule {
        action,
        target,
        matcher,
    })
}

/// A network, `ADDR/BITS` or a bare address, with an optional `[lo, hi]` port
/// range, all ports by default.
fn network(net: &str, ports: Option<&[u16]>) -> Result<Matcher<'static>, Invalid> {
    let (addr, bits) = net.split_once('/').unwrap_or((net, ""));
    let addr: IpAddr = addr
        .parse()
        .or_else(|_| invalid(format!("{net:?} is not an address or network")))?;
    let most = if addr.is_ipv4() { 32 } else { 128 };
    let prefix_bits = if bits.is_empty() {
        most
    } else {
        bits.parse()
            .ok()
            .filter(|b| *b <= most)
            .ok_or_else(|| Invalid(format!("{net:?} has a bad prefix length")))?
    };
    let (port_lo, port_hi) = match ports {
        None => (0, u16::MAX),
        Some([port]) => (*port, *port),
        Some([lo, hi]) if lo <= hi => (*lo, *hi),
        Some(_) => return invalid("ports is [port] or [lo, hi] with lo <= hi"),
    };
    Ok(Matcher::Net {
        addr,
        prefix_bits,
        port_lo,
        port_hi,
    })
}

/// The policy files in force.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policies {
    loaded: Vec<Loaded>,
}

/// The policy a sandbox gets.
#[derive(Debug, PartialEq, Eq)]
pub enum Selection<'a> {
    /// No file selects it: an empty policy.
    Empty(Encoded),
    /// One file selects it.
    One(&'a Encoded),
    /// More than one file selects it: none, and which.
    Ambiguous(Vec<&'a Path>),
}

impl Policies {
    /// Reads every `.json` file in `dir`, in name order. Invalid files are
    /// reported on stderr and skipped. A directory that a user other than root
    /// or the sink's own could write to gives no policies: whoever writes it
    /// chooses every sandbox's policy.
    #[must_use]
    pub fn load(dir: &Path) -> Self {
        if let Err(why) = trusted(dir) {
            eprintln!("creche-sink: policies in {} not read: {why}", dir.display());
            return Self::default();
        }
        let mut names: Vec<PathBuf> = fs::read_dir(dir).map_or_else(
            |_| Vec::new(),
            |entries| {
                entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().is_some_and(|x| x == "json"))
                    .collect()
            },
        );
        names.sort();
        if names.len() > MAX_FILES {
            eprintln!(
                "creche-sink: {} policy files past the first {MAX_FILES} in {} not read",
                names.len() - MAX_FILES,
                dir.display()
            );
            names.truncate(MAX_FILES);
        }
        let loaded = names
            .into_iter()
            .filter_map(|name| match read(&name) {
                Ok((select, encoded)) => Some(Loaded {
                    name,
                    select,
                    encoded,
                }),
                Err(e) => {
                    eprintln!("creche-sink: policy {} skipped: {e}", name.display());
                    None
                }
            })
            .collect();
        Self { loaded }
    }

    /// The policy `subject` gets.
    #[must_use]
    pub fn select(&self, subject: &Subject<'_>) -> Selection<'_> {
        let mut hits = self.loaded.iter().filter(|l| l.select.matches(subject));
        match (hits.next(), hits.next()) {
            (None, _) => Selection::Empty(empty()),
            (Some(one), None) => Selection::One(&one.encoded),
            (Some(a), Some(b)) => Selection::Ambiguous(
                [a, b]
                    .into_iter()
                    .chain(hits)
                    .map(|l| l.name.as_path())
                    .collect(),
            ),
        }
    }
}

/// Whether only root or the sink's own user can write `dir`.
fn trusted(dir: &Path) -> Result<(), Invalid> {
    // The operator names the directory, and a mounted ConfigMap is reached
    // through links. Its owner and mode are what is checked.
    // nosemgrep: host-follows-a-path
    let meta = fs::metadata(dir).or_else(|e| invalid(e.to_string()))?;
    writable_only_by_us(&meta)
}

/// Whether only root or the sink's own user can write what `meta` describes.
fn writable_only_by_us(meta: &fs::Metadata) -> Result<(), Invalid> {
    let me = rustix::process::geteuid().as_raw();
    if meta.uid() != 0 && meta.uid() != me {
        return invalid(format!("owned by uid {}", meta.uid()));
    }
    if meta.mode() & 0o022 != 0 {
        return invalid("writable by its group or others");
    }
    Ok(())
}

fn read(name: &Path) -> Result<(Select, Encoded), Invalid> {
    // The file is in the operator's directory, which `trusted` checked only
    // root or the sink's user can write, and a ConfigMap's files are links.
    // nosemgrep: host-follows-a-path
    let file = fs::File::open(name).or_else(|e| invalid(e.to_string()))?;
    // The file as opened, a link followed: whoever can write it chooses
    // policies too.
    writable_only_by_us(&file.metadata().or_else(|e| invalid(e.to_string()))?)?;
    let mut text = String::new();
    file.take(MAX_FILE_LEN + 1)
        .read_to_string(&mut text)
        .or_else(|e| invalid(e.to_string()))?;
    if text.len() as u64 > MAX_FILE_LEN {
        return invalid(format!("longer than {MAX_FILE_LEN} bytes"));
    }
    parse(&text)
}

/// The policy of a sandbox no file selects: nothing to check.
#[must_use]
pub fn empty() -> Encoded {
    let mut out = [0; MAX_RECORD_LEN];
    let policy = Policy {
        default: Action::Allow,
        mode: Mode::Audit,
        flags: PolicyFlags::default(),
        rules: 0,
        scope: b"/",
    };
    let records = encode_policy(&policy, &mut out)
        .and_then(|len| out.get(..len))
        .unwrap_or_default()
        .to_vec();
    let digest = Sha256::digest(&records).into();
    Encoded { records, digest }
}

#[cfg(test)]
mod tests {
    use super::*;
    use creche_wire::{Body, Records};

    const EXAMPLE: &str = r#"{
        "select": {"namespace": "agents", "pod": "planner-*"},
        "scope": "/kubepods.slice",
        "default": "deny",
        "mode": "audit",
        "rules": [
            {"action": "allow", "exec": "/usr/bin/"},
            {"action": "deny", "open": "/etc/shadow"},
            {"action": "deny", "connect": "10.0.0.0/8", "ports": [1, 65535]},
            {"action": "audit", "connect": "fd00::1", "ports": [443]}
        ]
    }"#;

    fn bodies(records: &[u8]) -> Vec<Body<'_>> {
        Records::new(records).map(|r| r.unwrap().body).collect()
    }

    #[test]
    fn a_policy_file_encodes_to_its_rules_then_the_policy() {
        let (select, encoded) = parse(EXAMPLE).unwrap();
        assert_eq!(select.namespace.as_deref(), Some("agents"));
        assert_eq!(
            encoded.digest,
            <[u8; 32]>::from(Sha256::digest(&encoded.records))
        );
        let b = bodies(&encoded.records);
        assert_eq!(b.len(), 5);
        assert_eq!(
            b[2],
            Body::Rule(Rule {
                action: Action::Deny,
                target: Target::Connect,
                matcher: Matcher::Net {
                    addr: "10.0.0.0".parse().unwrap(),
                    prefix_bits: 8,
                    port_lo: 1,
                    port_hi: 65535,
                },
            })
        );
        let Body::Rule(Rule {
            matcher:
                Matcher::Net {
                    prefix_bits,
                    port_lo,
                    port_hi,
                    ..
                },
            ..
        }) = b[3]
        else {
            panic!("not a network rule");
        };
        assert_eq!((prefix_bits, port_lo, port_hi), (128, 443, 443));
        let Body::Policy(p) = b[4] else {
            panic!("not a policy");
        };
        assert_eq!(
            (p.default, p.mode, p.rules, p.scope),
            (Action::Deny, Mode::Audit, 4, &b"/kubepods.slice"[..])
        );
    }

    #[test]
    fn invalid_policy_files_say_why() {
        let with = |from: &str, to: &str| parse(&EXAMPLE.replacen(from, to, 1)).unwrap_err().0;
        for (from, to, why) in [
            (r#""mode": "audit""#, r#""mode": "watch""#, "mode \"watch\""),
            (
                r#""default": "deny""#,
                r#""default": "audit""#,
                "default \"audit\"",
            ),
            (
                r#"{"namespace": "agents", "pod": "planner-*"}"#,
                "{}",
                "select names",
            ),
            (
                r#""exec": "/usr/bin/""#,
                r#""exec": "usr/bin""#,
                "rule 0: path",
            ),
            (
                r#""open": "/etc/shadow""#,
                r#""open": "/etc/shadow", "exec": "/x""#,
                "rule 1: needs exactly one",
            ),
            ("10.0.0.0/8", "10.0.0.0/33", "rule 2: \"10.0.0.0/33\""),
            ("[1, 65535]", "[9, 1]", "rule 2: ports"),
            (
                r#""action": "deny", "open""#,
                r#""action": "drop", "open""#,
                "rule 1: action",
            ),
            (
                r#""/kubepods.slice""#,
                r#""kubepods.slice""#,
                "scope is not",
            ),
        ] {
            let got = with(from, to);
            assert!(got.starts_with(why), "{from} -> {to}: {got}");
        }
        assert_eq!(parse("[]").unwrap_err().0, "the document is not an object");
        assert_eq!(parse("{").unwrap_err().0, "not a policy document");
        let ports_on_exec = EXAMPLE.replacen(
            r#""exec": "/usr/bin/""#,
            r#""exec": "/usr/bin/", "ports": [1]"#,
            1,
        );
        assert!(
            parse(&ports_on_exec)
                .unwrap_err()
                .0
                .contains("connect rules only")
        );
    }

    fn write(dir: &Path, name: &str, select: &str) {
        let text = EXAMPLE.replacen(r#"{"namespace": "agents", "pod": "planner-*"}"#, select, 1);
        fs::write(dir.join(name), text).unwrap();
    }

    #[test]
    fn sandboxes_get_the_one_policy_that_selects_them() {
        let tmp = tempfile::tempdir().unwrap();
        write(
            tmp.path(),
            "a.json",
            r#"{"namespace": "agents", "pod": "planner-*"}"#,
        );
        write(tmp.path(), "b.json", r#"{"sandbox": "sb1"}"#);
        write(tmp.path(), "c.json", r#"{"namespace": "agents"}"#);
        fs::write(tmp.path().join("broken.json"), "{").unwrap();
        fs::write(tmp.path().join("notes.txt"), "ignored").unwrap();
        let policies = Policies::load(tmp.path());
        assert_eq!(policies.loaded.len(), 3);
        let subject = |pod, sandbox| Subject { pod, sandbox };
        // Only the sandbox selector.
        assert!(matches!(
            policies.select(&subject(None, "sb1")),
            Selection::One(_)
        ));
        // Nothing selects it.
        assert_eq!(
            policies.select(&subject(Some(("other", "x")), "sb2")),
            Selection::Empty(empty())
        );
        // A pod with no pod known matches no pod selector.
        assert_eq!(
            policies.select(&subject(None, "sb2")),
            Selection::Empty(empty())
        );
        // c.json alone.
        assert!(matches!(
            policies.select(&subject(Some(("agents", "coder")), "sb2")),
            Selection::One(_)
        ));
        // a.json and c.json.
        let Selection::Ambiguous(names) =
            policies.select(&subject(Some(("agents", "planner-1")), "sb2"))
        else {
            panic!("not ambiguous");
        };
        assert_eq!(
            names,
            [tmp.path().join("a.json"), tmp.path().join("c.json")]
        );
    }

    #[test]
    fn rule_and_file_limits_hold_at_their_bounds() {
        let rules = |n: usize| {
            let one = r#"{"action": "allow", "exec": "/bin/sh"}"#;
            EXAMPLE.replacen(
                &EXAMPLE[EXAMPLE.find("[\n            {").unwrap()..=EXAMPLE.rfind(']').unwrap()],
                &format!("[{}]", vec![one; n].join(",")),
                1,
            )
        };
        assert!(parse(&rules(MAX_RULES as usize)).is_ok());
        assert!(
            parse(&rules(MAX_RULES as usize + 1))
                .unwrap_err()
                .0
                .starts_with("more than")
        );
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("p.json");
        let padded = |len: u64| {
            let mut text = EXAMPLE.to_string();
            text.push_str(&" ".repeat(usize::try_from(len).unwrap() - EXAMPLE.len()));
            text
        };
        fs::write(&file, padded(MAX_FILE_LEN)).unwrap();
        assert!(read(&file).is_ok());
        fs::write(&file, padded(MAX_FILE_LEN + 1)).unwrap();
        let why = read(&file).unwrap_err();
        assert!(why.to_string().starts_with("longer than"), "{why}");
    }

    #[test]
    fn a_directory_others_can_write_gives_no_policies() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        write(tmp.path(), "b.json", r#"{"sandbox": "sb1"}"#);
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(Policies::load(tmp.path()).loaded.len(), 1);
        for mode in [0o720, 0o702] {
            fs::set_permissions(tmp.path(), fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(Policies::load(tmp.path()), Policies::default(), "{mode:o}");
        }
        // Root's directories are trusted too.
        assert_eq!(trusted(Path::new("/")), Ok(()));
    }

    #[test]
    fn unknown_keys_enforce_mode_and_too_many_prefix_lengths_are_refused() {
        for (from, to, why) in [
            (
                r#""namespace": "agents""#,
                r#""namspace": "agents""#,
                "select has an unknown key",
            ),
            (
                r#""ports": [1, 65535]"#,
                r#""port": [1, 65535]"#,
                "rule 2 has an unknown key",
            ),
            (
                r#""mode": "audit""#,
                r#""mode": "audit", "extra": 1"#,
                "the document has an unknown key",
            ),
            (
                r#""mode": "audit""#,
                r#""mode": "enforce""#,
                "mode enforce is not supported",
            ),
        ] {
            let got = parse(&EXAMPLE.replacen(from, to, 1)).unwrap_err().0;
            assert!(got.starts_with(why), "{from} -> {to}: {got}");
        }
        let dirs = |n: usize| -> String {
            let rules: Vec<String> = (1..=n)
                .map(|i| format!(r#"{{"action": "deny", "open": "/{}/"}}"#, "a".repeat(i)))
                .collect();
            format!(
                r#"{{"select": {{"sandbox": "sb"}}, "scope": "/", "default": "allow",
                    "mode": "audit", "rules": [{}]}}"#,
                rules.join(",")
            )
        };
        assert!(parse(&dirs(MAX_PREFIX_LENGTHS)).is_ok());
        assert!(
            parse(&dirs(MAX_PREFIX_LENGTHS + 1))
                .unwrap_err()
                .0
                .starts_with("prefix rules of more than")
        );
    }

    #[test]
    fn a_policy_file_others_can_write_is_skipped() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        write(tmp.path(), "b.json", r#"{"sandbox": "sb1"}"#);
        let file = tmp.path().join("b.json");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(Policies::load(tmp.path()).loaded.len(), 1);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o664)).unwrap();
        assert_eq!(Policies::load(tmp.path()), Policies::default());
        assert!(read(&file).unwrap_err().0.contains("writable by its group"));
    }

    #[test]
    fn past_the_file_limit_the_first_files_by_name_are_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        for i in 0..=MAX_FILES {
            write(
                tmp.path(),
                &format!("{i:04}.json"),
                &format!(r#"{{"sandbox": "sb{i}"}}"#),
            );
        }
        let loaded = Policies::load(tmp.path()).loaded;
        assert_eq!(loaded.len(), MAX_FILES);
        assert_eq!(loaded[0].name, tmp.path().join("0000.json"));
        assert_eq!(
            loaded[MAX_FILES - 1].name,
            tmp.path().join(format!("{:04}.json", MAX_FILES - 1))
        );
    }

    #[test]
    fn globs_match_exactly_or_by_prefix() {
        assert!(glob("a", "a"));
        assert!(!glob("a", "ab"));
        assert!(glob("a*", "ab"));
        assert!(glob("*", ""));
        assert!(!glob("b*", "ab"));
    }

    #[test]
    fn the_empty_policy_checks_nothing() {
        let e = empty();
        let b = bodies(&e.records);
        let [Body::Policy(p)] = b[..] else {
            panic!("not one policy record");
        };
        assert_eq!((p.default, p.rules, p.scope), (Action::Allow, 0, &b"/"[..]));
    }

    use proptest::prelude::*;

    /// A rule's JSON, from parts that may or may not make a valid rule.
    fn rule_json(
        action: u8,
        kind: u8,
        path: &str,
        net: (u8, u8),
        ports: Option<(u16, u16)>,
    ) -> String {
        let action = ["allow", "deny", "audit", "drop"][usize::from(action % 4)];
        let what = match kind % 3 {
            0 => format!(r#""exec": "{path}""#),
            1 => format!(r#""open": "{path}""#),
            _ => format!(r#""connect": "10.{}.0.0/{}""#, net.0, net.1),
        };
        let ports = ports.map_or(String::new(), |(lo, hi)| {
            format!(r#", "ports": [{lo}, {hi}]"#)
        });
        format!(r#"{{"action": "{action}", {what}{ports}}}"#)
    }

    proptest! {
        #[test]
        fn accepted_files_encode_to_their_rules_then_a_policy_counting_them(
            rules in proptest::collection::vec(
                (
                    any::<u8>(),
                    any::<u8>(),
                    "(/[a-c.]{0,3}){1,4}/?",
                    (any::<u8>(), 0_u8..40),
                    proptest::option::of((any::<u16>(), any::<u16>())),
                ),
                0..20,
            ),
        ) {
            let body: Vec<String> = rules
                .iter()
                .map(|(a, k, p, n, ports)| rule_json(*a, *k, p, *n, *ports))
                .collect();
            let text = format!(
                r#"{{"select": {{"sandbox": "sb"}}, "scope": "/work", "default": "deny",
                    "mode": "audit", "rules": [{}]}}"#,
                body.join(", ")
            );
            if let Ok((_, encoded)) = parse(&text) {
                prop_assert_eq!(encoded.digest, <[u8; 32]>::from(Sha256::digest(&encoded.records)));
                let b = bodies(&encoded.records);
                prop_assert_eq!(b.len(), rules.len() + 1);
                prop_assert!(b[..rules.len()].iter().all(|r| matches!(r, Body::Rule(_))));
                let Body::Policy(p) = b[rules.len()] else {
                    return Err(TestCaseError::fail("no policy record last"));
                };
                prop_assert_eq!(p.rules as usize, rules.len());
            }
        }

        #[test]
        fn parsing_never_panics(text in ".{0,200}") {
            let _ = parse(&text);
        }
    }
}
