//! Loading and attaching the BPF programs.

use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use anyhow::{Context as _, Result, anyhow};
use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::{Array, HashMap, MapData, PerCpuArray, RingBuf};
use aya::programs::lsm::LsmLink;
use aya::programs::tp_btf::BtfTracePointLink;
use aya::programs::{BtfTracePoint, FEntry, Lsm, Program};
use aya::{Btf, Ebpf, EbpfLoader};
use creche_observer::policy::{Compiled, Config, NetData, NetValue, PathValue};
use zerocopy::IntoBytes as _;

/// Byte buffer with an alignment the ELF parser can rely on.
#[repr(C, align(32))]
struct Aligned<B: ?Sized>(B);

static OBJECT: &Aligned<[u8]> =
    &Aligned(*include_bytes!(concat!(env!("OUT_DIR"), "/observer.bpf.o")));

/// The compiled BPF object (built from `bpf/observer.bpf.c` by `build.rs`).
#[must_use]
pub fn object() -> &'static [u8] {
    &OBJECT.0
}

/// Process lifecycle hooks: program name and the tracepoint it attaches to.
const TRACEPOINTS: [(&str, &str); 3] = [
    ("on_exec", "sched_process_exec"),
    ("on_fork", "sched_process_fork"),
    ("on_exit", "sched_process_exit"),
];

/// Optional hooks, which need fentry support: program name and kernel function.
const FENTRIES: [(&str, &str); 2] = [
    ("on_connect", "tcp_connect"),
    ("on_open", "security_file_open"),
];

/// Policy hooks (ADR 0021): program name and LSM hook.
const POLICY_LSM: [(&str, &str); 3] = [
    ("policy_exec", "bprm_check_security"),
    ("policy_open", "file_open"),
    ("policy_connect", "socket_connect"),
];

/// Notes the policy scope's id when the scope is created after the policy.
const POLICY_MKDIR: (&str, &str) = ("policy_mkdir", "cgroup_mkdir");

/// The policy maps, and the links of the policy programs while attached.
struct PolicyProbes {
    config: Array<MapData, [u8; size_of::<Config>()]>,
    paths: HashMap<MapData, [u8; 16], [u8; size_of::<PathValue>()]>,
    nets: LpmTrie<MapData, NetData, [u8; size_of::<NetValue>()]>,
    /// The scope cgroup's id, see `policy_scope` in the BPF object.
    scope: Array<MapData, u64>,
    /// The links of the [`POLICY_LSM`] programs, in that order, while attached.
    hooks: [Option<LsmLink>; 3],
    mkdir: Option<BtfTracePointLink>,
}

/// How far the programs go, for measuring where the overhead comes from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Stage {
    /// Everything (the normal mode).
    #[default]
    Full,
    /// Attached, but every program returns at once.
    Attach,
    /// Everything but writing to the ring buffer.
    Logic,
}

impl Stage {
    const fn code(self) -> u8 {
        match self {
            Self::Full => 0,
            Self::Attach => 1,
            Self::Logic => 2,
        }
    }
}

/// The attached programs and the maps the observer reads.
pub struct Probes {
    /// Owns the programs. Dropping it detaches them.
    ebpf: Ebpf,
    /// Records produced by the programs.
    pub events: RingBuf<MapData>,
    drops: PerCpuArray<MapData, u64>,
    /// See [`Probes::resync_tasks`].
    epoch: Array<MapData, u32>,
    /// Only exec, fork and exit are reported (the kernel lacks fentry support).
    pub process_only: bool,
    /// Connects to the guarded port the guard has seen, when it is attached.
    guard_seen: Option<Array<MapData, u64>>,
    /// The policy programs and maps, when the kernel loaded them.
    policy: Option<PolicyProbes>,
}

impl Probes {
    /// Loads the object into the running kernel and attaches every program.
    ///
    /// # Errors
    ///
    /// When the kernel has no BTF, rejects the object, or cannot attach the
    /// process hooks. Missing fentry support only disables connect and
    /// file-write events. Missing BPF LSM support only leaves `port` unguarded.
    ///
    /// With a `port`, guards it: no other guest process may connect to the host
    /// on that vsock port. [`Probes::guarded`] tells whether the guard runs.
    pub fn load(dedup: bool, stage: Stage, port: Option<u32>) -> Result<Self> {
        // Parsed once and shared: the loader needs it for the CO-RE relocations
        // and the programs to find their attach targets. Each parse of the
        // kernel's BTF costs milliseconds of startup in the guest.
        let btf = Btf::from_sys_fs().context("reading kernel BTF from /sys/kernel/btf/vmlinux")?;
        let dedup = u8::from(dedup);
        // The guard is off while its process is 0.
        let guard_tgid = port.map_or(0, |_| std::process::id());
        let guard_port = port.unwrap_or(0);
        let mut ebpf = EbpfLoader::new()
            .btf(&btf)
            .override_global("dedup_enabled", &dedup, true)
            .override_global("stage", &stage.code(), true)
            .override_global("guard_tgid", &guard_tgid, true)
            .override_global("guard_port", &guard_port, true)
            .load(object())
            .context("loading the BPF object")?;

        for (name, tracepoint) in TRACEPOINTS {
            let prog: &mut BtfTracePoint = program(&mut ebpf, name)?.try_into()?;
            prog.load(tracepoint, &btf)
                .with_context(|| format!("loading {name}"))?;
            prog.attach().with_context(|| format!("attaching {name}"))?;
        }
        let mut process_only = false;
        for (name, function) in FENTRIES {
            let attached = program(&mut ebpf, name)
                .and_then(|p| Ok(<&mut FEntry>::try_from(p)?))
                .and_then(|prog| {
                    prog.load(function, &btf)?;
                    prog.attach()?;
                    Ok(())
                });
            if let Err(e) = attached {
                eprintln!(
                    "creche-observer: {name} unavailable ({e:#}), reporting process events only"
                );
                process_only = true;
            }
        }

        let guard_seen = if port.is_some() && guard(&mut ebpf, &btf) {
            Some(Array::try_from(take_map(&mut ebpf, "guard_seen")?)?)
        } else {
            None
        };

        let policy = load_policy(&mut ebpf, &btf)
            .inspect_err(|e| {
                eprintln!("creche-observer: policy unavailable ({e:#}), taking no policy");
            })
            .ok();
        let events = RingBuf::try_from(take_map(&mut ebpf, "events")?)?;
        let drops = PerCpuArray::try_from(take_map(&mut ebpf, "drops")?)?;
        let epoch = Array::try_from(take_map(&mut ebpf, "epoch")?)?;
        Ok(Self {
            ebpf,
            events,
            drops,
            epoch,
            process_only,
            guard_seen,
            policy,
        })
    }

    /// Whether the kernel loaded the policy programs, so a policy can be taken.
    #[must_use]
    pub const fn takes_policy(&self) -> bool {
        self.policy.is_some()
    }

    /// Puts `compiled` in force, the policy programs attached only while it has
    /// something to check. `cgroup_root` is where the scope is looked up.
    ///
    /// The maps are refilled while the old policy is off, so for that moment
    /// nothing is checked. Enforcing needs an atomic swap first.
    ///
    /// # Errors
    ///
    /// When the policy programs are not loaded, or a map or attach fails. The
    /// policy is then off.
    pub fn apply(&mut self, compiled: &Compiled, cgroup_root: &Path) -> Result<()> {
        let Self { ebpf, policy, .. } = self;
        let p = policy
            .as_mut()
            .ok_or_else(|| anyhow!("the policy programs are not loaded"))?;
        // Off first, with the new scope, so policy_mkdir already looks for it.
        // The scope's id is then cleared, and looked up last: a scope made in
        // between is found by one or the other, never lost to a stale write.
        let mut off = compiled.config;
        off.active = 0;
        p.config.set(0, to_array(off.as_bytes())?, 0)?;
        p.scope.set(0, &0, 0)?;
        if compiled.is_empty() {
            p.hooks = Default::default();
            p.mkdir = None;
            return Ok(());
        }
        let keys: Vec<_> = p.paths.keys().collect::<Result<_, _>>()?;
        for key in keys {
            p.paths.remove(&key)?;
        }
        let keys: Vec<_> = p.nets.keys().collect::<Result<_, _>>()?;
        for key in keys {
            p.nets.remove(&key)?;
        }
        for (key, value) in &compiled.paths {
            p.paths
                .insert(to_array(key.as_bytes())?, to_array(value.as_bytes())?, 0)?;
        }
        for (bits, data, value) in &compiled.nets {
            p.nets
                .insert(&Key::new(*bits, *data), to_array(value.as_bytes())?, 0)?;
        }
        p.attach(ebpf, compiled.hooks())?;
        p.config.set(0, to_array(compiled.config.as_bytes())?, 0)?;
        let config = &compiled.config;
        let scope = config
            .scope
            .get(..config.scope_len as usize)
            .unwrap_or_default();
        let scope = std::str::from_utf8(scope).unwrap_or_default();
        // Only an id found is written: policy_mkdir may have written one. If
        // the scope was made again meanwhile, its new id is written last, by
        // policy_mkdir or by the next round here.
        let dir = cgroup_root.join(scope.trim_start_matches('/'));
        let mut written = None;
        for _ in 0..3 {
            let Ok(id) = fs::metadata(&dir).map(|m| m.ino()) else {
                break;
            };
            if written == Some(id) {
                break;
            }
            p.scope.set(0, &id, 0)?;
            written = Some(id);
        }
        Ok(())
    }

    /// Whether only this process can connect to the host on the guarded port:
    /// the guard is attached and has seen a connect, the observer's own among
    /// them. An LSM program attaches even when BPF LSM is not among the
    /// kernel's active LSMs, and then never runs, so attaching alone proves
    /// nothing.
    #[must_use]
    pub fn guarded(&self) -> bool {
        self.guard_seen
            .as_ref()
            .is_some_and(|seen| seen.get(&0, 0).is_ok_and(|n| n > 0))
    }

    /// Makes every process send its context again with its next record. Call
    /// it whenever the host may have missed a task record: on a new connection
    /// or when the forwarding queue dropped records.
    ///
    /// # Errors
    ///
    /// When the epoch map cannot be read or written.
    pub fn resync_tasks(&mut self) -> Result<()> {
        // Not atomic with the kernel's own bump on a drop, but either way the
        // epoch ends up different from the one every process was synced in.
        let now = self.epoch.get(&0, 0)?;
        self.epoch.set(0, &now.wrapping_add(1), 0)?;
        Ok(())
    }

    /// Records the programs could not queue because the ring buffer was full.
    #[must_use]
    pub fn ringbuf_drops(&self) -> u64 {
        self.drops.get(&0, 0).map_or(0, |per_cpu| {
            per_cpu.iter().fold(0_u64, |sum, n| sum.saturating_add(*n))
        })
    }

    /// Total kernel time spent in the programs and their number of runs. Both
    /// stay 0 unless run-time stats are enabled (`aya::sys::enable_stats`).
    #[must_use]
    pub fn run_stats(&self) -> (u64, u64) {
        self.ebpf
            .programs()
            .filter_map(|(_, prog)| prog.info().ok())
            .fold((0, 0), |(ns, count), info| {
                let run_ns = u64::try_from(info.run_time().as_nanos()).unwrap_or(u64::MAX);
                (
                    ns.saturating_add(run_ns),
                    count.saturating_add(info.run_count()),
                )
            })
    }
}

/// Loads the policy programs, unattached, and takes their maps.
fn load_policy(ebpf: &mut Ebpf, btf: &Btf) -> Result<PolicyProbes> {
    for (name, hook) in POLICY_LSM {
        let prog: &mut Lsm = program(ebpf, name)?.try_into()?;
        prog.load(hook, btf)
            .with_context(|| format!("loading {name}"))?;
    }
    let (name, tracepoint) = POLICY_MKDIR;
    let prog: &mut BtfTracePoint = program(ebpf, name)?.try_into()?;
    prog.load(tracepoint, btf)
        .with_context(|| format!("loading {name}"))?;
    Ok(PolicyProbes {
        config: Array::try_from(take_map(ebpf, "policy")?)?,
        paths: HashMap::try_from(take_map(ebpf, "policy_paths")?)?,
        nets: LpmTrie::try_from(take_map(ebpf, "policy_nets")?)?,
        scope: Array::try_from(take_map(ebpf, "policy_scope")?)?,
        hooks: Default::default(),
        mkdir: None,
    })
}

impl PolicyProbes {
    /// Attaches the policy programs `needed` says the policy checks, in
    /// [`POLICY_LSM`] order, and detaches the others, so an action no rule or
    /// default applies to costs nothing.
    fn attach(&mut self, ebpf: &mut Ebpf, needed: [bool; 3]) -> Result<()> {
        for ((name, _), (link, needed)) in POLICY_LSM.iter().zip(self.hooks.iter_mut().zip(needed))
        {
            if !needed {
                *link = None;
            } else if link.is_none() {
                let prog: &mut Lsm = program(ebpf, name)?.try_into()?;
                let id = prog.attach()?;
                *link = Some(prog.take_link(id)?);
            }
        }
        if self.mkdir.is_none() {
            let prog: &mut BtfTracePoint = program(ebpf, POLICY_MKDIR.0)?.try_into()?;
            let id = prog.attach()?;
            self.mkdir = Some(prog.take_link(id)?);
        }
        Ok(())
    }
}

/// `bytes` as the fixed-size array a map takes.
fn to_array<const N: usize>(bytes: &[u8]) -> Result<&[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| anyhow!("{} bytes where a map takes {N}", bytes.len()))
}

/// Attaches the vsock guard. Whether it attached.
fn guard(ebpf: &mut Ebpf, btf: &Btf) -> bool {
    let attached = program(ebpf, "guard_connect")
        .and_then(|p| Ok(<&mut Lsm>::try_from(p)?))
        .and_then(|prog| {
            prog.load("socket_connect", btf)?;
            prog.attach()?;
            Ok(())
        });
    if let Err(e) = &attached {
        eprintln!("creche-observer: guard unavailable ({e:#}), the vsock port is unguarded");
    }
    attached.is_ok()
}

fn program<'a>(ebpf: &'a mut Ebpf, name: &str) -> Result<&'a mut Program> {
    ebpf.program_mut(name)
        .ok_or_else(|| anyhow!("program {name} missing from the BPF object"))
}

fn take_map(ebpf: &mut Ebpf, name: &str) -> Result<aya::maps::Map> {
    ebpf.take_map(name)
        .ok_or_else(|| anyhow!("map {name} missing from the BPF object"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aya_obj::Object;

    // The wire layout is checked against creche-wire at build time (build.rs
    // generates C static assertions), so a mismatch fails the build.

    #[test]
    fn object_has_every_program_and_map() {
        let object = Object::parse(object()).unwrap();
        for name in TRACEPOINTS
            .iter()
            .chain(&FENTRIES)
            .map(|(name, _)| *name)
            .chain(["guard_connect", POLICY_MKDIR.0])
            .chain(POLICY_LSM.iter().map(|(name, _)| *name))
        {
            assert!(object.programs.contains_key(name), "missing program {name}");
        }
        for map in [
            "events",
            "drops",
            "scratch_map",
            "dedup",
            "sent",
            "epoch",
            "guard_seen",
            "policy",
            "policy_paths",
            "policy_nets",
            "verdict_seen",
            "policy_scratch",
            "policy_busy",
            "path_hashes",
            "policy_scope",
            "path_buf",
        ] {
            assert!(object.maps.contains_key(map), "missing map {map}");
        }
        assert!(
            object.btf.is_some(),
            "object has no BTF, so no CO-RE relocations"
        );
        assert_eq!(object.license.to_str().unwrap(), "Dual BSD/GPL");
    }
}
