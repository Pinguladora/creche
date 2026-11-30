//! Loading and attaching the BPF programs.

use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use anyhow::{Context as _, Result, anyhow};
use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::{Array, ArrayOfMaps, HashMap, MapData, PerCpuArray, RingBuf};
use aya::programs::lsm::LsmLink;
use aya::programs::tp_btf::BtfTracePointLink;
use aya::programs::{BtfTracePoint, FEntry, Lsm, Program};
use aya::{Btf, Ebpf, EbpfLoader};
use creche_observer::policy::{Compiled, Config, NetData, NetValue, PathKey, PathValue};
use creche_wire::policy::MAX_RULES;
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

/// UDP send hooks (ADR 0022): program name and the function it attaches to,
/// where IPv4 and IPv6 datagrams go out.
const UDP_FENTRIES: [(&str, &str); 2] = [
    ("on_udp_send", "ip_send_skb"),
    ("on_udp6_send", "ip6_send_skb"),
];

/// Policy hooks (ADR 0021): program name and LSM hook.
const POLICY_LSM: [(&str, &str); 3] = [
    ("policy_exec", "bprm_check_security"),
    ("policy_open", "file_open"),
    ("policy_connect", "socket_connect"),
];

/// Notes the policy scope's id when the scope is created after the policy.
const POLICY_MKDIR: (&str, &str) = ("policy_mkdir", "cgroup_mkdir");

/// A policy's settings, as `policy` in the BPF object holds them.
type ConfigMap = Array<MapData, [u8; size_of::<Config>()]>;
/// A policy's path rules, as `policy_paths` holds them.
type PathsMap = HashMap<MapData, [u8; size_of::<PathKey>()], [u8; size_of::<PathValue>()]>;
/// A policy's network rules, as `policy_nets` holds them.
type NetsMap = LpmTrie<MapData, NetData, [u8; size_of::<NetValue>()]>;

/// `BPF_F_NO_PREALLOC`: a rules map takes memory only for the rules it holds.
const NO_PREALLOC: u32 = 1;

/// The policy maps, and the links of the policy programs while attached.
///
/// A policy is put in force whole: its settings and rules go into new maps,
/// the rules into the slot of `paths` and `nets` the low bit of its generation
/// picks, which the policy in force does not use, and then its settings
/// replace those in force with one update of `config`.
struct PolicyProbes {
    /// The settings in force at 0, and at 1 those being put in force.
    config: ArrayOfMaps<MapData, ConfigMap>,
    /// Path rules by the low bit of their policy's generation.
    paths: ArrayOfMaps<MapData, PathsMap>,
    /// Network rules by the low bit of their policy's generation.
    nets: ArrayOfMaps<MapData, NetsMap>,
    /// The generation of the policy in force, 0 before the first.
    generation: u64,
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

        // Each on its own: a kernel without IPv6 has no ip6_send_skb.
        for (name, function) in UDP_FENTRIES {
            let attached = program(&mut ebpf, name)
                .and_then(|p| Ok(<&mut FEntry>::try_from(p)?))
                .and_then(|prog| {
                    prog.load(function, &btf)?;
                    prog.attach()?;
                    Ok(())
                });
            if let Err(e) = attached {
                eprintln!(
                    "creche-observer: {name} unavailable ({e:#}), not reporting its UDP sends"
                );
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
    /// The policy in force is replaced whole: a check sees either it or
    /// `compiled`, never a mix. A check during which two policies are put in
    /// force is skipped, counted as a lost record.
    ///
    /// # Errors
    ///
    /// When the policy programs are not loaded, a map or attach fails, or the
    /// scope is made again on each of three tries. The policy in force then
    /// stays, with its programs.
    pub fn apply(&mut self, compiled: &Compiled, cgroup_root: &Path) -> Result<()> {
        let Self { ebpf, policy, .. } = self;
        let p = policy
            .as_mut()
            .ok_or_else(|| anyhow!("the policy programs are not loaded"))?;
        let generation = p.generation.wrapping_add(1);
        let mut config = compiled.config;
        config.generation = generation;
        if compiled.is_empty() {
            // Settings that check nothing, then no programs.
            config.active = 0;
            p.config.set(0, &settings(&config)?, 0)?;
            p.generation = generation;
            p.hooks = Default::default();
            p.mkdir = None;
            return Ok(());
        }
        let slot = u32::from(generation & 1 == 1);
        let mut paths = PathsMap::create(MAX_RULES, NO_PREALLOC)?;
        for (key, value) in &compiled.paths {
            paths.insert(to_array(key.as_bytes())?, to_array(value.as_bytes())?, 0)?;
        }
        let mut nets = NetsMap::create(MAX_RULES, NO_PREALLOC)?;
        for (bits, data, value) in &compiled.nets {
            nets.insert(&Key::new(*bits, *data), to_array(value.as_bytes())?, 0)?;
        }
        p.paths.set(slot, &paths, 0)?;
        p.nets.set(slot, &nets, 0)?;
        // Programs attached for this policy go again if it is not put in force.
        let attached = p.attached();
        let swapped = p
            .attach(ebpf, compiled.hooks())
            .and_then(|()| publish(p, config, cgroup_root));
        if swapped.is_err() {
            p.restore(attached);
            return swapped;
        }
        p.generation = generation;
        p.detach(compiled.hooks());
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
        config: ArrayOfMaps::try_from(take_map(ebpf, "policy")?)?,
        paths: ArrayOfMaps::try_from(take_map(ebpf, "policy_paths")?)?,
        nets: ArrayOfMaps::try_from(take_map(ebpf, "policy_nets")?)?,
        generation: 0,
        hooks: Default::default(),
        mkdir: None,
    })
}

impl PolicyProbes {
    /// Attaches the policy programs `needed` says the policy checks, in
    /// [`POLICY_LSM`] order, before the policy is put in force.
    fn attach(&mut self, ebpf: &mut Ebpf, needed: [bool; 3]) -> Result<()> {
        for ((name, _), (link, needed)) in POLICY_LSM.iter().zip(self.hooks.iter_mut().zip(needed))
        {
            if needed && link.is_none() {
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

    /// Which policy programs are attached: the [`POLICY_LSM`] ones, then
    /// `policy_mkdir`.
    fn attached(&self) -> [bool; 4] {
        let [exec, open, connect] = self.hooks.each_ref().map(Option::is_some);
        [exec, open, connect, self.mkdir.is_some()]
    }

    /// Detaches the policy programs attached since `attached` was taken.
    fn restore(&mut self, attached: [bool; 4]) {
        for (link, was) in self.hooks.iter_mut().zip(attached) {
            if !was {
                *link = None;
            }
        }
        if !attached[3] {
            self.mkdir = None;
        }
    }

    /// Detaches the policy programs `needed` says the policy in force does not
    /// check, so an action no rule or default applies to costs nothing.
    fn detach(&mut self, needed: [bool; 3]) {
        for (link, needed) in self.hooks.iter_mut().zip(needed) {
            if !needed {
                *link = None;
            }
        }
    }
}

/// Puts `config` in force, its rules already in their slot: at index 1 of
/// `policy` with the scope's id, then at 0.
///
/// The scope's id goes into the settings before `policy_mkdir` can see them at
/// 1, and `policy_mkdir` notes any made after. A scope made in between shows as
/// a new id when looked up again: then new settings, with it. A scope removed
/// keeps its id, which no process can have any more.
fn publish(p: &mut PolicyProbes, mut config: Config, cgroup_root: &Path) -> Result<()> {
    let scope = config
        .scope
        .get(..config.scope_len as usize)
        .unwrap_or_default();
    let dir = cgroup_root.join(
        std::str::from_utf8(scope)
            .unwrap_or_default()
            .trim_start_matches('/'),
    );
    let id = || fs::metadata(&dir).map_or(0, |m| m.ino());
    config.scope_id = id();
    for _ in 0..3 {
        let next = settings(&config)?;
        p.config.set(1, &next, 0)?;
        let now = id();
        if now == 0 || now == config.scope_id {
            p.config.set(0, &next, 0)?;
            return Ok(());
        }
        config.scope_id = now;
    }
    Err(anyhow!(
        "the scope {} was made again on each of three tries",
        dir.display()
    ))
}

/// A new settings map holding `config`.
fn settings(config: &Config) -> Result<ConfigMap> {
    let mut map = ConfigMap::create(1, 0)?;
    map.set(0, to_array(config.as_bytes())?, 0)?;
    Ok(map)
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
    use aya_obj::generated::bpf_map_type::{
        BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_ARRAY_OF_MAPS, BPF_MAP_TYPE_HASH, BPF_MAP_TYPE_LPM_TRIE,
    };

    // The wire layout is checked against creche-wire at build time (build.rs
    // generates C static assertions), so a mismatch fails the build.

    #[test]
    fn object_has_every_program_and_map() {
        let object = Object::parse(object()).unwrap();
        for name in TRACEPOINTS
            .iter()
            .chain(&FENTRIES)
            .chain(&UDP_FENTRIES)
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
            "scratch_busy",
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
            "path_buf",
            "udp_seen",
            "udp_buf",
            "dns_seen",
            "dns_buf",
        ] {
            assert!(object.maps.contains_key(map), "missing map {map}");
        }
        assert!(
            object.btf.is_some(),
            "object has no BTF, so no CO-RE relocations"
        );
        assert_eq!(object.license.to_str().unwrap(), "Dual BSD/GPL");
    }

    #[test]
    fn policy_maps_take_the_maps_apply_makes() {
        // The kernel takes an inner map only when it matches the one the
        // object declares in type, sizes, entries and flags.
        let object = Object::parse(object()).unwrap();
        let inner = |name: &str| {
            let outer = &object.maps[name];
            assert_eq!(outer.map_type(), BPF_MAP_TYPE_ARRAY_OF_MAPS as u32);
            assert_eq!(outer.max_entries(), 2, "{name}");
            let m = outer.inner().unwrap();
            (
                m.map_type(),
                m.key_size() as usize,
                m.value_size() as usize,
                m.max_entries(),
                m.map_flags(),
            )
        };
        assert_eq!(
            inner("policy"),
            (BPF_MAP_TYPE_ARRAY as u32, 4, size_of::<Config>(), 1, 0)
        );
        assert_eq!(
            inner("policy_paths"),
            (
                BPF_MAP_TYPE_HASH as u32,
                size_of::<PathKey>(),
                size_of::<PathValue>(),
                MAX_RULES,
                NO_PREALLOC
            )
        );
        assert_eq!(
            inner("policy_nets"),
            (
                BPF_MAP_TYPE_LPM_TRIE as u32,
                size_of::<Key<NetData>>(),
                size_of::<NetValue>(),
                MAX_RULES,
                NO_PREALLOC
            )
        );
    }
}
