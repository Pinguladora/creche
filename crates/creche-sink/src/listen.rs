//! Listening for every Kata sandbox on the host.
//!
//! Cloud Hypervisor's hybrid vsock forwards a guest connection to host port P
//! to the unix socket `<sandbox dir>/clh.sock_P`. Sandbox directories appear
//! and disappear under `/run/vc/vm` as pods start and stop, so they are rescanned
//! periodically and each gets its own listener.
//!
//! Only the sandbox's own VMM may connect (see [`crate::peer`]), so a sandbox id
//! in the output is attested by the host. The VMM is the process the kernel
//! reports listening on the sandbox's vsock socket when the listener starts.

use std::collections::HashMap;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::unix::OwnedWriteHalf;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

use crate::guard::Guard;
use crate::json::{Attribution, Origin, Value, sink_event};
use crate::k8s::{self, Containers, Unresolved};
use crate::otlp::{self, Batch, Endpoint, Share};
use crate::peer::{self, Refusal, Vmm};
use crate::policy::{Encoded, Policies, Selection, Subject};
use crate::spiffe::{self, Svid};
use crate::stream::{Format, SentPolicies, StreamDecoder, now_ns};
use creche_wire::{Body, HELLO_LEN, HelloFlags};

/// How often sandbox directories are rescanned.
const SCAN_INTERVAL: Duration = Duration::from_millis(200);
/// Rendered batches waiting for the writer. Senders wait when it is full.
const OUTPUT_BACKLOG: usize = 1024;
/// Bytes of rendered lines waiting for the writer, across all streams. Senders
/// wait while they would not fit. The number of batches alone bounds no
/// memory: a guest chooses how many lines a read renders to, and how long.
const OUTPUT_BYTES: usize = 64 << 20; // 64 MiB
/// Batches waiting for the OTLP exporter. When it is full, batches are dropped
/// rather than holding up the sink.
const OTLP_BACKLOG: usize = 1024;
/// Bytes of lines waiting for the OTLP exporter. Batches that would not fit
/// are dropped like those beyond [`OTLP_BACKLOG`].
const OTLP_BYTES: usize = 64 << 20; // 64 MiB
/// Most of either queue one sandbox may hold, so that one sandbox flooding the
/// sink leaves room for at least seven others.
const SANDBOX_OUTPUT_BYTES: usize = OUTPUT_BYTES / 8;
/// See [`SANDBOX_OUTPUT_BYTES`].
const SANDBOX_OTLP_BYTES: usize = OTLP_BYTES / 8;
/// Least time between two reports of lines the exporter dropped.
const DROP_REPORT: Duration = Duration::from_secs(10);
/// Read size per connection.
const READ_CHUNK: usize = 65_536; // 64 KiB
/// Open connections per sandbox. An observer keeps one, a restarted observer
/// briefly two. Each connection costs a decoder and a task cache.
const MAX_CONNECTIONS: usize = 4;
/// How often the policy files are read again.
const POLICY_RELOAD: Duration = Duration::from_secs(5);
/// First wait before sending a policy again that the observer could not put
/// in force, doubled on each try up to [`POLICY_RETRY_MAX`].
const POLICY_RETRY: Duration = Duration::from_secs(1);
/// Longest wait between tries.
const POLICY_RETRY_MAX: Duration = Duration::from_secs(60);
/// Longest sandbox id. containerd ids are at most 76 characters.
const MAX_ID_LEN: usize = 76;

/// How the sink listens.
#[derive(Clone, Debug)]
pub struct Options {
    /// The vsock port the observers connect to.
    pub port: u32,
    /// What the sink writes.
    pub format: Format,
    /// The container runtime's bundle directory, to find each sandbox's pod.
    /// `None` skips the lookup.
    pub bundles: Option<PathBuf>,
    /// Where to export the JSON lines as OpenTelemetry logs, besides stdout.
    pub otlp: Option<Endpoint>,
    /// The SPIFFE Workload API socket, to sign each stream's audit chain.
    pub spiffe: Option<PathBuf>,
    /// The directory of policy files, to send each observer its sandbox's
    /// policy (see [`crate::policy`]). `None` sends none.
    pub policies: Option<PathBuf>,
}

/// The policy files in force, kept up to date from their directory. `None`
/// until they were read once.
type PolicyWatch = watch::Receiver<Option<Arc<Policies>>>;

/// The sink's current X.509-SVID, kept up to date from the Workload API.
type SvidWatch = watch::Receiver<Option<Arc<Svid>>>;

/// How a new stream's audit chain is signed.
#[derive(Clone, Debug)]
enum Signing {
    /// Not signed: no Workload API is configured.
    Off,
    /// Should be signed, but the Workload API has not yet sent an SVID.
    Waiting,
    /// Signed with this SVID.
    With(Arc<Svid>),
}

/// Listens for every sandbox under `dir`, writing to stdout until it fails.
///
/// # Errors
///
/// When stdout cannot be written.
pub async fn run(dir: PathBuf, options: Options) -> io::Result<()> {
    run_with(dir, options, tokio::io::stdout()).await
}

/// [`run`], writing to `out`.
async fn run_with<W>(dir: PathBuf, options: Options, out: W) -> io::Result<()>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (tx, rx) = mpsc::channel(OUTPUT_BACKLOG);
    let tx = Output::new(tx, Arc::new(Semaphore::new(OUTPUT_BYTES)));
    let exporter = options.otlp.clone().map(|endpoint| {
        eprintln!("creche-sink: exporting to {endpoint}");
        let (otx, orx) = mpsc::channel(OTLP_BACKLOG);
        let room = Arc::new(Semaphore::new(OTLP_BYTES));
        tokio::spawn(otlp::export(endpoint, orx, Arc::clone(&room)));
        Exporter {
            tx: otx,
            room,
            piece: SANDBOX_OTLP_BYTES,
        }
    });
    let writer = tokio::spawn(write_output(rx, Arc::clone(&tx.room), out, exporter));
    let svid = options.spiffe.clone().map(|socket| {
        let (stx, srx) = watch::channel(None);
        tokio::spawn(spiffe::watch(socket, stx));
        srx
    });
    let policies = match options.policies.clone() {
        Some(dir) => Some(watch_policies(dir).await),
        None => None,
    };
    let mut listeners: HashMap<String, Listener> = HashMap::new();
    let mut tick = tokio::time::interval(SCAN_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    while !writer.is_finished() {
        tick.tick().await;
        let shared = (svid.as_ref(), policies.as_ref());
        scan(&dir, &options, shared, &mut listeners, &tx).await;
    }
    writer.await.unwrap_or_else(|e| Err(io::Error::other(e)))
}

struct Listener {
    task: JoinHandle<()>,
    socket: PathBuf,
}

/// Where streams send their lines: the writer's queue, bounded in bytes as well
/// as in batches.
#[derive(Clone, Debug)]
struct Output {
    tx: mpsc::Sender<Batch>,
    /// A permit per byte that may still be queued. Senders take them for each
    /// batch and the writer gives them back once it wrote the batch.
    room: Arc<Semaphore>,
    /// The share of the sending sandbox, taken from the same way.
    share: Option<Arc<Share>>,
}

/// The writer is gone.
#[derive(Debug)]
struct Closed;

impl Output {
    const fn new(tx: mpsc::Sender<Batch>, room: Arc<Semaphore>) -> Self {
        Self {
            tx,
            room,
            share: None,
        }
    }

    /// The same queue, for a sandbox holding `share` of it.
    fn for_sandbox(&self, share: Arc<Share>) -> Self {
        Self {
            share: Some(share),
            ..self.clone()
        }
    }

    /// Queues `batch` for the writer, waiting until it fits in the sandbox's
    /// share and in the queue.
    async fn send(&self, mut batch: Batch) -> Result<(), Closed> {
        let shared = match &self.share {
            Some(share) => Some(
                share
                    .output
                    .acquire_many(cost(&batch, SANDBOX_OUTPUT_BYTES))
                    .await
                    .map_err(|_| Closed)?,
            ),
            None => None,
        };
        let permits = self
            .room
            .acquire_many(cost(&batch, OUTPUT_BYTES))
            .await
            .map_err(|_| Closed)?;
        batch.share.clone_from(&self.share);
        self.tx.send(batch).await.map_err(|_| Closed)?;
        permits.forget();
        if let Some(shared) = shared {
            shared.forget();
        }
        Ok(())
    }
}

/// The permits a batch takes from a queue holding at most `limit` bytes: its
/// bytes, or all of `limit` for a larger batch, which then waits for the queue
/// to empty.
fn cost(batch: &Batch, limit: usize) -> u32 {
    u32::try_from(batch.lines.len().min(limit)).unwrap_or(u32::MAX)
}

/// The OTLP exporter's queue.
#[derive(Debug)]
struct Exporter {
    tx: mpsc::Sender<Batch>,
    /// A permit per byte that may still be queued, given back by the exporter
    /// (see [`otlp::export`]).
    room: Arc<Semaphore>,
    /// Most bytes of one queued batch: a sandbox's share, so that a larger
    /// batch is split rather than never fitting.
    piece: usize,
}

impl Exporter {
    /// Queues `batch`, split at line boundaries into pieces of at most
    /// [`Self::piece`] bytes when it is larger. Pieces that do not fit are
    /// counted in `dropped`.
    fn send_pieces(&self, batch: Batch, dropped: &mut Dropped) {
        if batch.lines.len() <= self.piece {
            if let Err(batch) = self.try_send(batch) {
                dropped.count(&batch.lines);
            }
            return;
        }
        let mut lines = Vec::new();
        for line in batch.lines.split_inclusive(|&b| b == b'\n') {
            if !lines.is_empty() && lines.len().saturating_add(line.len()) > self.piece {
                self.send_piece(&batch, std::mem::take(&mut lines), dropped);
            }
            lines.extend_from_slice(line);
        }
        if !lines.is_empty() {
            self.send_piece(&batch, lines, dropped);
        }
    }

    /// Queues `lines` as a piece of `batch`.
    fn send_piece(&self, batch: &Batch, lines: Vec<u8>, dropped: &mut Dropped) {
        let piece = Batch {
            origin: Arc::clone(&batch.origin),
            observed_ns: batch.observed_ns,
            lines,
            share: batch.share.clone(),
        };
        if let Err(piece) = self.try_send(piece) {
            dropped.count(&piece.lines);
        }
    }

    /// Queues `batch` if it fits, in the queue and in its sandbox's share. When
    /// it does not, `batch` is handed back.
    fn try_send(&self, batch: Batch) -> Result<(), Batch> {
        let Ok(n) = u32::try_from(batch.lines.len()) else {
            return Err(batch);
        };
        let share = batch.share.clone();
        let shared = match &share {
            Some(share) => match share.export.try_acquire_many(n) {
                Ok(permits) => Some(permits),
                Err(_) => return Err(batch),
            },
            None => None,
        };
        let Ok(permits) = self.room.try_acquire_many(n) else {
            return Err(batch);
        };
        self.tx
            .try_send(batch)
            .map_err(mpsc::error::TrySendError::into_inner)?;
        permits.forget();
        if let Some(shared) = shared {
            shared.forget();
        }
        Ok(())
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
        // The sandbox directory is usually gone already.
        let _ = std::fs::remove_file(&self.socket);
    }
}

/// Starts listeners for new sandboxes and stops the ones whose directory is gone.
/// Reads the policy files in `dir`, and again every [`POLICY_RELOAD`], keeping
/// the returned watch up to date while they change.
async fn watch_policies(dir: PathBuf) -> PolicyWatch {
    // A scan that cannot be completed keeps what was read before: a file it
    // could not read may still select a sandbox.
    let load = |dir: PathBuf| async move {
        let loaded = tokio::task::spawn_blocking({
            let dir = dir.clone();
            move || Policies::load(&dir)
        })
        .await;
        match loaded {
            Ok(Ok(policies)) => Some(policies),
            Ok(Err(why)) => {
                eprintln!(
                    "creche-sink: policies in {} not read, those read before stay: {why}",
                    dir.display()
                );
                None
            }
            Err(_) => None,
        }
    };
    // Until a scan completes, no sandbox gets a policy: an empty one could
    // relax a sandbox an unread file selects.
    let first = load(dir.clone()).await.map(Arc::new);
    let (ptx, prx) = watch::channel(first);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(POLICY_RELOAD).await;
            let Some(now) = load(dir.clone()).await else {
                continue;
            };
            ptx.send_if_modified(|old| {
                let changed = old.as_deref() != Some(&now);
                if changed {
                    *old = Some(Arc::new(now));
                }
                changed
            });
            if ptx.is_closed() {
                return;
            }
        }
    });
    prx
}

async fn scan(
    dir: &Path,
    options: &Options,
    (svid, policies): (Option<&SvidWatch>, Option<&PolicyWatch>),
    listeners: &mut HashMap<String, Listener>,
    tx: &Output,
) {
    let mut present = Vec::new();
    if let Ok(mut entries) = tokio::fs::read_dir(dir).await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            if let Ok(name) = entry.file_name().into_string() {
                present.push(name);
            }
        }
    }
    listeners.retain(|name, _| present.contains(name));
    for name in present {
        // Ids end up in paths and in every output line.
        if listeners.contains_key(&name) || !valid_id(&name) {
            continue;
        }
        let sandbox = dir.join(&name);
        // Only once the VMM listens on its vsock socket. The kernel names it.
        let Ok(vmm) = Vmm::probe(&sandbox.join("clh.sock")).await else {
            continue;
        };
        let socket = sandbox.join(format!("clh.sock_{}", options.port));
        let _ = tokio::fs::remove_file(&socket).await;
        let listener = match UnixListener::bind(&socket) {
            Ok(listener) => listener,
            Err(e) => {
                eprintln!("creche-sink: cannot listen on {}: {e}", socket.display());
                continue;
            }
        };
        if let Err(e) = restrict(&socket, &vmm) {
            eprintln!("creche-sink: cannot restrict {}: {e}", socket.display());
        }
        eprintln!("creche-sink: listening for sandbox {}", short(&name));
        let sandbox = Sandbox {
            id: Arc::from(name.as_str()),
            vmm,
            bundles: options.bundles.as_deref().map(Arc::from),
            svid: svid.cloned(),
            guard: Arc::default(),
            policies: policies.cloned(),
            kept: KeptPolicy::default(),
        };
        let task = tokio::spawn(accept(listener, sandbox, options.format, tx.clone()));
        listeners.insert(name, Listener { task, socket });
    }
}

/// Whether `id` is a containerd identifier: ASCII letters and digits in
/// groups joined by single `.`, `_` or `-`, at most [`MAX_ID_LEN`] long.
fn valid_id(id: &str) -> bool {
    id.len() <= MAX_ID_LEN
        && id
            .split(['.', '_', '-'])
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// Lets only the VMM's user connect to `socket`. The peer check refuses other
/// processes anyway. This keeps them from getting that far.
fn restrict(socket: &Path, vmm: &Vmm) -> io::Result<()> {
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
    std::os::unix::fs::chown(socket, Some(vmm.uid()), Some(vmm.gid()))
}

/// A sandbox as its listener knows it.
#[derive(Clone)]
struct Sandbox {
    /// The sandbox directory's name.
    id: Arc<str>,
    /// Its VMM, the only process it accepts connections from.
    vmm: Vmm,
    /// Where to look up its pod.
    bundles: Option<Arc<Path>>,
    /// The SVID to sign its streams with, when signing.
    svid: Option<SvidWatch>,
    /// What its streams showed of the observer's guard, for judging the next.
    guard: Arc<Guard>,
    /// The policy files, when the sink sends policies.
    policies: Option<PolicyWatch>,
    /// The last policy a file selected for it, kept across its connections.
    kept: KeptPolicy,
}

/// A sandbox's last policy a file selected.
type KeptPolicy = Arc<std::sync::Mutex<Option<Encoded>>>;

/// What a stream's lines are checked against, beyond the stream itself, and
/// the policy the sink sends it.
#[derive(Debug, Default)]
struct Checks {
    /// The containers of the sandbox's pod, when it is known.
    containers: Option<Containers>,
    /// The guard evidence of the sandbox's streams.
    guard: Arc<Guard>,
    /// The policy files and what the sandbox is known by, when the sink sends
    /// policies.
    policy: Option<(PolicyWatch, Known)>,
}

/// What a sandbox is known by, owned, for selecting its policy.
#[derive(Clone, Debug)]
struct Known {
    /// Its pod's namespace and name, when known.
    pod: Option<(Arc<str>, Arc<str>)>,
    /// Its id.
    sandbox: Arc<str>,
    /// Its last policy a file selected.
    kept: KeptPolicy,
}

async fn accept(listener: UnixListener, sandbox: Sandbox, format: Format, tx: Output) {
    let tx = tx.for_sandbox(Arc::new(Share::new(
        SANDBOX_OUTPUT_BYTES,
        SANDBOX_OTLP_BYTES,
    )));
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    while let Ok((stream, _)) = listener.accept().await {
        let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
            let reason = format!("{MAX_CONNECTIONS} connections already open");
            let cred = stream.peer_cred().ok();
            let peer = Peer {
                pid: cred.and_then(|c| c.pid()),
                uid: cred.map(|c| c.uid()),
            };
            refused(&sandbox.id, &reason, peer, format, &tx).await;
            continue;
        };
        tokio::spawn(admit(stream, sandbox.clone(), format, tx.clone(), permit));
    }
}

/// Receives from `stream` once its peer has proven to be the sandbox's VMM.
async fn admit(
    stream: UnixStream,
    sandbox: Sandbox,
    format: Format,
    tx: Output,
    _permit: OwnedSemaphorePermit,
) {
    let cred = stream.peer_cred().ok();
    let (pid, uid) = (cred.and_then(|c| c.pid()), cred.map(|c| c.uid()));
    let verdict = match uid {
        Some(uid) => {
            let vmm = sandbox.vmm;
            tokio::task::spawn_blocking(move || peer::check(pid, uid, &vmm))
                .await
                .unwrap_or(Err(Refusal::Io(io::ErrorKind::Other)))
        }
        None => Err(Refusal::NoPid),
    };
    let peer = Peer { pid, uid };
    match verdict {
        Ok(()) => {
            let (origin, containers, pod) = origin(&sandbox).await;
            let signing = match &sandbox.svid {
                None => Signing::Off,
                Some(svid) => svid
                    .borrow()
                    .clone()
                    .map_or(Signing::Waiting, Signing::With),
            };
            let policy = sandbox.policies.clone().map(|p| {
                let known = Known {
                    pod,
                    sandbox: Arc::clone(&sandbox.id),
                    kept: Arc::clone(&sandbox.kept),
                };
                (p, known)
            });
            let checks = Checks {
                containers,
                guard: Arc::clone(&sandbox.guard),
                policy,
            };
            receive(stream, origin, checks, peer, signing, format, tx).await;
        }
        Err(refusal) => refused(&sandbox.id, &refusal.to_string(), peer, format, &tx).await,
    }
}

/// Logs a refused connection and, in JSON, reports it as a
/// `creche.sink.refused` line, outside any stream.
async fn refused(sandbox: &str, reason: &str, peer: Peer, format: Format, tx: &Output) {
    eprintln!(
        "creche-sink: refusing a connection to {}: {reason}",
        short(sandbox)
    );
    if format == Format::Json {
        let mut fields = vec![("creche.sink.refusal", Value::Str(reason))];
        fields.extend(peer.fields());
        let (origin, now) = (Arc::new(Origin::from(sandbox)), now_ns());
        let mut lines = Vec::new();
        sink_event(
            &origin,
            "creche.sink.refused",
            now,
            None,
            &fields,
            &mut lines,
        );
        let _ = tx
            .send(Batch {
                origin,
                observed_ns: now,
                lines,
                share: None,
            })
            .await;
    }
}

/// The process at the other end of a connection, as the kernel reports it.
#[derive(Clone, Copy, Debug)]
struct Peer {
    pid: Option<i32>,
    uid: Option<u32>,
}

impl Peer {
    /// `creche.peer.pid` and `creche.peer.uid`, for those known.
    fn fields(self) -> Vec<(&'static str, Value<'static>)> {
        let pid = self
            .pid
            .and_then(|pid| u64::try_from(pid).ok())
            .map(|pid| ("creche.peer.pid", Value::Num(pid)));
        let uid = self
            .uid
            .map(|uid| ("creche.peer.uid", Value::Num(u64::from(uid))));
        pid.into_iter().chain(uid).collect()
    }
}

/// A new stream id, unique across connections and sink restarts: the sink's
/// start time in hex and a counter.
fn stream_id() -> String {
    static START: OnceLock<u64> = OnceLock::new();
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let start = START.get_or_init(now_ns);
    format!("{start:x}-{}", COUNT.fetch_add(1, Ordering::Relaxed))
}

/// What the host attests about `sandbox`: its id and, when a bundle directory is
/// set, the pod the container runtime recorded for it. Looked up once per
/// connection, so a stream's pod cannot change while it runs. When the pod is
/// known, also the checker for the containers the guest claims, and the pod's
/// namespace and name.
async fn origin(sandbox: &Sandbox) -> (Origin, Option<Containers>, Option<(Arc<str>, Arc<str>)>) {
    let Some(bundles) = sandbox.bundles.clone() else {
        return (Origin::from(&*sandbox.id), None, None);
    };
    let (dir, id) = (Arc::clone(&bundles), Arc::clone(&sandbox.id));
    let attribution = tokio::task::spawn_blocking(move || k8s::resolve(&dir, &id))
        .await
        .unwrap_or(Err(Unresolved::Unreadable))
        .map_or_else(Attribution::Unresolved, Attribution::Pod);
    let containers = match &attribution {
        Attribution::Pod(_) => Some(Containers::new(bundles, Arc::clone(&sandbox.id))),
        Attribution::Unresolved(why) => {
            eprintln!(
                "creche-sink: no pod for sandbox {}: {why}",
                short(&sandbox.id)
            );
            None
        }
        Attribution::None => None,
    };
    let pod = match &attribution {
        Attribution::Pod(pod) => Some((Arc::clone(&pod.namespace), Arc::clone(&pod.name))),
        _ => None,
    };
    (Origin::new(&sandbox.id, &attribution), containers, pod)
}

/// Decodes one connection until it closes or turns out to be corrupt.
///
/// The stream starts with a `creche.stream.start` line naming its peer and ends
/// with a `creche.stream.end` line saying why, then the last audit checkpoint.
async fn receive(
    stream: UnixStream,
    origin: Origin,
    checks: Checks,
    peer: Peer,
    signing: Signing,
    format: Format,
    tx: Output,
) {
    let id = stream_id();
    let origin = Arc::new(origin.with_stream(&id));
    let batch = |observed_ns, lines| Batch {
        origin: Arc::clone(&origin),
        observed_ns,
        lines,
        share: None,
    };
    let (mut decoder, signed) = audited(&signing, format, &id);
    if let Some(containers) = checks.containers {
        decoder = decoder.with_containers(containers);
    }
    decoder = decoder.with_guard(&checks.guard);
    let (mut stream, writer) = stream.into_split();
    let sent = SentPolicies::default();
    if checks.policy.is_some() {
        decoder = decoder.with_policies_sent(sent.clone());
    }
    let mut delivery = Delivery::Waiting {
        policy: checks.policy,
        writer,
        sent,
        opening: Vec::new(),
    };
    let mut fields = peer.fields();
    fields.extend(signed.iter().map(|(k, v)| (*k, Value::Str(v))));
    let mut lines = Vec::new();
    let now = now_ns();
    decoder.event(&origin, "creche.stream.start", now, &fields, &mut lines);
    if !lines.is_empty() && tx.send(batch(now, lines)).await.is_err() {
        return;
    }
    let mut chunk = vec![0; READ_CHUNK];
    let mut held = Duration::ZERO;
    let reason = loop {
        let n = match stream.read(&mut chunk).await {
            Ok(0) => break "closed",
            Err(_) => break "read_error",
            Ok(n) => n,
        };
        delivery.opened(chunk.get(..n).unwrap_or_default());
        let now = now_ns();
        decoder.held_back(held);
        // Decoding may block: the first claim of each container reads its
        // bundle. One thread runs every stream, so it decodes elsewhere.
        let done = tokio::task::spawn_blocking({
            let origin = Arc::clone(&origin);
            move || {
                let mut lines = Vec::new();
                let data = chunk.get(..n).unwrap_or_default();
                let fed = decoder.feed_at(data, &origin, now, &mut lines);
                (decoder, chunk, lines, fed)
            }
        })
        .await;
        let Ok((back, buf, lines, fed)) = done else {
            eprintln!(
                "creche-sink: decoding a stream from {} failed",
                short(origin.id())
            );
            return;
        };
        (decoder, chunk) = (back, buf);
        // Lines decoded before a corrupt record are still sent.
        let sending = tokio::time::Instant::now();
        if !lines.is_empty() && tx.send(batch(now, lines)).await.is_err() {
            return;
        }
        held = sending.elapsed();
        if let Err(e) = fed {
            eprintln!(
                "creche-sink: dropping corrupt stream from {}: {e}",
                short(origin.id())
            );
            break "corrupt";
        }
    };
    // Sending stops with the stream: the sender is dropped here.
    drop(delivery);
    let mut lines = Vec::new();
    let now = now_ns();
    decoder.note_guard(&origin, now, &mut lines);
    decoder.event(
        &origin,
        "creche.stream.end",
        now,
        &[("creche.stream.end_reason", Value::Str(reason))],
        &mut lines,
    );
    decoder.finish(&origin, now, &mut lines);
    let _ = tx.send(batch(now, lines)).await;
}

/// A decoder for stream `id` keeping an audit chain, signed when `signing`
/// has an SVID, and the fields that say how.
fn audited(
    signing: &Signing,
    format: Format,
    id: &str,
) -> (StreamDecoder, Vec<(&'static str, String)>) {
    match signing {
        Signing::With(svid) => match StreamDecoder::new(format).with_signed_audit(id, svid) {
            Ok(signed) => signed,
            Err(e) => {
                eprintln!("creche-sink: stream {id} is not signed: {e}");
                (StreamDecoder::new(format).with_audit(), Vec::new())
            }
        },
        Signing::Waiting => {
            eprintln!("creche-sink: no SVID yet, stream {id} is not signed");
            (StreamDecoder::new(format).with_audit(), Vec::new())
        }
        Signing::Off => (StreamDecoder::new(format).with_audit(), Vec::new()),
    }
}

/// Sending a stream its sandbox's policy, once its hello says the observer
/// takes one.
enum Delivery {
    /// Before the stream's first record is in.
    Waiting {
        policy: Option<(PolicyWatch, Known)>,
        writer: OwnedWriteHalf,
        sent: SentPolicies,
        /// The stream's first bytes, until they hold its first record.
        opening: Vec<u8>,
    },
    /// Sending, while this task runs.
    Sending(#[expect(dead_code, reason = "held only to stop the sender when dropped")] Sender),
    /// The stream takes no policy.
    Off,
}

impl Delivery {
    /// Takes the stream's next bytes, and starts sending once its first record
    /// is a hello from an observer that takes a policy.
    fn opened(&mut self, data: &[u8]) {
        let Self::Waiting { opening, .. } = self else {
            return;
        };
        let want = usize::from(HELLO_LEN).saturating_sub(opening.len());
        opening.extend_from_slice(data.get(..want.min(data.len())).unwrap_or_default());
        if opening.len() < usize::from(HELLO_LEN) {
            return;
        }
        let takes = matches!(
            creche_wire::decode(opening),
            Ok(Some((record, _)))
                if matches!(record.body, Body::Hello { flags, .. } if flags.contains(HelloFlags::POLICY))
        );
        let Self::Waiting {
            policy,
            writer,
            sent,
            ..
        } = std::mem::replace(self, Self::Off)
        else {
            return;
        };
        if let (true, Some((policies, known))) = (takes, policy) {
            *self = Self::Sending(Sender(tokio::spawn(deliver(writer, policies, known, sent))));
        } else {
            // Dropping it would shut the connection's sending side, which the
            // observer takes for the host going away.
            writer.forget();
        }
    }
}

/// A policy sender, stopped when dropped: on any way out of the stream, the
/// sender must not hold the connection open.
struct Sender(JoinHandle<()>);

impl Drop for Sender {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Sends the sandbox's policy on `writer`, and again whenever it changes. A
/// sandbox more than one file selects gets none. One that a file selected
/// keeps that policy, across its connections too, when no file selects it any
/// more or the files cannot be read: relaxing it takes a file that selects it
/// (ADR 0021). A policy the observer could not put in force is sent again,
/// waiting longer each time, unless the policy changes meanwhile.
async fn deliver(
    mut writer: OwnedWriteHalf,
    mut policies: PolicyWatch,
    known: Known,
    sent: SentPolicies,
) {
    let mut last = None;
    // The policy not put in force, the wait before sending it again, and when.
    let mut failing = None;
    let mut retry = POLICY_RETRY;
    let mut due = None;
    loop {
        if let Some(encoded) = wanted(&mut policies, &known)
            && last != Some(encoded.digest)
        {
            if failing != Some(encoded.digest) {
                failing = None;
                retry = POLICY_RETRY;
            }
            due = None;
            sent.push(encoded.digest);
            if writer.write_all(&encoded.records).await.is_err() {
                return;
            }
            last = Some(encoded.digest);
        }
        match next_event(&mut policies, &sent, due).await {
            Event::Closed => return,
            Event::Changed | Event::Nothing => {}
            Event::Due => {
                due = None;
                last = None;
            }
            Event::NotApplied(digest) => {
                if Some(digest) == last {
                    failing = last;
                    due = Some(tokio::time::Instant::now() + retry);
                    retry = (retry * 2).min(POLICY_RETRY_MAX);
                }
            }
        }
    }
}

/// What woke a policy sender.
enum Event {
    /// The policy files changed.
    Changed,
    /// They will not change again: the sink is stopping.
    Closed,
    /// The observer could not put the policy with this digest in force.
    NotApplied([u8; 32]),
    /// A refusal already taken.
    Nothing,
    /// The time to send a policy not put in force again came.
    Due,
}

/// Waits for the policy files to change, the observer to refuse a policy, or
/// `due` to pass.
async fn next_event(
    policies: &mut PolicyWatch,
    sent: &SentPolicies,
    due: Option<tokio::time::Instant>,
) -> Event {
    use std::task::Poll;
    let mut changed = std::pin::pin!(policies.changed());
    let mut refused = std::pin::pin!(sent.next_not_applied());
    let mut sleep = std::pin::pin!(due.map(tokio::time::sleep_until));
    std::future::poll_fn(|cx| {
        if let Poll::Ready(r) = changed.as_mut().poll(cx) {
            return Poll::Ready(if r.is_ok() {
                Event::Changed
            } else {
                Event::Closed
            });
        }
        if let Poll::Ready(r) = refused.as_mut().poll(cx) {
            return Poll::Ready(r.map_or(Event::Nothing, Event::NotApplied));
        }
        match sleep.as_mut().as_pin_mut() {
            Some(sleep) => sleep.poll(cx).map(|()| Event::Due),
            None => Poll::Pending,
        }
    })
    .await
}

/// The policy the sandbox should have now, `None` to leave it as it is.
fn wanted(policies: &mut PolicyWatch, known: &Known) -> Option<Encoded> {
    let all = policies.borrow_and_update();
    let mut kept = known
        .kept
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(all) = all.as_deref() else {
        return kept.clone();
    };
    let subject = Subject {
        pod: known.pod.as_ref().map(|(ns, name)| (&**ns, &**name)),
        sandbox: &known.sandbox,
    };
    match all.select(&subject) {
        Selection::One(encoded) => {
            *kept = Some(encoded.clone());
            Some(encoded.clone())
        }
        Selection::Empty(empty) => Some(kept.clone().unwrap_or(empty)),
        Selection::Ambiguous(names) => {
            let names: Vec<_> = names.iter().map(|n| n.display().to_string()).collect();
            eprintln!(
                "creche-sink: no new policy for sandbox {}: selected by {}",
                short(&known.sandbox),
                names.join(", ")
            );
            kept.clone()
        }
    }
}

/// Writes batches in arrival order, flushing whenever the backlog is empty, and
/// gives their room back (see [`Output`]).
async fn write_output(
    mut rx: mpsc::Receiver<Batch>,
    room: Arc<Semaphore>,
    out: impl AsyncWrite + Unpin,
    exporter: Option<Exporter>,
) -> io::Result<()> {
    let mut out = tokio::io::BufWriter::new(out);
    let mut dropped = Dropped::default();
    while let Some(batch) = rx.recv().await {
        out.write_all(&batch.lines).await?;
        let given = |limit| usize::try_from(cost(&batch, limit)).unwrap_or(limit);
        room.add_permits(given(OUTPUT_BYTES));
        if let Some(share) = &batch.share {
            share.output.add_permits(given(SANDBOX_OUTPUT_BYTES));
        }
        if rx.is_empty() {
            out.flush().await?;
        }
        if let Some(exporter) = &exporter {
            exporter.send_pieces(batch, &mut dropped);
        }
    }
    out.flush().await
}

/// Lines the exporter had no room for, reported now and then.
struct Dropped {
    lines: u64,
    reported: tokio::time::Instant,
}

impl Default for Dropped {
    fn default() -> Self {
        Self {
            lines: 0,
            reported: tokio::time::Instant::now(),
        }
    }
}

impl Dropped {
    #[expect(
        clippy::naive_bytecount,
        reason = "only runs while the exporter is behind, not worth a dependency"
    )]
    fn count(&mut self, lines: &[u8]) {
        let n = lines.iter().filter(|&&b| b == b'\n').count();
        self.lines = self
            .lines
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if self.reported.elapsed() >= DROP_REPORT {
            eprintln!(
                "creche-sink: the OTLP exporter is behind, {} lines dropped so far",
                self.lines
            );
            self.reported = tokio::time::Instant::now();
        }
    }
}

/// The first 12 characters of a sandbox id, for log messages.
fn short(id: &str) -> &str {
    id.get(..12).unwrap_or(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use creche_wire::policy::Refusal as PolicyRefusal;
    use creche_wire::{
        HEARTBEAT_LEN, HELLO_LEN, Header, HeartbeatRecord, HelloFlags, HelloRecord, Kind, VERSION,
    };
    use std::future::Future;
    use std::os::unix::fs::MetadataExt as _;
    use tokio::io::AsyncRead;
    use zerocopy::IntoBytes as _;

    const DEADLINE: Duration = Duration::from_secs(5);

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// Fails the test instead of hanging when `fut` does not finish.
    async fn within<T>(fut: impl Future<Output = T>) -> T {
        tokio::time::timeout(DEADLINE, fut)
            .await
            .expect("timed out")
    }

    /// A fresh directory, removed when dropped. Created atomically under a new,
    /// unpredictable name, so files another user planted in advance are not
    /// followed. Its mode follows the umask, so others may read it, and under a
    /// shared temp root without the sticky bit another user could still replace
    /// it afterwards.
    fn test_dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    /// The record the observer opens every connection with.
    fn hello() -> HelloRecord {
        HelloRecord {
            header: Header::for_observer(Kind::Hello, HELLO_LEN, 9, 1),
            version: VERSION,
            flags: HelloFlags::DEDUP,
        }
    }

    fn heartbeat() -> HeartbeatRecord {
        HeartbeatRecord {
            header: Header::for_observer(Kind::Heartbeat, HEARTBEAT_LEN, 9, 1),
            ..HeartbeatRecord::default()
        }
    }

    /// JSON on port 7000, looking up pods under `bundles`.
    fn options(bundles: Option<&Path>) -> Options {
        Options {
            port: 7000,
            format: Format::Json,
            bundles: bundles.map(Path::to_path_buf),
            otlp: None,
            spiffe: None,
            policies: None,
        }
    }

    /// Listens on the sandbox's vsock socket the way its VMM would, which makes
    /// this test process the VMM the sink accepts connections from.
    fn vmm(sandbox: &Path) -> std::os::unix::net::UnixListener {
        std::os::unix::net::UnixListener::bind(sandbox.join("clh.sock")).unwrap()
    }

    /// One listening sandbox under a fresh directory, served by `vmm`.
    async fn listening() -> (
        tempfile::TempDir,
        std::os::unix::net::UnixListener,
        HashMap<String, Listener>,
        mpsc::Receiver<Batch>,
    ) {
        let tmp = test_dir();
        let sandbox = tmp.path().join("0123456789abcdef");
        tokio::fs::create_dir_all(&sandbox).await.unwrap();
        let vmm = vmm(&sandbox);
        let (tx, rx) = channel(8);
        let mut listeners = HashMap::new();
        scan(
            tmp.path(),
            &options(None),
            (None, None),
            &mut listeners,
            &tx,
        )
        .await;
        assert_eq!(listeners.len(), 1);
        (tmp, vmm, listeners, rx)
    }

    /// Connects to the sandbox's port 7000 socket.
    async fn connect(tmp: &tempfile::TempDir) -> UnixStream {
        UnixStream::connect(tmp.path().join("0123456789abcdef/clh.sock_7000"))
            .await
            .unwrap()
    }

    /// Whether the sink closed `stream` without sending anything.
    async fn closed(stream: &mut UnixStream) -> bool {
        let mut buf = [0; 1];
        matches!(within(stream.read(&mut buf)).await, Ok(0) | Err(_))
    }

    /// The next line that is not the sink's own stream or audit line.
    async fn record_line(rx: &mut mpsc::Receiver<Batch>) -> serde_json::Value {
        loop {
            let batch = within(rx.recv()).await.unwrap();
            for line in batch.lines.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
                let v: serde_json::Value = serde_json::from_slice(line).unwrap();
                let name = v["event.name"].as_str().unwrap_or_default();
                if !name.starts_with("creche.stream.") && !name.starts_with("creche.audit.") {
                    return v;
                }
            }
        }
    }

    /// The first line in the next read from `out`.
    async fn read_line(out: &mut (impl AsyncRead + Unpin)) -> serde_json::Value {
        let mut buf = vec![0; 4096];
        let n = within(out.read(&mut buf)).await.unwrap();
        let first = buf[..n].split(|&b| b == b'\n').next().unwrap();
        serde_json::from_slice(first).unwrap()
    }

    #[test]
    fn listens_only_once_the_vmm_socket_exists_and_stops_when_the_sandbox_goes() {
        runtime().block_on(async {
            let tmp = test_dir();
            let dir = tmp.path();
            let sandbox = dir.join("0123456789abcdef");
            tokio::fs::create_dir_all(&sandbox).await.unwrap();
            let (tx, mut rx) = channel(8);
            let mut listeners = HashMap::new();

            scan(dir, &options(None), (None, None), &mut listeners, &tx).await;
            assert!(listeners.is_empty(), "no clh.sock yet");
            tokio::fs::write(sandbox.join("clh.sock"), b"")
                .await
                .unwrap();
            scan(dir, &options(None), (None, None), &mut listeners, &tx).await;
            assert!(listeners.is_empty(), "nobody listens on clh.sock");
            tokio::fs::remove_file(sandbox.join("clh.sock"))
                .await
                .unwrap();

            let _vmm = vmm(&sandbox);
            scan(dir, &options(None), (None, None), &mut listeners, &tx).await;
            assert_eq!(listeners.len(), 1);
            let mode = std::fs::metadata(sandbox.join("clh.sock_7000"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);

            let mut guest = UnixStream::connect(sandbox.join("clh.sock_7000"))
                .await
                .unwrap();
            guest.write_all(heartbeat().as_bytes()).await.unwrap();
            let line = record_line(&mut rx).await;
            assert_eq!(line["creche.sandbox.id"], "0123456789abcdef");
            assert_eq!(line["event.name"], "creche.observer.heartbeat");

            tokio::fs::remove_dir_all(&sandbox).await.unwrap();
            scan(dir, &options(None), (None, None), &mut listeners, &tx).await;
            assert!(listeners.is_empty());
        });
    }

    #[test]
    fn run_writes_lines_until_its_output_fails() {
        runtime().block_on(async {
            let tmp = test_dir();
            let dir = tmp.path().to_path_buf();
            let sandbox = dir.join("fedcba9876543210");
            tokio::fs::create_dir_all(&sandbox).await.unwrap();
            let _vmm = vmm(&sandbox);
            let (out, mut reader) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(run_with(
                dir.clone(),
                Options {
                    port: 7001,
                    ..options(None)
                },
                out,
            ));

            let socket = sandbox.join("clh.sock_7001");
            within(async {
                while !socket.exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await;
            let mut guest = UnixStream::connect(&socket).await.unwrap();
            guest.write_all(heartbeat().as_bytes()).await.unwrap();
            let line = read_line(&mut reader).await;
            assert_eq!(line["creche.sandbox.id"], "fedcba9876543210");

            // Closing the output ends the sink with an error.
            drop(reader);
            guest.write_all(heartbeat().as_bytes()).await.unwrap();
            assert!(within(server).await.unwrap().is_err());
        });
    }

    /// Writes a policy file, in a directory, only their owner can write,
    /// whatever the umask.
    fn put_policy(path: &Path, text: &str) {
        let dir = path.parent().unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    /// A stream of sandbox `sb` under `policies`, received from `host`.
    fn policed(host: UnixStream, policies: Policies, tx: Output) -> tokio::task::JoinHandle<()> {
        let (ptx, prx) = watch::channel(Some(Arc::new(policies)));
        // The sender lives as long as the stream: it is leaked for the test.
        std::mem::forget(ptx);
        let known = Known {
            pod: None,
            sandbox: Arc::from("sb"),
            kept: KeptPolicy::default(),
        };
        let checks = Checks {
            policy: Some((prx, known)),
            ..Checks::default()
        };
        let peer = Peer {
            pid: None,
            uid: None,
        };
        tokio::spawn(receive(
            host,
            Origin::from("sb"),
            checks,
            peer,
            Signing::Off,
            Format::Json,
            tx,
        ))
    }

    #[test]
    fn an_observer_that_takes_a_policy_gets_its_sandboxes_and_confirms_it() {
        use creche_wire::policy::{POLICY_APPLIED_LEN, PolicyAppliedRecord};
        runtime().block_on(async {
            let tmp = test_dir();
            put_policy(
                &tmp.path().join("sb.json"),
                r#"{"select": {"sandbox": "sb"}, "scope": "/work", "default": "allow",
                    "mode": "audit", "rules": [{"action": "deny", "exec": "/tmp/"}]}"#,
            );
            let policies = Policies::load(tmp.path()).unwrap();
            let Selection::One(want) = policies.select(&Subject {
                pod: None,
                sandbox: "sb",
            }) else {
                panic!("the file does not select sb");
            };
            let want = want.clone();
            // An observer that takes no policy gets none.
            let (tx, _rx) = channel(8);
            let (mut guest, host) = UnixStream::pair().unwrap();
            let task = policed(host, policies.clone(), tx);
            guest.write_all(hello().as_bytes()).await.unwrap();
            let mut buf = [0; 64];
            assert!(
                tokio::time::timeout(Duration::from_millis(200), guest.read(&mut buf))
                    .await
                    .is_err()
            );
            drop(guest);
            within(task).await.unwrap();
            // One that does gets the records, and its confirmation is checked.
            let (tx, mut rx) = channel(8);
            let (mut guest, host) = UnixStream::pair().unwrap();
            let task = policed(host, policies, tx);
            let mut taking = hello();
            taking.flags = taking.flags.with(HelloFlags::POLICY);
            // The hello may come in pieces.
            let (head, tail) = taking.as_bytes().split_at(10);
            guest.write_all(head).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            guest.write_all(tail).await.unwrap();
            let mut got = vec![0; want.records.len()];
            within(guest.read_exact(&mut got)).await.unwrap();
            assert_eq!(got, want.records);
            let applied = |digest| PolicyAppliedRecord {
                header: Header::for_observer(Kind::PolicyApplied, POLICY_APPLIED_LEN, 9, 2),
                digest,
            };
            guest
                .write_all(&[applied(want.digest).as_bytes(), applied([0; 32]).as_bytes()].concat())
                .await
                .unwrap();
            guest.shutdown().await.unwrap();
            within(task).await.unwrap();
            // Sending stopped with the stream: the connection is closed.
            assert!(closed(&mut guest).await);
            let mut output = Vec::new();
            while let Ok(batch) = rx.try_recv() {
                output.extend(batch.lines);
            }
            let sent: Vec<serde_json::Value> = output
                .split(|&b| b == b'\n')
                .filter(|l| !l.is_empty())
                .map(|l| serde_json::from_slice::<serde_json::Value>(l).unwrap())
                .filter(|v| v["event.name"] == "creche.policy.applied")
                .map(|v| v["creche.policy.sent"].clone())
                .collect();
            assert_eq!(sent, [true, false]);
        });
    }

    #[test]
    fn a_sandbox_no_file_selects_gets_the_empty_policy() {
        runtime().block_on(async {
            let (tx, _rx) = channel(8);
            let (mut guest, host) = UnixStream::pair().unwrap();
            let task = policed(host, Policies::default(), tx);
            let mut taking = hello();
            taking.flags = taking.flags.with(HelloFlags::POLICY);
            guest.write_all(taking.as_bytes()).await.unwrap();
            let want = crate::policy::empty();
            let mut got = vec![0; want.records.len()];
            within(guest.read_exact(&mut got)).await.unwrap();
            assert_eq!(got, want.records);
            drop(guest);
            within(task).await.unwrap();
        });
    }

    #[test]
    fn a_sandbox_keeps_its_policy_when_no_file_selects_it_any_more() {
        runtime().block_on(async {
            let tmp = test_dir();
            let file = tmp.path().join("sb.json");
            let text = |prefix: &str| {
                format!(
                    r#"{{"select": {{"sandbox": "sb"}}, "scope": "/", "default": "allow",
                        "mode": "audit", "rules": [{{"action": "deny", "exec": "{prefix}"}}]}}"#
                )
            };
            put_policy(&file, &text("/tmp/"));
            let (ptx, prx) = watch::channel(Some(Arc::new(Policies::load(tmp.path()).unwrap())));
            let (tx, _rx) = channel(8);
            let (mut guest, host) = UnixStream::pair().unwrap();
            let checks = Checks {
                policy: Some((
                    prx,
                    Known {
                        pod: None,
                        sandbox: Arc::from("sb"),
                        kept: KeptPolicy::default(),
                    },
                )),
                ..Checks::default()
            };
            let peer = Peer {
                pid: None,
                uid: None,
            };
            let task = tokio::spawn(receive(
                host,
                Origin::from("sb"),
                checks,
                peer,
                Signing::Off,
                Format::Json,
                tx,
            ));
            let mut taking = hello();
            taking.flags = taking.flags.with(HelloFlags::POLICY);
            guest.write_all(taking.as_bytes()).await.unwrap();
            let first = Policies::load(tmp.path()).unwrap();
            let Selection::One(first) = first.select(&Subject {
                pod: None,
                sandbox: "sb",
            }) else {
                panic!("not selected");
            };
            let mut got = vec![0; first.records.len()];
            within(guest.read_exact(&mut got)).await.unwrap();
            // The file goes: nothing is sent, the policy stays.
            std::fs::remove_file(&file).unwrap();
            ptx.send_replace(Some(Arc::new(Policies::load(tmp.path()).unwrap())));
            let mut buf = [0; 64];
            assert!(
                tokio::time::timeout(Duration::from_millis(200), guest.read(&mut buf))
                    .await
                    .is_err()
            );
            // A file selecting it again replaces it.
            put_policy(&file, &text("/var/"));
            ptx.send_replace(Some(Arc::new(Policies::load(tmp.path()).unwrap())));
            let n = within(guest.read(&mut buf)).await.unwrap();
            assert!(n > 0);
            drop(guest);
            within(task).await.unwrap();
        });
    }

    /// A stream of sandbox `sb` under the policies `prx` gives, with `kept` as
    /// its kept policy, received from `host`.
    fn policed_with(
        host: UnixStream,
        prx: PolicyWatch,
        kept: &KeptPolicy,
        tx: Output,
    ) -> tokio::task::JoinHandle<()> {
        let checks = Checks {
            policy: Some((
                prx,
                Known {
                    pod: None,
                    sandbox: Arc::from("sb"),
                    kept: Arc::clone(kept),
                },
            )),
            ..Checks::default()
        };
        let peer = Peer {
            pid: None,
            uid: None,
        };
        tokio::spawn(receive(
            host,
            Origin::from("sb"),
            checks,
            peer,
            Signing::Off,
            Format::Json,
            tx,
        ))
    }

    /// A hello from an observer that takes a policy.
    fn taking_hello() -> HelloRecord {
        let mut h = hello();
        h.flags = h.flags.with(HelloFlags::POLICY);
        h
    }

    #[test]
    fn a_kept_policy_outlasts_the_connection_and_a_not_applied_one_is_sent_again() {
        use creche_wire::policy::{POLICY_REFUSED_LEN, PolicyRefusedRecord};
        runtime().block_on(async {
            let tmp = test_dir();
            let file = tmp.path().join("sb.json");
            put_policy(
                &file,
                r#"{"select": {"sandbox": "sb"}, "scope": "/", "default": "allow",
                    "mode": "audit", "rules": [{"action": "deny", "exec": "/tmp/"}]}"#,
            );
            let (ptx, prx) = watch::channel(Some(Arc::new(Policies::load(tmp.path()).unwrap())));
            let all = Arc::clone(ptx.borrow().as_ref().unwrap());
            let Selection::One(want) = all.select(&Subject {
                pod: None,
                sandbox: "sb",
            }) else {
                panic!("not selected");
            };
            let want = want.clone();
            let kept = KeptPolicy::default();
            let (tx, _rx) = channel(8);
            let (mut guest, host) = UnixStream::pair().unwrap();
            let task = policed_with(host, prx.clone(), &kept, tx.clone());
            guest.write_all(taking_hello().as_bytes()).await.unwrap();
            let mut got = vec![0; want.records.len()];
            within(guest.read_exact(&mut got)).await.unwrap();
            // The observer could not put it in force: it comes again.
            let refused = PolicyRefusedRecord {
                header: Header::for_observer(Kind::PolicyRefused, POLICY_REFUSED_LEN, 9, 2),
                digest: want.digest,
                reason: PolicyRefusal::NotApplied.code(),
                reserved: [0; 6],
            };
            guest.write_all(refused.as_bytes()).await.unwrap();
            let mut again = vec![0; want.records.len()];
            within(guest.read_exact(&mut again)).await.unwrap();
            assert_eq!(again, want.records);
            drop(guest);
            within(task).await.unwrap();
            // The file goes, and the observer connects again: it gets the
            // policy it had, not the empty one.
            std::fs::remove_file(&file).unwrap();
            ptx.send_replace(Some(Arc::new(Policies::load(tmp.path()).unwrap())));
            let (mut guest, host) = UnixStream::pair().unwrap();
            let task = policed_with(host, prx, &kept, tx);
            guest.write_all(taking_hello().as_bytes()).await.unwrap();
            let mut got = vec![0; want.records.len()];
            within(guest.read_exact(&mut got)).await.unwrap();
            assert_eq!(got, want.records);
            drop(guest);
            within(task).await.unwrap();
        });
    }

    #[test]
    fn only_a_not_applied_refusal_of_the_last_policy_is_retried_and_backoff_grows() {
        use creche_wire::policy::{POLICY_REFUSED_LEN, PolicyRefusedRecord};
        runtime().block_on(async {
            tokio::time::pause();
            let tmp = test_dir();
            put_policy(
                &tmp.path().join("sb.json"),
                r#"{"select": {"sandbox": "sb"}, "scope": "/", "default": "allow",
                    "mode": "audit", "rules": [{"action": "deny", "exec": "/tmp/"}]}"#,
            );
            let (ptx, prx) = watch::channel(Some(Arc::new(Policies::load(tmp.path()).unwrap())));
            let all = Arc::clone(prx.borrow().as_ref().unwrap());
            let Selection::One(want) = all.select(&Subject {
                pod: None,
                sandbox: "sb",
            }) else {
                panic!("not selected");
            };
            let want = want.clone();
            let (tx, _rx) = channel(8);
            let (mut guest, host) = UnixStream::pair().unwrap();
            let task = policed_with(host, prx, &KeptPolicy::default(), tx);
            guest.write_all(taking_hello().as_bytes()).await.unwrap();
            let mut got = vec![0; want.records.len()];
            within(guest.read_exact(&mut got)).await.unwrap();
            let refuse = |digest, reason: PolicyRefusal| PolicyRefusedRecord {
                header: Header::for_observer(Kind::PolicyRefused, POLICY_REFUSED_LEN, 9, 2),
                digest,
                reason: reason.code(),
                reserved: [0; 6],
            };
            // Another reason, or another policy: nothing comes again.
            for r in [
                refuse(want.digest, PolicyRefusal::TooManyRules),
                refuse([7; 32], PolicyRefusal::NotApplied),
            ] {
                guest.write_all(r.as_bytes()).await.unwrap();
                let mut buf = [0; 8];
                let quiet = tokio::time::timeout(POLICY_RETRY_MAX * 2, guest.read(&mut buf));
                assert!(quiet.await.is_err());
            }
            // Not applied: sent again after POLICY_RETRY, then after twice that.
            for wait in [POLICY_RETRY, POLICY_RETRY * 2] {
                let start = tokio::time::Instant::now();
                guest
                    .write_all(refuse(want.digest, PolicyRefusal::NotApplied).as_bytes())
                    .await
                    .unwrap();
                tokio::time::timeout(POLICY_RETRY_MAX * 2, guest.read_exact(&mut got))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(got, want.records);
                assert!(start.elapsed() >= wait, "{:?} < {wait:?}", start.elapsed());
            }
            // A new policy does not wait out the backoff.
            let start = tokio::time::Instant::now();
            guest
                .write_all(refuse(want.digest, PolicyRefusal::NotApplied).as_bytes())
                .await
                .unwrap();
            tokio::task::yield_now().await;
            put_policy(
                &tmp.path().join("sb.json"),
                r#"{"select": {"sandbox": "sb"}, "scope": "/", "default": "allow",
                    "mode": "audit", "rules": [{"action": "deny", "exec": "/var/"}]}"#,
            );
            ptx.send_replace(Some(Arc::new(Policies::load(tmp.path()).unwrap())));
            let mut buf = [0; 8];
            tokio::time::timeout(POLICY_RETRY_MAX * 2, guest.read_exact(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(start.elapsed() < POLICY_RETRY, "{:?}", start.elapsed());
            drop(guest);
            tokio::time::timeout(POLICY_RETRY_MAX, task)
                .await
                .unwrap()
                .unwrap();
        });
    }

    #[test]
    fn the_kept_policy_stays_before_the_first_scan_and_while_files_disagree() {
        let tmp = test_dir();
        for (name, prefix) in [("a.json", "/tmp/"), ("b.json", "/var/")] {
            put_policy(
                &tmp.path().join(name),
                &format!(
                    r#"{{"select": {{"sandbox": "sb"}}, "scope": "/", "default": "allow",
                        "mode": "audit", "rules": [{{"action": "deny", "exec": "{prefix}"}}]}}"#
                ),
            );
        }
        let kept = crate::policy::empty();
        let known = Known {
            pod: None,
            sandbox: Arc::from("sb"),
            kept: Arc::new(std::sync::Mutex::new(Some(kept.clone()))),
        };
        let both = Some(Arc::new(Policies::load(tmp.path()).unwrap()));
        let (_ptx, mut prx) = watch::channel(both);
        assert_eq!(wanted(&mut prx, &known), Some(kept.clone()));
        let (_ptx, mut prx) = watch::channel(None);
        assert_eq!(wanted(&mut prx, &known), Some(kept));
        *known.kept.lock().unwrap() = None;
        assert_eq!(wanted(&mut prx, &known), None);
    }

    #[test]
    fn no_policies_are_published_until_a_scan_completes() {
        if rustix::process::geteuid().as_raw() == 0 {
            return;
        }
        runtime().block_on(async {
            tokio::time::pause();
            let tmp = test_dir();
            let file = tmp.path().join("sb.json");
            put_policy(
                &file,
                r#"{"select": {"sandbox": "sb"}, "scope": "/", "default": "deny",
                    "mode": "audit", "rules": []}"#,
            );
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
            let mut rx = watch_policies(tmp.path().to_path_buf()).await;
            assert!(rx.borrow_and_update().is_none());
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
            tokio::time::timeout(POLICY_RELOAD * 3, rx.changed())
                .await
                .unwrap()
                .unwrap();
            assert!(
                rx.borrow()
                    .as_deref()
                    .is_some_and(|p| *p != Policies::default())
            );
        });
    }

    #[test]
    fn a_corrupt_stream_ends_with_its_reason_and_last_checkpoint() {
        runtime().block_on(async {
            let (tx, mut rx) = channel(8);
            let (mut guest, host) = UnixStream::pair().unwrap();
            let task = tokio::spawn(receive(
                host,
                Origin::from("sb"),
                Checks::default(),
                Peer {
                    pid: None,
                    uid: None,
                },
                Signing::Off,
                Format::Json,
                tx,
            ));
            // One good record, then a corrupt one.
            let mut bad = heartbeat();
            bad.header.len = 3;
            guest
                .write_all(&[heartbeat().as_bytes(), bad.as_bytes()].concat())
                .await
                .unwrap();
            within(task).await.unwrap();
            let mut output = Vec::new();
            while let Ok(batch) = rx.try_recv() {
                output.extend(batch.lines);
            }
            let names: Vec<String> = output
                .split(|&b| b == b'\n')
                .filter(|l| !l.is_empty())
                .map(|l| {
                    let v: serde_json::Value = serde_json::from_slice(l).unwrap();
                    assert!(v["creche.stream.id"].is_string());
                    format!("{} {}", v["event.name"], v["creche.stream.end_reason"])
                })
                .collect();
            assert_eq!(
                names,
                [
                    "\"creche.stream.start\" null",
                    "\"creche.observer.heartbeat\" null",
                    // It did not open with a hello, so it is not the observer.
                    "\"creche.stream.unguarded\" null",
                    "\"creche.stream.end\" \"corrupt\"",
                    "\"creche.audit.checkpoint\" null",
                ]
            );
            let report = crate::audit::verify(&output, None);
            assert!(report.intact(), "{report:?}");
            assert!(report.streams.values().all(|s| s.ended && s.verified == 4));
        });
    }

    #[test]
    fn dropping_a_listener_removes_its_socket() {
        runtime().block_on(async {
            let tmp = test_dir();
            let socket = tmp.path().join("clh.sock_7002");
            let listener = UnixListener::bind(&socket).unwrap();
            let task = tokio::spawn(async move {
                let _ = listener.accept().await;
            });
            drop(Listener {
                task,
                socket: socket.clone(),
            });
            assert!(!socket.exists());
        });
    }

    #[test]
    fn only_the_sandbox_vmm_may_connect() {
        runtime().block_on(async {
            // Another process is the sandbox's VMM, so this one is not, even
            // as the same user.
            let tmp = test_dir();
            let socket = tmp.path().join("clh.sock_7000");
            let listener = UnixListener::bind(&socket).unwrap();
            let uid = std::fs::metadata(tmp.path()).unwrap().uid();
            let sandbox = Sandbox {
                id: Arc::from("0123456789abcdef"),
                vmm: Vmm::init(uid),
                bundles: None,
                svid: None,
                guard: Arc::default(),
                policies: None,
                kept: KeptPolicy::default(),
            };
            let (tx, mut rx) = channel(8);
            let _accept = tokio::spawn(accept(listener, sandbox, Format::Json, tx));
            let mut intruder = UnixStream::connect(&socket).await.unwrap();
            intruder.write_all(heartbeat().as_bytes()).await.unwrap();
            assert!(closed(&mut intruder).await);
            // Reported, with the intruder's pid, outside any stream.
            let refused = within(rx.recv()).await.unwrap();
            let v: serde_json::Value = serde_json::from_slice(&refused.lines).unwrap();
            assert_eq!(v["event.name"], "creche.sink.refused");
            assert_eq!(v["creche.peer.pid"], std::process::id());
            assert!(
                v["creche.sink.refusal"]
                    .as_str()
                    .unwrap()
                    .contains("not the sandbox's VMM")
            );
            assert!(v.get("creche.stream.id").is_none());
            assert!(rx.try_recv().is_err());
        });
    }

    #[test]
    fn a_sandbox_takes_a_limited_number_of_connections() {
        runtime().block_on(async {
            let (tmp, _vmm, _listeners, mut rx) = listening().await;
            let mut open = Vec::new();
            for _ in 0..MAX_CONNECTIONS {
                let mut guest = connect(&tmp).await;
                guest.write_all(heartbeat().as_bytes()).await.unwrap();
                record_line(&mut rx).await;
                open.push(guest);
            }
            let mut extra = connect(&tmp).await;
            assert!(closed(&mut extra).await);
            let v = record_line(&mut rx).await;
            assert_eq!(v["event.name"], "creche.sink.refused");
            assert_eq!(v["creche.sink.refusal"], "4 connections already open");

            // Closing one makes room again.
            drop(open.pop());
            let mut guest = within(async {
                loop {
                    let mut guest = connect(&tmp).await;
                    guest.write_all(heartbeat().as_bytes()).await.unwrap();
                    let line =
                        tokio::time::timeout(Duration::from_millis(100), record_line(&mut rx))
                            .await;
                    if line.is_ok_and(|v| v["event.name"] == "creche.observer.heartbeat") {
                        break guest;
                    }
                }
            })
            .await;
            guest.write_all(heartbeat().as_bytes()).await.unwrap();
            assert_eq!(
                record_line(&mut rx).await["event.name"],
                "creche.observer.heartbeat"
            );
        });
    }

    #[test]
    fn sandbox_ids_must_be_containerd_identifiers() {
        for id in [
            "0123456789abcdef",
            "a",
            "pod-1.x_y",
            &"a".repeat(MAX_ID_LEN),
        ] {
            assert!(valid_id(id), "{id}");
        }
        for id in [
            "",
            ".",
            "..",
            "-a",
            "a-",
            "a--b",
            "a b",
            "a\nb",
            "caf\u{e9}",
            &"a".repeat(MAX_ID_LEN + 1),
        ] {
            assert!(!valid_id(id), "{id:?}");
        }
        runtime().block_on(async {
            let tmp = test_dir();
            let sandbox = tmp.path().join("not valid");
            tokio::fs::create_dir_all(&sandbox).await.unwrap();
            let _vmm = vmm(&sandbox);
            let (tx, _rx) = channel(8);
            let mut listeners = HashMap::new();
            scan(
                tmp.path(),
                &options(None),
                (None, None),
                &mut listeners,
                &tx,
            )
            .await;
            assert!(listeners.is_empty());
        });
    }

    #[test]
    fn policies_are_read_again_when_their_files_change() {
        runtime().block_on(async {
            tokio::time::pause();
            let tmp = test_dir();
            let mut rx = watch_policies(tmp.path().to_path_buf()).await;
            assert_eq!(
                rx.borrow_and_update().as_deref(),
                Some(&Policies::default())
            );
            // Unchanged files change nothing.
            tokio::time::sleep(POLICY_RELOAD * 2).await;
            assert!(!rx.has_changed().unwrap());
            put_policy(
                &tmp.path().join("sb.json"),
                r#"{"select": {"sandbox": "sb"}, "scope": "/", "default": "deny",
                    "mode": "audit", "rules": []}"#,
            );
            // Up to a reload that began before the write, then the next.
            tokio::time::timeout(POLICY_RELOAD * 3, rx.changed())
                .await
                .unwrap()
                .unwrap();
            assert_ne!(rx.borrow().as_deref(), Some(&Policies::default()));
        });
    }

    #[test]
    fn the_pod_a_policy_selects_comes_from_the_bundle() {
        runtime().block_on(async {
            let tmp = test_dir();
            let bundle = tmp.path().join("0123456789abcdef");
            std::fs::create_dir_all(&bundle).unwrap();
            std::fs::set_permissions(&bundle, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::write(
                bundle.join("config.json"),
                r#"{"annotations":{"io.kubernetes.cri.container-type":"sandbox",
                "io.kubernetes.cri.sandbox-id":"0123456789abcdef",
                "io.kubernetes.cri.sandbox-name":"agent-7",
                "io.kubernetes.cri.sandbox-namespace":"agents",
                "io.kubernetes.cri.sandbox-uid":"1f2e"}}"#,
            )
            .unwrap();
            let sandbox = Sandbox {
                id: Arc::from("0123456789abcdef"),
                vmm: Vmm::init(0),
                bundles: Some(Arc::from(tmp.path())),
                svid: None,
                guard: Arc::default(),
                policies: None,
                kept: KeptPolicy::default(),
            };
            let (_, _, pod) = origin(&sandbox).await;
            let pod = pod.map(|(ns, name)| (ns.to_string(), name.to_string()));
            assert_eq!(pod, Some(("agents".into(), "agent-7".into())));
        });
    }

    #[test]
    fn each_connection_names_the_pod_from_the_runtime_bundle() {
        runtime().block_on(async {
            let tmp = test_dir();
            let bundles = tmp.path().join("bundles");
            let vms = tmp.path().join("vm");
            for id in ["0123456789abcdef", "fedcba9876543210"] {
                tokio::fs::create_dir_all(vms.join(id)).await.unwrap();
            }
            // Only the first sandbox is a pod.
            let bundle = bundles.join("0123456789abcdef");
            std::fs::create_dir_all(&bundle).unwrap();
            std::fs::set_permissions(&bundle, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::write(
                bundle.join("config.json"),
                r#"{"annotations":{"io.kubernetes.cri.container-type":"sandbox",
                "io.kubernetes.cri.sandbox-id":"0123456789abcdef",
                "io.kubernetes.cri.sandbox-name":"agent-7",
                "io.kubernetes.cri.sandbox-namespace":"agents",
                "io.kubernetes.cri.sandbox-uid":"1f2e"}}"#,
            )
            .unwrap();
            let _vmms = [
                vmm(&vms.join("0123456789abcdef")),
                vmm(&vms.join("fedcba9876543210")),
            ];
            let (tx, mut rx) = channel(8);
            let mut listeners = HashMap::new();
            scan(
                &vms,
                &options(Some(&bundles)),
                (None, None),
                &mut listeners,
                &tx,
            )
            .await;
            assert_eq!(listeners.len(), 2);

            for (id, pod, unresolved) in [
                ("0123456789abcdef", "agent-7", serde_json::Value::Null),
                ("fedcba9876543210", "", "no_bundle".into()),
            ] {
                let mut guest = UnixStream::connect(vms.join(id).join("clh.sock_7000"))
                    .await
                    .unwrap();
                guest.write_all(heartbeat().as_bytes()).await.unwrap();
                let line = record_line(&mut rx).await;
                assert_eq!(line["creche.sandbox.id"], id);
                assert_eq!(line["k8s.pod.name"].as_str().unwrap_or(""), pod);
                assert_eq!(line["creche.k8s.unresolved"], unresolved);
            }
        });
    }

    #[test]
    fn stream_ids_are_unique_and_share_the_sink_start() {
        let (a, b) = (stream_id(), stream_id());
        assert_ne!(a, b);
        let (start_a, n_a) = a.split_once('-').unwrap();
        let (start_b, n_b) = b.split_once('-').unwrap();
        assert_eq!(start_a, start_b);
        assert!(u64::from_str_radix(start_a, 16).unwrap() > 0);
        assert!(n_b.parse::<u64>().unwrap() > n_a.parse::<u64>().unwrap());
    }

    /// The writer's queue, with room for `batches` batches and plenty of bytes.
    fn channel(batches: usize) -> (Output, mpsc::Receiver<Batch>) {
        let (tx, rx) = mpsc::channel(batches);
        (Output::new(tx, Arc::new(Semaphore::new(OUTPUT_BYTES))), rx)
    }

    fn batch_of(lines: &str) -> Batch {
        Batch {
            origin: Arc::new(Origin::from("sb")),
            observed_ns: 1,
            lines: lines.as_bytes().to_vec(),
            share: None,
        }
    }

    #[test]
    fn the_exporter_gets_what_fits_and_stdout_gets_everything() {
        runtime().block_on(async {
            let (tx, rx) = channel(8);
            let (otx, mut orx) = mpsc::channel(1);
            let exporter = Exporter {
                tx: otx,
                room: Arc::new(Semaphore::new(OTLP_BYTES)),
                piece: usize::MAX,
            };
            let (out, mut reader) = tokio::io::duplex(64 * 1024);
            for text in ["a\n", "b\nc\n", "d\n"] {
                tx.send(batch_of(text)).await.unwrap();
            }
            let room = Arc::clone(&tx.room);
            drop(tx);
            write_output(rx, Arc::clone(&room), out, Some(exporter))
                .await
                .unwrap();
            // The writer gave back the room its batches took.
            assert_eq!(room.available_permits(), OUTPUT_BYTES);
            let mut written = String::new();
            reader.read_to_string(&mut written).await.unwrap();
            assert_eq!(written, "a\nb\nc\nd\n");
            // The exporter queue held one batch. The others were dropped.
            assert_eq!(orx.recv().await.unwrap().lines, b"a\n");
            assert!(orx.recv().await.is_none());
        });
    }

    #[test]
    fn streams_wait_while_the_writer_holds_its_bytes() {
        runtime().block_on(async {
            let (tx, mut rx) = mpsc::channel(8);
            let output = Output::new(tx, Arc::new(Semaphore::new(4)));
            output.send(batch_of("abc\n")).await.unwrap();
            // Room for more batches, but not for more bytes.
            let next = output.send(batch_of("d\n"));
            tokio::pin!(next);
            assert!(
                tokio::time::timeout(Duration::from_millis(50), &mut next)
                    .await
                    .is_err()
            );
            // The writer wrote the first batch and gave its room back.
            let first = rx.recv().await.unwrap();
            output.room.add_permits(first.lines.len());
            within(next).await.unwrap();
            assert_eq!(rx.recv().await.unwrap().lines, b"d\n");
            assert_eq!(output.room.available_permits(), 2);
        });
    }

    #[test]
    fn a_sandbox_that_fills_its_share_waits_and_others_go_on() {
        runtime().block_on(async {
            let (tx, rx) = mpsc::channel(8);
            let output = Output::new(tx, Arc::new(Semaphore::new(100)));
            let (a, b) = (Arc::new(Share::new(4, 0)), Arc::new(Share::new(4, 0)));
            let (flood, quiet) = (output.for_sandbox(Arc::clone(&a)), output.for_sandbox(b));
            flood.send(batch_of("abc\n")).await.unwrap();
            let (out, _reader) = tokio::io::duplex(64);
            let room = Arc::clone(&output.room);
            let writer;
            {
                let next = flood.send(batch_of("d\n"));
                tokio::pin!(next);
                assert!(
                    tokio::time::timeout(Duration::from_millis(50), &mut next)
                        .await
                        .is_err()
                );
                // The queue has room, so another sandbox still gets through.
                within(quiet.send(batch_of("e\n"))).await.unwrap();
                // The writer gives the first batch's bytes back, to the queue
                // and to its sandbox.
                drop((output, quiet));
                writer = tokio::spawn(write_output(rx, Arc::clone(&room), out, None));
                within(next).await.unwrap();
            }
            drop(flood);
            within(writer).await.unwrap().unwrap();
            assert_eq!(room.available_permits(), 100);
            assert_eq!(a.output.available_permits(), 4);
        });
    }

    #[test]
    fn a_batch_larger_than_a_share_is_exported_in_pieces() {
        let (tx, mut rx) = mpsc::channel(8);
        let exporter = Exporter {
            tx,
            room: Arc::new(Semaphore::new(100)),
            piece: 4,
        };
        let share = Arc::new(Share::new(0, 4));
        let mut dropped = Dropped::default();
        let lines = |text: &str| Batch {
            share: Some(Arc::clone(&share)),
            ..batch_of(text)
        };
        exporter.send_pieces(lines("a\nb\nc\n"), &mut dropped);
        assert_eq!(rx.try_recv().unwrap().lines, b"a\nb\n");
        // The share had room for one piece only.
        assert_eq!(dropped.lines, 1);
        assert!(rx.try_recv().is_err());
        // Pieces end at a line, never inside one.
        share.export.add_permits(4);
        exporter.send_pieces(lines("xyz\n\n"), &mut dropped);
        assert_eq!(rx.try_recv().unwrap().lines, b"xyz\n");
        assert_eq!(dropped.lines, 2);
    }

    #[test]
    fn each_sandbox_holds_an_eighth_of_each_queue_at_most() {
        assert_eq!(SANDBOX_OUTPUT_BYTES * 8, OUTPUT_BYTES);
        assert_eq!(SANDBOX_OTLP_BYTES * 8, OTLP_BYTES);
    }

    #[test]
    fn the_exporter_queue_keeps_each_sandbox_to_its_share() {
        let (tx, mut rx) = mpsc::channel(8);
        let exporter = Exporter {
            tx,
            room: Arc::new(Semaphore::new(100)),
            piece: usize::MAX,
        };
        let share = Arc::new(Share::new(0, 3));
        let mine = |lines: &str| Batch {
            share: Some(Arc::clone(&share)),
            ..batch_of(lines)
        };
        assert!(exporter.try_send(mine("a\nb\n")).is_err());
        exporter.try_send(mine("a\n")).unwrap();
        assert_eq!(share.export.available_permits(), 1);
        assert_eq!(exporter.room.available_permits(), 98);
        // Another sandbox's batch still fits.
        exporter.try_send(batch_of("c\nd\n")).unwrap();
        assert_eq!(rx.try_recv().unwrap().lines, b"a\n");
    }

    #[test]
    fn the_exporter_queue_drops_what_its_bytes_do_not_fit() {
        let (tx, mut rx) = mpsc::channel(8);
        let exporter = Exporter {
            tx,
            room: Arc::new(Semaphore::new(3)),
            piece: usize::MAX,
        };
        assert_eq!(
            exporter.try_send(batch_of("a\nb\n")).unwrap_err().lines,
            b"a\nb\n"
        );
        exporter.try_send(batch_of("a\n")).unwrap();
        assert_eq!(exporter.room.available_permits(), 1);
        assert_eq!(rx.try_recv().unwrap().lines, b"a\n");
        // A full queue keeps its room.
        let (tx, _rx) = mpsc::channel(1);
        let exporter = Exporter {
            tx,
            room: Arc::new(Semaphore::new(8)),
            piece: usize::MAX,
        };
        exporter.try_send(batch_of("a\n")).unwrap();
        assert!(exporter.try_send(batch_of("b\n")).is_err());
        assert_eq!(exporter.room.available_permits(), 6);
    }

    #[test]
    fn dropped_lines_are_counted_and_reported_now_and_then() {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(async {
                let mut dropped = Dropped::default();
                let start = dropped.reported;
                dropped.count(b"abc\nde\n");
                dropped.count(b"fgh\n");
                assert_eq!(dropped.lines, 3);
                assert_eq!(dropped.reported, start, "too soon to report");
                tokio::time::advance(DROP_REPORT).await;
                dropped.count(b"");
                assert_eq!(dropped.lines, 3);
                assert_eq!(dropped.reported, start + DROP_REPORT, "reported");
            });
    }

    /// Runs one stream of two heartbeats through `receive` with `signing`.
    async fn one_stream(signing: Signing) -> Vec<u8> {
        let (tx, mut rx) = channel(8);
        let (mut guest, host) = UnixStream::pair().unwrap();
        let peer = Peer {
            pid: None,
            uid: None,
        };
        let task = tokio::spawn(receive(
            host,
            Origin::from("sb"),
            Checks::default(),
            peer,
            signing,
            Format::Json,
            tx,
        ));
        guest
            .write_all(&[hello().as_bytes(), heartbeat().as_bytes()].concat())
            .await
            .unwrap();
        drop(guest);
        within(task).await.unwrap();
        let mut output = Vec::new();
        while let Ok(batch) = rx.try_recv() {
            output.extend(batch.lines);
        }
        output
    }

    #[test]
    fn streams_are_signed_with_the_current_svid_when_there_is_one() {
        runtime().block_on(async {
            let svid = Svid::from_der(
                "spiffe://creche.test/sink",
                include_bytes!("../tests/fixtures/spiffe/sink.der"),
                include_bytes!("../tests/fixtures/spiffe/sink.key.der"),
            )
            .unwrap();
            let bundle = crate::audit::Trust::new(
                spiffe::TrustBundle::from_pem(include_bytes!(
                    "../tests/fixtures/spiffe/bundle.pem"
                ))
                .unwrap(),
                vec!["spiffe://creche.test/sink".to_owned()],
                None,
            )
            .unwrap();
            let signed = one_stream(Signing::With(Arc::new(svid))).await;
            // The fixtures are valid from 2026, so this holds while the clock does.
            let report = crate::audit::verify(&signed, Some(&bundle));
            assert!(report.intact(), "{report:?}");
            let s = report.streams.values().next().unwrap();
            assert_eq!(s.signer.as_deref(), Some("spiffe://creche.test/sink"));
            assert!(s.trusted && s.ended && s.verified == 4);

            // Waiting for an SVID: the stream runs, unsigned.
            let unsigned = one_stream(Signing::Waiting).await;
            assert!(crate::audit::verify(&unsigned, None).intact());
            let report = crate::audit::verify(&unsigned, Some(&bundle));
            let s = report.streams.values().next().unwrap();
            assert_eq!(s.problems, ["the stream is not signed"]);
        });
    }

    #[test]
    fn short_ids() {
        assert_eq!(short("0123456789abcdef"), "0123456789ab");
        assert_eq!(short("abc"), "abc");
    }
}
