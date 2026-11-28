//! creche-observer: runs inside a Kata microVM, started before kata-agent, and
//! streams process, connect and file-write events to the host over vsock.
//!
//! The BPF records are the wire format (crate `creche-wire`): the observer
//! forwards them untouched, so the guest spends no CPU on encoding.
//!
//! Memory profile: allocation-conscious. The forwarding queue is bounded and
//! grows only while the host is not reading.

mod bpf;
mod metrics;
mod output;

use std::os::fd::AsFd as _;
use std::path::Path;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use creche_wire::policy::{
    POLICY_APPLIED_LEN, POLICY_REFUSED_LEN, PolicyAppliedRecord, PolicyRefusedRecord, Refusal,
};
use creche_wire::{
    HEARTBEAT_LEN, HELLO_LEN, Header, HeartbeatRecord, HelloFlags, HelloRecord, Kind,
    MAX_RECORD_LEN, VERSION, decode, peek_cgroup_id,
};
use nix::errno::Errno;
use nix::sys::epoll::{Epoll, EpollCreateFlags, EpollEvent, EpollFlags, EpollTimeout};
use zerocopy::IntoBytes as _;

use crate::bpf::{Probes, Stage};
use crate::output::{Output, Target};
use creche_observer::cgroups::{CGROUP_ROOT, Cgroups};
use creche_observer::context;
use creche_observer::policy::Assembler;
use creche_observer::queue::RecordQueue;

/// Heartbeat period, also the longest the observer sleeps when idle.
const BEAT: Duration = Duration::from_secs(5);
/// Drain at most once per this many milliseconds. Each drain costs a few VM
/// exits (wakeup interrupt, timer, vsock doorbell), so under load records are
/// batched. 20 ms halved the observer's CPU against 5 ms with no ring buffer
/// drops. 50 ms overflowed the 1 MiB ring buffer in a tight open loop.
const BATCH_WINDOW_MS: u64 = 20;
/// Most bytes kept while the host is not reading. Later records are dropped and counted.
const QUEUE_CAPACITY: usize = 1 << 20;

const USAGE: &str = "\
usage: creche-observer [-p PORT] [-s] [-S] [-d]
  -p, --port PORT  vsock port on the host (default 7000)
  -s, --stdout     write the record stream to stdout instead of vsock
  -S, --stats      enable kernel BPF run-time stats (reported in heartbeats)
  -d, --dedup      collapse repeated opens of a path by the same process (1 s window)
  -b, --batch-ms MS  drain at most once per MS milliseconds (default 20)
Overhead breakdown only:
  --stage STAGE    attach (programs return at once), logic (no ring buffer output) or full
  --discard        drain the ring buffer but send nothing";

#[derive(Debug)]
struct Args {
    target: Target,
    stats: bool,
    dedup: bool,
    stage: Stage,
    discard: bool,
    batch_window: Duration,
}

fn parse_args() -> Result<Option<Args>, lexopt::Error> {
    use lexopt::prelude::*;

    let mut args = Args {
        target: Target::Vsock(7000),
        stats: false,
        dedup: false,
        stage: Stage::Full,
        discard: false,
        batch_window: Duration::from_millis(BATCH_WINDOW_MS),
    };
    let mut parser = lexopt::Parser::from_env();
    while let Some(arg) = parser.next()? {
        match arg {
            Short('p') | Long("port") => {
                if !matches!(args.target, Target::Stdout) {
                    args.target = Target::Vsock(parser.value()?.parse()?);
                }
            }
            Short('s') | Long("stdout") => args.target = Target::Stdout,
            Short('S') | Long("stats") => args.stats = true,
            Short('d') | Long("dedup") => args.dedup = true,
            Long("stage") => {
                args.stage = match parser.value()?.to_str() {
                    Some("full") => Stage::Full,
                    Some("attach") => Stage::Attach,
                    Some("logic") => Stage::Logic,
                    _ => return Err("--stage takes attach, logic or full".into()),
                }
            }
            Long("discard") => args.discard = true,
            Short('b') | Long("batch-ms") => {
                args.batch_window = Duration::from_millis(parser.value()?.parse()?);
            }
            Short('h') | Long("help") => return Ok(None),
            _ => return Err(arg.unexpected()),
        }
    }
    Ok(Some(args))
}

fn main() -> ExitCode {
    match parse_args() {
        Ok(Some(args)) => match run(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("creche-observer: {e:#}");
                ExitCode::FAILURE
            }
        },
        Ok(None) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("creche-observer: {e}\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &Args) -> Result<()> {
    let port = match args.target {
        Target::Vsock(port) => Some(port),
        Target::Stdout => None,
    };
    let mut probes = Probes::load(args.dedup, args.stage, port)?;
    // Kernel-side run-time accounting stays on while this fd is open.
    let _stats = args
        .stats
        .then(|| aya::sys::enable_stats(aya::sys::Stats::RunTime))
        .transpose()
        .context("enabling BPF run-time stats")?;

    let pid = std::process::id();
    let flags = hello_flags(args, &probes);
    // Built on each new connection, after the guard has had the chance to see
    // the observer's own connect.
    let hello = |guarded: bool| HelloRecord {
        header: Header::for_observer(Kind::Hello, HELLO_LEN, pid, metrics::boottime_ns()),
        version: VERSION,
        flags: if guarded {
            flags.with(HelloFlags::GUARDED)
        } else {
            flags
        },
    };

    let epoll = Epoll::new(EpollCreateFlags::EPOLL_CLOEXEC)?;
    epoll.add(
        probes.events.as_fd(),
        EpollEvent::new(EpollFlags::EPOLLIN, 0),
    )?;
    let mut queue = RecordQueue::new(QUEUE_CAPACITY);
    let mut cgroups = Cgroups::new(CGROUP_ROOT);
    let mut output = Output::new(args.target);
    let mut inbound = Inbound::default();
    eprintln!("creche-observer: ready");

    let mut next_beat = Instant::now();
    let mut last_drain = Instant::now();
    let mut dropped = 0;
    let mut drained = false;
    loop {
        // Idle: sleep until the next heartbeat. Woken (the BPF side only wakes
        // us for the first record after a drain): drain right away if the last
        // drain was a batch window ago, so sparse events arrive without delay.
        // Otherwise wait out the window, so a burst is drained in one go.
        //
        // A program decides on the wakeup before it writes its record. If we
        // drained in between, that record would wait for the heartbeat, so
        // after a drain that found records, sleep at most one more window.
        let mut wait = next_beat.saturating_duration_since(Instant::now());
        if drained || (cgroups.deferring() && queue.fits(MAX_RECORD_LEN)) {
            wait = wait.min(args.batch_window);
        }
        let timeout = EpollTimeout::try_from(wait).unwrap_or(EpollTimeout::NONE);
        let mut ready = [EpollEvent::empty()];
        match epoll.wait(&mut ready, timeout) {
            Ok(n) if n > 0 => {
                thread::sleep(args.batch_window.saturating_sub(last_drain.elapsed()));
            }
            Ok(_) | Err(Errno::EINTR) => {}
            Err(e) => return Err(e).context("waiting for events"),
        }
        last_drain = Instant::now();
        drained = false;
        while let Some(record) = probes.events.next() {
            drained = true;
            if !args.discard {
                forward(&mut queue, &mut cgroups, &record, pid);
            }
        }
        if !args.discard {
            forward_deferred(&mut queue, &mut cgroups, pid);
        }
        if Instant::now() >= next_beat {
            next_beat += BEAT;
            let (bpf_run_ns, bpf_run_cnt) = probes.run_stats();
            let heartbeat = HeartbeatRecord {
                header: Header::for_observer(
                    Kind::Heartbeat,
                    HEARTBEAT_LEN,
                    pid,
                    metrics::boottime_ns(),
                ),
                ringbuf_drops: probes.ringbuf_drops(),
                sent_bytes: queue.sent_bytes(),
                dropped_bytes: queue.dropped_bytes(),
                rss_kb: metrics::rss_kb(),
                cpu_ms: metrics::cpu_ms(),
                bpf_run_ns,
                bpf_run_cnt,
            };
            // Past a queue that events keep full, so drops are still
            // reported. When even that is refused, it is counted, and the
            // next beat reports it. The beat is not retried sooner: that
            // would wake the loop at once until the host reads.
            let _counted = queue.push_control(heartbeat.as_bytes());
        }
        if output.connect_if_needed(|| hello(probes.guarded()).as_bytes().to_vec()) {
            // The host knows nothing of what the last connection said: queued
            // records go out with their context in front of them.
            restore_context(&mut queue, &mut cgroups, pid);
            probes.resync_tasks()?;
        }
        output.flush(&mut queue);
        inbound.take(&epoll, &mut output, &mut probes, &mut queue, pid)?;
        // A policy's answer goes out now, not after the next wait.
        output.flush(&mut queue);
        // Records may have been lost, task and cgroup records among them.
        if queue.dropped_bytes() != dropped {
            dropped = queue.dropped_bytes();
            cgroups.forget();
            probes.resync_tasks()?;
        }
    }
}

/// The configuration the hello reports, but the guard, judged per connection.
fn hello_flags(args: &Args, probes: &Probes) -> HelloFlags {
    [
        (args.dedup, HelloFlags::DEDUP),
        (probes.process_only, HelloFlags::PROCESS_ONLY),
        (probes.takes_policy(), HelloFlags::POLICY),
    ]
    .into_iter()
    .filter(|(on, _)| *on)
    .fold(HelloFlags::default(), |flags, (_, flag)| flags.with(flag))
}

/// What the host sends: the bytes not taken yet, the policy its records are
/// building, the answers to policies the queue had no room for yet, and the
/// connection waited on.
#[derive(Default)]
struct Inbound {
    inbox: Vec<u8>,
    assembler: Assembler,
    answers: Answers,
    /// The connection generation taken from, see [`Output::generation`].
    watched: u64,
}

/// Answers to policies, applied or refused, in order, kept until the queue
/// takes them: the host retries a policy only on an answer.
#[derive(Default)]
struct Answers(std::collections::VecDeque<Vec<u8>>);

impl Answers {
    /// Most answers kept. The host sends a policy at a time, so there are
    /// few. Past this, the oldest is counted as dropped.
    const KEPT: usize = 8;

    fn push(&mut self, queue: &mut RecordQueue, answer: &[u8]) {
        if self.0.len() == Self::KEPT
            && let Some(oldest) = self.0.pop_front()
        {
            queue.lost(oldest.len());
        }
        self.0.push_back(answer.to_vec());
        self.queue(queue);
    }

    /// Moves the answers the queue has room for into it, in order.
    fn queue(&mut self, queue: &mut RecordQueue) {
        while let Some(answer) = self.0.front()
            && queue.fits_control(answer.len())
        {
            let _queued = queue.push_control(answer);
            self.0.pop_front();
        }
    }
}

impl Inbound {
    /// Waits on a new connection too, starting over on what it sends, then
    /// takes what the host sent.
    fn take(
        &mut self,
        epoll: &Epoll,
        output: &mut Output,
        probes: &mut Probes,
        queue: &mut RecordQueue,
        pid: u32,
    ) -> Result<()> {
        if output.generation() != self.watched {
            // Answers belong to the connection: the host sends its policy again.
            self.inbox.clear();
            self.assembler = Assembler::default();
            self.answers = Answers::default();
            if let Some(conn) = output.fd() {
                epoll.add(conn, EpollEvent::new(EpollFlags::EPOLLIN, 1))?;
            }
            self.watched = output.generation();
        }
        self.answers.queue(queue);
        output.receive(&mut self.inbox);
        take_policy(self, probes, queue, output, pid);
        Ok(())
    }
}

/// Takes the whole records in `inbox` from the host: rules and the policy
/// record that ends them. A policy put in force is confirmed by its digest. A
/// record that does not decode drops the connection.
fn take_policy(
    Inbound {
        inbox,
        assembler,
        answers,
        ..
    }: &mut Inbound,
    probes: &mut Probes,
    queue: &mut RecordQueue,
    output: &mut Output,
    pid: u32,
) {
    let mut taken = 0;
    while let Some(rest) = inbox.get(taken..) {
        let (record, len) = match decode(rest) {
            Ok(Some(found)) => found,
            Ok(None) => break,
            Err(e) => {
                eprintln!("creche-observer: dropping the connection, the host sent {e}");
                output.drop_connection();
                inbox.clear();
                *assembler = Assembler::default();
                return;
            }
        };
        let bytes = rest.get(..len).unwrap_or_default();
        taken += len;
        match assembler.push(&record, bytes) {
            Ok(Some(policy)) => match probes.apply(&policy, Path::new(CGROUP_ROOT)) {
                Ok(()) => {
                    let applied = PolicyAppliedRecord {
                        header: Header::for_observer(
                            Kind::PolicyApplied,
                            POLICY_APPLIED_LEN,
                            pid,
                            metrics::boottime_ns(),
                        ),
                        digest: policy.digest,
                    };
                    answers.push(queue, applied.as_bytes());
                }
                Err(e) => {
                    eprintln!("creche-observer: policy not applied ({e:#})");
                    refuse(answers, queue, pid, policy.digest, Refusal::NotApplied);
                }
            },
            Ok(None) => {}
            Err(refused) => {
                eprintln!("creche-observer: policy refused ({:?})", refused.error);
                refuse(answers, queue, pid, refused.digest, refused.error.refusal());
            }
        }
    }
    inbox.drain(..taken);
}

/// Tells the host a policy was not put in force, and why.
fn refuse(
    answers: &mut Answers,
    queue: &mut RecordQueue,
    pid: u32,
    digest: [u8; 32],
    reason: Refusal,
) {
    let refused = PolicyRefusedRecord {
        header: Header::for_observer(
            Kind::PolicyRefused,
            POLICY_REFUSED_LEN,
            pid,
            metrics::boottime_ns(),
        ),
        digest,
        reason: reason.code(),
        reserved: [0; 6],
    };
    answers.push(queue, refused.as_bytes());
}

/// Queues `record` from the ring buffer for the host, after a description of
/// its cgroup when the host has not heard of it on this connection, so the
/// cgroup's path and labels apply from the record that names it.
///
/// A refused record is counted as dropped, and the heartbeat reports it. Then
/// cgroups are described again from the next batch on. A description refused
/// with its record is sent again with the cgroup's next record.
fn forward(queue: &mut RecordQueue, cgroups: &mut Cgroups, record: &[u8], pid: u32) {
    let id = peek_cgroup_id(record);
    match id.and_then(|id| cgroups.describe(id, pid, metrics::boottime_ns())) {
        Some(description) => {
            if !queue.push_pair(description, record)
                && let Some(id) = id
            {
                cgroups.retract(id);
            }
        }
        None => {
            let _counted = queue.push(record);
        }
    }
}

/// Queues the descriptions of cgroups whose walk had to wait, once it may run.
/// Lines from then on carry their paths and labels, though no record named them
/// again. While the queue has no room they keep waiting, not counted as lost.
fn forward_deferred(queue: &mut RecordQueue, cgroups: &mut Cgroups, pid: u32) {
    if !queue.fits(MAX_RECORD_LEN) {
        return;
    }
    let now = metrics::boottime_ns();
    let mut ready = cgroups.take_ready(now).into_iter();
    for id in ready.by_ref() {
        if let Some(description) = cgroups.describe(id, pid, now) {
            if !queue.fits(description.len()) {
                cgroups.retract(id);
                break;
            }
            let _counted = queue.push(description);
        }
    }
    // What was not reached waits again, as it was.
    for id in ready {
        cgroups.defer(id);
    }
}

/// Puts the context of the queued records in front of them for a new
/// connection, the host knowing nothing of what the last one said (see
/// [`context`]).
fn restore_context(queue: &mut RecordQueue, cgroups: &mut Cgroups, pid: u32) {
    cgroups.forget();
    context::restore(
        queue,
        cgroups,
        pid,
        metrics::boottime_ns(),
        Path::new("/proc"),
        Path::new(CGROUP_ROOT),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(n: u8) -> Vec<u8> {
        PolicyRefusedRecord {
            header: Header::for_observer(Kind::PolicyRefused, POLICY_REFUSED_LEN, 1, 2),
            digest: [n; 32],
            reason: Refusal::NotApplied.code(),
            reserved: [0; 6],
        }
        .as_bytes()
        .to_vec()
    }

    #[test]
    fn answers_wait_for_room_in_order_and_only_the_oldest_past_the_limit_are_lost() {
        let mut queue = RecordQueue::new(0);
        let mut answers = Answers::default();
        // A queue past its control room keeps every answer waiting.
        let filler =
            vec![answer(0); creche_observer::queue::CONTROL_ROOM / answer(0).len()].concat();
        for record in filler.chunks(answer(0).len()) {
            assert!(queue.push_control(record));
        }
        for n in 1..=u8::try_from(Answers::KEPT).unwrap() + 2 {
            answers.push(&mut queue, &answer(n));
        }
        assert_eq!(queue.dropped_bytes(), 2 * answer(0).len() as u64);
        let mut out = Vec::new();
        queue.flush(&mut out).unwrap();
        answers.queue(&mut queue);
        out.clear();
        queue.flush(&mut out).unwrap();
        let want: Vec<u8> = (3..=u8::try_from(Answers::KEPT).unwrap() + 2)
            .flat_map(answer)
            .collect();
        assert_eq!(out, want);
        assert!(answers.0.is_empty());
    }
}
