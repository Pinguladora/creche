// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* creche guest observer: process, connect and file-write events from inside a
 * Kata microVM, written to a ring buffer in the wire format (wire.h).
 *
 * Cheap by construction: noise is dropped before any copy, records are
 * variable-length and carry only the pid, a process's context (parent, uid,
 * cgroup, name) is sent only when it changes, and the reader is only woken
 * when it has work to do. */
#include "creche.h"
#include "wire.h"

#define AF_INET 2
#define AF_INET6 10
#define FMODE_WRITE 0x2
#define S_IFMT 0170000
#define S_IFIFO 0010000
#define S_IFCHR 0020000
#define S_IFSOCK 0140000
#define SCRATCH_LEN 1024
#define AF_VSOCK 40
#define VMADDR_CID_HOST 2
#define EPERM 1

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Set by the loader before load. */
const volatile __u8 dedup_enabled = 0;
const volatile __u64 dedup_window_ns = 1000000000ULL;

/* Overhead breakdown only (observer --stage): stop after attaching, or after
 * everything but the ring buffer output. */
#define STAGE_FULL 0
#define STAGE_ATTACH 1
#define STAGE_LOGIC 2
const volatile __u8 stage = STAGE_FULL;

/* The observer's process and the host vsock port it sends on, set by the loader
 * before load. guard_connect lets no other process connect to the host on that
 * port, so a workload in the guest cannot send records the host would take for
 * the observer's. */
const volatile __u32 guard_tgid = 0;
const volatile __u32 guard_port = 0;

/* Connects to the guarded port the guard has seen, allowed or not. A non-zero
 * count after the observer's own connect proves BPF LSM is running the guard. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} guard_seen SEC(".maps");

/* struct sockaddr_vm, a stable UAPI layout (linux/vm_sockets.h). */
struct vsock_addr {
	__u16 family;
	__u16 reserved;
	__u32 port;
	__u32 cid;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1024 * 1024);
} events SEC(".maps");

/* Build area for records too big for the BPF stack. */
struct scratch {
	char buf[SCRATCH_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct scratch);
} scratch_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} drops SEC(".maps");

/* A process's context as a task record carries it (the body of struct ev_task). */
struct task_ctx {
	__u32 ppid;
	__u32 uid;
	__u64 cgroup_id;
	char comm[COMM_LEN];
};

/* What was last sent for the process whose pid maps to this slot. A direct-mapped
 * cache rather than task storage: nothing is allocated or freed per process,
 * which cost about 1.7 us per fork+exec+exit, and the JIT inlines the lookup.
 * Two live processes sharing a slot, or a stale slot, only cost an extra task
 * record. */
#define TASK_SLOTS 4096

struct sent_slot {
	__u32 tgid;
	__u32 epoch;
	struct task_ctx ctx;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, TASK_SLOTS);
	__type(key, __u32);
	__type(value, struct sent_slot);
} sent SEC(".maps");

/* Bumped whenever the host may have missed a task record: by the kernel when a
 * record is dropped, by the observer on a new connection or a queue drop. Every
 * process whose context was sent in an older epoch sends it again. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} epoch SEC(".maps");

/* A file as its path names it: a dentry under a mount. A hard link or a bind
 * mount of the same inode is another path, so opening one does not hide an open
 * of the other. */
struct dedup_key {
	__u32 tgid;
	__u32 pad;
	__u64 mnt;
	__u64 dentry;
	/* The names on the way up from the file, so a rename of the file or of a
	 * directory above it is another path, though the dentry stays the same. */
	__u64 names;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct dedup_key);
	__type(value, __u64);
} dedup SEC(".maps");

static __always_inline void count_drop(void)
{
	__u32 zero = 0;
	__u64 *d = bpf_map_lookup_elem(&drops, &zero);
	__u32 *e = bpf_map_lookup_elem(&epoch, &zero);

	if (d)
		(*d)++;
	/* The dropped record may have been a task record. */
	if (e)
		__sync_fetch_and_add(e, 1);
}

/* Wake the reader only for the first record after it drained the buffer. It
 * then waits a short batch window and drains everything, so a wakeup for any
 * later record would find it asleep in that window and only cost an irq_work
 * self-IPI, a VM exit. */
static __always_inline __u64 wake_flags(void)
{
	return bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA) == 0 ? BPF_RB_FORCE_WAKEUP
								  : BPF_RB_NO_WAKEUP;
}

static __always_inline void fill_hdr(struct ev_hdr *h, __u16 kind, __u16 len)
{
	h->kind = kind;
	h->len = len;
	h->pid = bpf_get_current_pid_tgid() >> 32;
	h->ts_ns = bpf_ktime_get_boot_ns();
}

/* Whether a record build on this CPU holds scratch_map. Programs run with
 * migration disabled but may be preempted, and another program run meanwhile
 * on the CPU must not build in the scratch the preempted one is filling, or
 * the record it emits would mix the two. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} scratch_busy SEC(".maps");

/* Takes this CPU's scratch until scratch_release, or returns 0 when a
 * preempted program holds it. The record not built is counted as lost. */
static __always_inline __u32 *scratch_hold(void)
{
	__u32 zero = 0;
	__u32 *busy = bpf_map_lookup_elem(&scratch_busy, &zero);

	if (!busy)
		return 0;
	if (__sync_val_compare_and_swap(busy, 0, 1)) {
		count_drop();
		return 0;
	}
	return busy;
}

/* Gives scratch back, after every use of it. */
static __always_inline void scratch_release(__u32 *busy)
{
	__sync_fetch_and_and(busy, 0);
}

/* This CPU's scratch, for a program that holds it. */
static __always_inline void *scratch(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&scratch_map, &zero);
}

/* Emit the first len bytes of a scratch-built record. Returns 0 when queued. */
static __always_inline long output(void *rec, __u64 len)
{
	__u64 wake;
	long err;

	if (stage == STAGE_LOGIC)
		return 0;
	wake = wake_flags();
	len &= SCRATCH_LEN - 1;
	((struct ev_hdr *)rec)->len = len;
	err = bpf_ringbuf_output(&events, rec, len, wake);
	if (err)
		count_drop();
	return err;
}

static __always_inline int same_ctx(const struct task_ctx *a, const struct task_ctx *b)
{
	const __u64 *ac = (const __u64 *)a->comm, *bc = (const __u64 *)b->comm;

	return a->ppid == b->ppid && a->uid == b->uid && a->cgroup_id == b->cgroup_id &&
	       ac[0] == bc[0] && ac[1] == bc[1];
}

static __always_inline struct sent_slot *slot_of(__u32 tgid)
{
	__u32 key = tgid & (TASK_SLOTS - 1);

	return bpf_map_lookup_elem(&sent, &key);
}

/* Send the current process's context if it differs from what was last sent for
 * it. Called before every record about the current process, so the host always
 * knows the context of the pid in a record. The name is the process's (its
 * group leader's), not the thread's, so threads with their own names do not
 * keep resending it. Returns the process's slot when it is in sync. */
static __always_inline void current_ctx(struct task_struct *leader, struct task_ctx *now)
{
	now->ppid = leader->real_parent->tgid;
	now->uid = (__u32)bpf_get_current_uid_gid();
	now->cgroup_id = bpf_get_current_cgroup_id();
	bpf_probe_read_kernel(now->comm, sizeof(now->comm), leader->comm);
}

static __always_inline struct sent_slot *sync_task(void)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct task_struct *leader = t->group_leader;
	__u32 zero = 0, tgid = leader->tgid, *ep = bpf_map_lookup_elem(&epoch, &zero);
	struct sent_slot *s = slot_of(tgid);
	struct task_ctx now = {};
	struct ev_task *e;
	__u32 *held;
	long n, err;

	if (!ep || !s)
		return 0;
	current_ctx(leader, &now);
	if (s->tgid == tgid && s->epoch == *ep && same_ctx(&s->ctx, &now))
		return s;
	held = scratch_hold();
	if (!held)
		return 0;
	e = scratch();
	if (!e) {
		scratch_release(held);
		return 0;
	}
	fill_hdr(&e->hdr, EV_TASK, 0);
	__builtin_memcpy(&e->ppid, &now, sizeof(now));
	n = bpf_probe_read_kernel_str(e->cgroup, sizeof(e->cgroup), t->cgroups->dfl_cgrp->kn->name);
	if (n < 0)
		n = 0;
	if (n > CGROUP_LEN)
		n = CGROUP_LEN;
	err = output(e, __builtin_offsetof(struct ev_task, cgroup) + n);
	scratch_release(held);
	if (err)
		return 0;
	s->tgid = tgid;
	s->epoch = *ep;
	s->ctx = now;
	return s;
}

/* tp_btf and fentry programs get their arguments as an array of u64. The
 * verifier types each one from the kernel's BTF, so fields can be read directly. */

SEC("tp_btf/sched_process_exec")
int on_exec(__u64 *ctx)
{
	struct task_struct *p = (void *)ctx[0];
	struct linux_binprm *bprm = (void *)ctx[2];
	struct task_struct *leader = p->group_leader;
	__u32 zero = 0, tgid = leader->tgid, *ep = bpf_map_lookup_elem(&epoch, &zero);
	struct sent_slot *s = slot_of(tgid);
	struct task_ctx now = {};
	struct ev_exec *e;
	unsigned long len;
	__u32 *held;
	long n, err;

	if (stage == STAGE_ATTACH)
		return 0;
	if (!ep || !s)
		return 0;
	current_ctx(leader, &now);
	/* The record carries the new context. A task record goes first only when
	 * the host does not know this process yet or must learn a new cgroup name. */
	if (s->tgid != tgid || s->epoch != *ep || s->ctx.cgroup_id != now.cgroup_id)
		sync_task();
	held = scratch_hold();
	if (!held)
		return 0;
	e = scratch();
	if (!e) {
		scratch_release(held);
		return 0;
	}
	fill_hdr(&e->hdr, EV_EXEC, 0);
	__builtin_memcpy(&e->ppid, &now, sizeof(now));
	n = bpf_probe_read_kernel_str(e->data, PATH_LEN, bprm->filename);
	if (n < 0)
		n = 0;
	if (n > PATH_LEN)
		n = PATH_LEN;
	len = p->mm->arg_end - p->mm->arg_start;
	if (len > ARGS_LEN - 1)
		len = ARGS_LEN - 1;
	/* The arguments follow the path. The masks prove the bounds to the verifier. */
	if (bpf_probe_read_user(e->data + n, len & (ARGS_LEN - 1), (void *)p->mm->arg_start))
		len = 0;
	e->path_len = n;
	e->args_len = len;
	err = output(e, __builtin_offsetof(struct ev_exec, data) + n + (len & (ARGS_LEN - 1)));
	scratch_release(held);
	if (err)
		return 0;
	if (s->tgid == tgid && s->epoch == *ep)
		s->ctx = now;
	return 0;
}

SEC("tp_btf/sched_process_fork")
int on_fork(__u64 *ctx)
{
	struct task_struct *parent = (void *)ctx[0];
	struct task_struct *child = (void *)ctx[1];
	struct sent_slot *known, *c;
	struct ev_fork *e;
	__u64 wake;

	if (stage == STAGE_ATTACH)
		return 0;
	/* Only new processes, not new threads. */
	if (child->pid != child->tgid)
		return 0;
	/* The host copies the parent's context to the child, so it must have it. */
	known = sync_task();
	/* Record that the host knows the child's context, so its first event does
	 * not resend it. If the child's own name differs (a fork from a named
	 * thread), the next check finds the difference and sends it. The child has
	 * not run yet, so this can precede the fork record. */
	c = slot_of(child->tgid);
	if (known && c) {
		/* c may be the parent's own slot: copy before changing anything. */
		c->ctx = known->ctx;
		c->epoch = known->epoch;
		c->ctx.ppid = parent->tgid;
		c->tgid = child->tgid;
	}
	if (stage == STAGE_LOGIC)
		return 0;
	/* Decide before reserving, so our own reservation is not counted. */
	wake = wake_flags();
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_drop();
		return 0;
	}
	fill_hdr(&e->hdr, EV_FORK, sizeof(*e));
	e->hdr.pid = child->tgid;
	e->ppid = parent->tgid;
	e->reserved = 0;
	bpf_ringbuf_submit(e, wake);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int on_exit(__u64 *ctx)
{
	struct task_struct *p = (void *)ctx[0];
	struct ev_exit *e;
	__u64 wake;

	if (stage == STAGE_ATTACH)
		return 0;
	/* Only when the whole process goes away. */
	if (p->pid != p->tgid)
		return 0;
	sync_task();
	if (stage == STAGE_LOGIC)
		return 0;
	wake = wake_flags();
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_drop();
		return 0;
	}
	fill_hdr(&e->hdr, EV_EXIT, sizeof(*e));
	e->exit_code = p->exit_code >> 8;
	e->reserved = 0;
	bpf_ringbuf_submit(e, wake);
	return 0;
}

SEC("fentry/tcp_connect")
int on_connect(__u64 *ctx)
{
	struct sock *sk = (void *)ctx[0];
	struct ev_connect *e;
	__u64 wake;
	__u32 daddr;

	if (stage == STAGE_ATTACH)
		return 0;
	sync_task();
	if (stage == STAGE_LOGIC)
		return 0;
	wake = wake_flags();
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count_drop();
		return 0;
	}
	fill_hdr(&e->hdr, EV_CONNECT, sizeof(*e));
	e->reserved = 0;
	e->family = sk->__sk_common.skc_family;
	e->dport = __builtin_bswap16(sk->__sk_common.skc_dport);
	__builtin_memset(e->daddr, 0, sizeof(e->daddr));
	if (e->family == AF_INET) {
		daddr = sk->__sk_common.skc_daddr;
		__builtin_memcpy(e->daddr, &daddr, sizeof(daddr));
	} else if (e->family == AF_INET6) {
		bpf_probe_read_kernel(e->daddr, sizeof(e->daddr), &sk->__sk_common.skc_v6_daddr);
	}
	bpf_ringbuf_submit(e, wake);
	return 0;
}

/* Pseudo filesystems and special files the runtime writes to constantly. */
static __always_inline int noise(struct file *f)
{
	struct inode *ino = f->f_inode;
	unsigned int fmt = ino->i_mode & S_IFMT;

	if (fmt == S_IFCHR || fmt == S_IFIFO || fmt == S_IFSOCK)
		return 1;
	switch (ino->i_sb->s_magic) {
	case 0x9fa0:		/* proc */
	case 0x62656572:	/* sysfs */
	case 0x27e0eb:		/* cgroup */
	case 0x63677270:	/* cgroup2 */
	case 0x09041934:	/* anon_inode */
	case 0x50495045:	/* pipefs */
	case 0x534F434B:	/* sockfs */
	case 0x64626720:	/* debugfs */
	case 0x74726163:	/* tracefs */
	case 0xcafe4a11:	/* bpf */
	case 0x73636673:	/* securityfs */
	case 0x6e736673:	/* nsfs */
	case 0x1cd1:		/* devpts */
	case 0x50494446:	/* pidfs */
	case 0x62656570:	/* configfs */
		return 1;
	}
	return 0;
}

/* Directories above a file whose names count toward its dedup key. A rename
 * deeper up goes unseen. */
#define DEDUP_DEPTH 16

/* The hashed names of `d` and the directories above it, up to DEDUP_DEPTH. */
static __always_inline __u64 names_up(struct dentry *d)
{
	__u64 h = 0xcbf29ce484222325ULL;

	for (int i = 0; i < DEDUP_DEPTH && d; i++) {
		struct dentry *parent = d->d_parent;

		h = (h ^ d->d_name.hash_len) * 0x100000001b3ULL;
		if (parent == d)
			break;
		d = parent;
	}
	return h;
}

/* Repeated opens of the same path by the same process within the window. */
static __always_inline int duplicate(struct file *f)
{
	struct dedup_key k = {
		.tgid = bpf_get_current_pid_tgid() >> 32,
		.mnt = (__u64)f->f_path.mnt,
		.dentry = (__u64)f->f_path.dentry,
		.names = names_up(f->f_path.dentry),
	};
	__u64 now = bpf_ktime_get_boot_ns(), *last;

	last = bpf_map_lookup_elem(&dedup, &k);
	if (last && now - *last < dedup_window_ns)
		return 1;
	bpf_map_update_elem(&dedup, &k, &now, BPF_ANY);
	return 0;
}

/* A BPF LSM hook: its arguments are those of security_socket_connect(sock,
 * address, addrlen), then the verdict of the LSMs before it. */
SEC("lsm/socket_connect")
int guard_connect(__u64 *ctx)
{
	void *address = (void *)ctx[1];
	int addrlen = (int)ctx[2];
	int verdict = (int)ctx[3];
	struct vsock_addr vm = {};
	__u32 zero = 0;
	__u64 *seen;

	if (verdict)
		return verdict;
	if (!guard_tgid || addrlen < (int)sizeof(vm))
		return 0;
	if (bpf_probe_read_kernel(&vm, sizeof(vm), address))
		return 0;
	if (vm.family != AF_VSOCK || vm.cid != VMADDR_CID_HOST || vm.port != guard_port)
		return 0;
	seen = bpf_map_lookup_elem(&guard_seen, &zero);
	if (seen)
		__sync_fetch_and_add(seen, 1);
	if ((__u32)(bpf_get_current_pid_tgid() >> 32) == guard_tgid)
		return 0;
	return -EPERM;
}

SEC("fentry/security_file_open")
int on_open(__u64 *ctx)
{
	struct file *f = (void *)ctx[0];
	struct ev_open *e;
	__u32 *held;
	long n;

	if (stage == STAGE_ATTACH)
		return 0;
	if (!(f->f_mode & FMODE_WRITE) || noise(f))
		return 0;
	if (dedup_enabled && duplicate(f))
		return 0;
	sync_task();
	held = scratch_hold();
	if (!held)
		return 0;
	e = scratch();
	if (e) {
		fill_hdr(&e->hdr, EV_OPEN_WRITE, 0);
		n = bpf_d_path(&f->f_path, e->path, sizeof(e->path));
		if (n < 0)
			n = 0;
		if (n > PATH_LEN)
			n = PATH_LEN;
		e->path_len = n;
		output(e, __builtin_offsetof(struct ev_open, path) + n);
	}
	scratch_release(held);
	return 0;
}

/* Policy (ADR 0021). The observer fills new maps when a policy arrives from
 * the host, then swaps them in, and attaches the programs below only while the
 * policy has something to check. A process is in scope when its cgroup is the
 * policy's scope cgroup or below it.
 *
 * A policy is swapped in whole. Its settings are a map of their own, put in
 * force with one pointer update of `policy`, and they never change after but
 * for the scope's id. Its rules are new maps too, in the slot of `policy_paths`
 * and `policy_nets` its generation picks, so the rules of the policy in force
 * are never touched. A check reads the settings, then the rules of their
 * generation, then the settings again: unchanged, the two belong together,
 * because the observer only refills a slot after a swap. */
#define POLICY_SCOPE_LEN 256
#define POLICY_RULES 1024
#define ACT_ALLOW 0
#define ACT_DENY 1
#define ACT_AUDIT 2
#define TGT_EXEC 1
#define TGT_OPEN 2
#define TGT_CONNECT 3
#define OUT_REFUSED 1
#define OUT_WOULD_REFUSE 2
#define OUT_AUDITED 3
#define DEFAULT_RULE 0xffff
#define UNRESOLVED_RULE 0xfffe
/* Port ranges kept with a network rule: its own, then those of the broader
 * networks around it, most specific first. */
#define NET_RANGES 16
/* Room to resolve a path. Rules hold at most PATH_LEN - 1 bytes, but a longer
 * path may still start with a rule's prefix. */
#define LONG_PATH 4096
#define PREFIX_LENS 32
#define HASH_SEED 0xcbf29ce484222325ULL
#define PATH_WORDS (PATH_LEN / 8)

/* Layouts shared with crates/creche-observer/src/policy.rs. */
struct policy_cfg {
	/* The scope cgroup's id, 0 until it exists. Set by the observer before
	 * the policy is put in force, and by policy_mkdir when the scope is made
	 * later, or made again. */
	__u64 scope_id;
	/* Numbers the policies, from 1. Its low bit picks the rules' slot. */
	__u64 generation;
	__u32 scope_level;
	__u32 scope_len;
	__u8 active;
	__u8 enforce;
	__u8 default_deny;
	__u8 path_targets; /* a bit per target with path rules */
	__u8 net_rules;
	__u8 deny_targets; /* a bit per target with a deny rule */
	__u8 pad[2];
	char scope[POLICY_SCOPE_LEN];
	/* The lengths of the prefix rules, longest first, 0 after the last. */
	__u16 prefix_lens[PREFIX_LENS];
	/* A bit per length of a whole-path rule. */
	__u8 exact_lens[PATH_LEN / 8];
};

struct path_key {
	__u8 target;
	__u8 exact; /* 1 for a whole path, 0 for a prefix ending in '/' */
	__u16 len;
	__u32 pad;
	__u64 hash; /* path_hash of the first len bytes */
};

struct rule_val {
	__u8 action;
	__u8 pad;
	__u16 rule;
	__u16 port_lo;
	__u16 port_hi;
};

struct net_key {
	__u32 prefixlen;
	__u8 data[20]; /* the IP version, then the address */
};

/* A path rule: what it does, and its path, compared on a hash hit. A path can
 * be chosen to hash like a rule's, so the hash alone only finds candidates. */
struct path_rule {
	struct rule_val v;
	__u16 len;
	__u8 pad[6];
	char path[PATH_LEN];
};

/* An inner map's key and value, by size. Older clang emits a struct reached
 * only through an inner map definition as a forward declaration, which has no
 * size, so the loader could not read one from __type. */
#define INNER_KV(k, v) __uint(key_size, sizeof(k)); __uint(value_size, sizeof(v))

_Static_assert(sizeof(struct policy_cfg) == 384, "policy_cfg differs from Config");
_Static_assert(sizeof(struct path_key) == 16, "path_key differs from PathKey");
_Static_assert(sizeof(struct path_rule) == 272, "path_rule differs from PathValue");

/* The settings of the policy in force at 0, and at 1 those of the policy
 * being put in force, so policy_mkdir notes a scope made meanwhile in both. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 2);
	__type(key, __u32);
	/* A policy's settings. */
	__array(values, struct {
		__uint(type, BPF_MAP_TYPE_ARRAY);
		__uint(max_entries, 1);
		INNER_KV(__u32, struct policy_cfg);
	});
} policy SEC(".maps");

/* Path rules by the low bit of their policy's generation. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 2);
	__type(key, __u32);
	/* A policy's path rules. */
	__array(values, struct {
		__uint(type, BPF_MAP_TYPE_HASH);
		__uint(max_entries, POLICY_RULES);
		__uint(map_flags, BPF_F_NO_PREALLOC);
		INNER_KV(struct path_key, struct path_rule);
	});
} policy_paths SEC(".maps");

/* A network rule's port ranges, each with its action and rule, checked in
 * order: the first range holding the port decides. */
struct port_range {
	__u16 lo;
	__u16 hi;
	__u16 rule;
	__u8 action;
	__u8 pad;
};

struct net_rule {
	__u8 count;
	__u8 pad[7];
	struct port_range ranges[NET_RANGES];
};

_Static_assert(sizeof(struct net_rule) == 136, "net_rule differs from NetValue");

/* Network rules by the low bit of their policy's generation. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 2);
	__type(key, __u32);
	/* A policy's network rules. */
	__array(values, struct {
		__uint(type, BPF_MAP_TYPE_LPM_TRIE);
		__uint(max_entries, POLICY_RULES);
		__uint(map_flags, BPF_F_NO_PREALLOC);
		INNER_KV(struct net_key, struct net_rule);
	});
} policy_nets SEC(".maps");

/* Room to resolve a path into, before it is matched. */
struct long_path {
	char buf[LONG_PATH];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct long_path);
} path_buf SEC(".maps");

/* When a verdict was last reported, by process, target, rule and object. */
struct verdict_key {
	__u32 tgid;
	__u8 target;
	__u8 pad;
	__u16 rule;
	__u64 what;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct verdict_key);
	__type(value, __u64);
} verdict_seen SEC(".maps");

/* Build area for verdict records, apart from the observation's. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct scratch);
} policy_scratch SEC(".maps");

/* Whether a policy check on this CPU holds policy_scratch, path_buf and
 * path_hashes. Programs run with migration disabled but may be preempted,
 * sleepable ones most of all, and a task run next on the CPU must not reuse
 * the buffers of a check it interrupted. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} policy_busy SEC(".maps");

/* Takes the policy buffers of this CPU, or returns 0 when a preempted check
 * holds them. The check skipped is counted as a lost record. Enforce mode
 * will have to deny instead. */
static __always_inline __u32 *policy_hold(void)
{
	__u32 zero = 0;
	__u32 *busy = bpf_map_lookup_elem(&policy_busy, &zero);

	if (!busy)
		return 0;
	if (__sync_val_compare_and_swap(busy, 0, 1)) {
		count_drop();
		return 0;
	}
	return busy;
}

/* Gives the buffers back, after every use of them. */
static __always_inline void policy_release(__u32 *busy)
{
	__sync_fetch_and_and(busy, 0);
}

/* The settings at index i of `policy`: 0 for the policy in force, 1 for the
 * one being put in force. */
static __always_inline struct policy_cfg *policy_at(__u32 i)
{
	__u32 zero = 0;
	void *m = bpf_map_lookup_elem(&policy, &i);

	return m ? bpf_map_lookup_elem(m, &zero) : 0;
}

/* Whether c checks target for the current process. */
static __always_inline int policy_wants(struct policy_cfg *c, __u8 target)
{
	__u64 scope = *(volatile __u64 *)&c->scope_id;

	if (!c->active || !scope)
		return 0;
	if (bpf_get_current_ancestor_cgroup_id(c->scope_level) != scope)
		return 0;
	if (c->default_deny)
		return 1;
	return target == TGT_CONNECT ? c->net_rules : c->path_targets & (1 << target);
}

/* The policy in force when it checks target for the current process, or 0. */
static __always_inline struct policy_cfg *policy_for(__u8 target)
{
	struct policy_cfg *c = policy_at(0);

	return c && policy_wants(c, target) ? c : 0;
}

/* The rules of c from outer, policy_paths or policy_nets, into *rules, while
 * holding busy. Returns c, or the policy swapped in since if it still checks
 * target, or 0. The settings are read again after the rules, behind a full
 * barrier: unchanged, the rules are theirs. Two swaps during one check skip it,
 * counted as a lost record. */
static __always_inline struct policy_cfg *policy_rules(struct policy_cfg *c, void *outer,
						       void **rules, __u32 *busy, __u8 target)
{
	for (int i = 0; i < 2; i++) {
		__u64 gen = c->generation;
		__u32 slot = gen & 1;
		struct policy_cfg *now;

		*rules = bpf_map_lookup_elem(outer, &slot);
		/* Fully ordered, so the rules are read before the settings
		 * again. busy is ours and stays 1. */
		__sync_val_compare_and_swap(busy, 1, 1);
		now = policy_at(0);
		if (!now)
			return 0;
		if (now->generation == gen)
			return *rules ? c : 0;
		if (!policy_wants(now, target))
			return 0;
		c = now;
	}
	count_drop();
	return 0;
}

/* Reports a verdict, at most once a dedup window per process, rule and object. */
static __always_inline void report(struct ev_verdict *e, __u64 what, __u64 len)
{
	struct verdict_key k = {
		.tgid = e->hdr.pid,
		.target = e->target,
		.rule = e->rule,
		.what = what,
	};
	__u64 now = bpf_ktime_get_boot_ns(), *last = bpf_map_lookup_elem(&verdict_seen, &k);

	if (last && now - *last < dedup_window_ns)
		return;
	bpf_map_update_elem(&verdict_seen, &k, &now, BPF_ANY);
	/* The host needs the process's context before the verdict. */
	sync_task();
	output(e, len);
}

/* Applies action, of the rule at index rule, or DEFAULT_RULE or
 * UNRESOLVED_RULE, to e, a verdict filled but for its rule and outcome.
 * Returns the LSM verdict. */
static __always_inline int decide(struct policy_cfg *c, __u8 action, __u16 rule,
				  struct ev_verdict *e, __u64 what, __u64 len)
{
	if (action == ACT_ALLOW)
		return 0;
	e->rule = rule;
	if (action == ACT_AUDIT)
		e->outcome = OUT_AUDITED;
	else
		e->outcome = c->enforce ? OUT_REFUSED : OUT_WOULD_REFUSE;
	report(e, what, len);
	return e->outcome == OUT_REFUSED ? -EPERM : 0;
}

/* Path hashing, shared with crates/creche-observer/src/policy.rs (path_hash):
 * 8 bytes at a time, little-endian, each word folded into the state with one
 * multiply, then the bytes of a partial last word, zero-padded, then the
 * length, through a full mix. A hit is checked against the rule's bytes, so the
 * hash only has to spread paths, not resist crafted ones. */
#define WORD_MUL 0x9e3779b97f4a7c15ULL
#define WORDS_PER_STEP 4

static __always_inline __u64 mix(__u64 x)
{
	x ^= x >> 33;
	x *= 0xff51afd7ed558ccdULL;
	x ^= x >> 33;
	return x;
}

/* The hash state after each whole word of a path being matched: at[i] covers
 * its first 8 * i bytes. */
struct path_hashes {
	__u64 at[PATH_WORDS + 1];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct path_hashes);
} path_hashes SEC(".maps");

/* Hashing a path, WORDS_PER_STEP words per step. */
struct hash_walk {
	const char *path;
	struct path_hashes *hs;
	__u64 len; /* bytes to hash, NUL excluded */
};

/* WORDS_PER_STEP words of a path. A bpf_loop callback, so the verifier checks
 * it once, and a call per 32 bytes. Returns 1 to stop. */
static long hash_word(__u64 step, struct hash_walk *w)
{
	for (int b = 0; b < WORDS_PER_STEP; b++) {
		__u64 i = (step * WORDS_PER_STEP + b) & (PATH_WORDS - 1);

		if (i * 8 >= w->len)
			return 1;
		w->hs->at[i + 1] = (w->hs->at[i] ^ *(__u64 *)(w->path + i * 8)) * WORD_MUL;
	}
	return step * WORDS_PER_STEP * 8 + WORDS_PER_STEP * 8 >= w->len;
}

/* The hash of the first len bytes of path, from the word states in hs. */
static __always_inline __u64 prefix_hash(struct path_hashes *hs, const char *path, __u64 len)
{
	__u64 q = (len >> 3) & (PATH_WORDS - 1), r = len & 7;
	__u64 x = hs->at[q];

	if (r)
		x = (x ^ (*(__u64 *)(path + q * 8) & ((1ULL << (r * 8)) - 1))) * WORD_MUL;
	return mix(x ^ len);
}

/* Comparing a rule's path with the path matched. */
struct path_cmp {
	const char *a;
	const char *b;
	__u64 len;
	__u8 differ;
};

/* WORDS_PER_STEP words of the two paths. A bpf_loop callback. Returns 1 to
 * stop. */
static long cmp_word(__u64 step, struct path_cmp *c)
{
	for (int b = 0; b < WORDS_PER_STEP; b++) {
		__u64 i = (step * WORDS_PER_STEP + b) & (PATH_WORDS - 1), left;
		__u64 mask;

		if (i * 8 >= c->len)
			return 1;
		left = c->len - i * 8;
		mask = left >= 8 ? ~0ULL : (1ULL << (left * 8)) - 1;
		if ((*(__u64 *)(c->a + i * 8) ^ *(__u64 *)(c->b + i * 8)) & mask) {
			c->differ = 1;
			return 1;
		}
	}
	return step * WORDS_PER_STEP * 8 + WORDS_PER_STEP * 8 >= c->len;
}

/* The rule found for key k, when its path is the first k.len bytes of path. */
static __always_inline struct rule_val *rule_for(void *paths, struct path_key *k,
						 const char *path)
{
	struct path_rule *found = bpf_map_lookup_elem(paths, k);
	struct path_cmp c = {};

	if (!found || found->len != k->len)
		return 0;
	c.a = found->path;
	c.b = path;
	c.len = k->len;
	bpf_loop(PATH_WORDS / WORDS_PER_STEP, cmp_word, &c, 0);
	return c.differ ? 0 : &found->v;
}

/* The longest rule in paths matching path, n bytes with its NUL: the whole path, or a
 * prefix of one of the policy's prefix lengths ending in '/', longest first.
 * A path no rule's length fits is not hashed at all. Otherwise it is hashed up
 * to the longest length that could match, once, and looked up only at those
 * lengths. Returns the rule, or 0. */
static __always_inline struct rule_val *match_path(struct policy_cfg *c, void *paths,
						   __u8 target, const char *path, long n,
						   long whole_n)
{
	struct path_key k = { .target = target };
	struct hash_walk w = { .path = path };
	struct path_hashes *hs;
	struct rule_val *v;
	__u32 zero = 0;
	__u64 len = n - 1;

	__u8 whole;
	__u64 need = 0;

	if (n < 2 || len > PATH_LEN - 1)
		return 0;
	/* A path cut to PATH_LEN - 1 bytes is longer than any whole-path rule. */
	whole = whole_n == n && (c->exact_lens[(len >> 3) & (PATH_LEN / 8 - 1)] & (1 << (len & 7)));
	if (whole) {
		need = len;
	} else {
		for (int j = 0; j < PREFIX_LENS; j++) {
			__u16 l = c->prefix_lens[j];

			if (l == 0)
				break;
			if (l <= len && path[(l - 1) & (PATH_LEN - 1)] == '/') {
				need = l;
				break;
			}
		}
	}
	if (!need)
		return 0;
	hs = bpf_map_lookup_elem(&path_hashes, &zero);
	if (!hs)
		return 0;
	hs->at[0] = HASH_SEED;
	w.hs = hs;
	w.len = need;
	bpf_loop(PATH_WORDS / WORDS_PER_STEP, hash_word, &w, 0);
	if (whole) {
		k.exact = 1;
		k.len = len;
		k.hash = prefix_hash(hs, path, len);
		v = rule_for(paths, &k, path);
		if (v)
			return v;
	}
	k.exact = 0;
	for (int j = 0; j < PREFIX_LENS; j++) {
		__u16 l = c->prefix_lens[j];

		if (l == 0)
			break;
		if (l > need || path[(l - 1) & (PATH_LEN - 1)] != '/')
			continue;
		k.len = l;
		k.hash = prefix_hash(hs, path, l);
		v = rule_for(paths, &k, path);
		if (v)
			return v;
	}
	return 0;
}

static __always_inline struct ev_verdict *verdict_scratch(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&policy_scratch, &zero);
}

/* Checks f against c and its rules in paths, holding the policy buffers. */
static __always_inline int check_file_held(struct policy_cfg *c, void *paths, __u8 target,
					   struct file *f)
{
	struct rule_val *r = 0;
	struct ev_verdict *e;
	struct long_path *p;
	__u32 zero = 0;
	__u8 action;
	__u16 rule;
	long n, shown;

	p = bpf_map_lookup_elem(&path_buf, &zero);
	if (!p)
		return 0;
	n = bpf_d_path(&f->f_path, p->buf, LONG_PATH);
	if (n >= 2 && n <= LONG_PATH) {
		/* Rules match within the first PATH_LEN - 1 bytes. A longer path
		 * still starts with any prefix rule it falls under. */
		r = match_path(c, paths, target, p->buf, n > PATH_LEN ? PATH_LEN : n, n);
		action = r ? r->action : (c->default_deny ? ACT_DENY : ACT_ALLOW);
		rule = r ? r->rule : DEFAULT_RULE;
	} else {
		/* Unresolved: no rule can be matched, so it is denied wherever a
		 * rule or the default could deny it. */
		n = 1;
		p->buf[0] = 0;
		action = c->default_deny || (c->deny_targets & (1 << target)) ? ACT_DENY : ACT_ALLOW;
		rule = UNRESOLVED_RULE;
	}
	if (action == ACT_ALLOW)
		return 0;
	e = verdict_scratch();
	if (!e)
		return 0;
	shown = n > PATH_LEN ? PATH_LEN : n;
	/* The first PATH_LEN - 1 bytes, then a NUL. */
	bpf_probe_read_kernel(e->path, (shown - 1) & (PATH_LEN - 1), p->buf);
	e->path[(shown - 1) & (PATH_LEN - 1)] = 0;
	fill_hdr(&e->hdr, EV_VERDICT, 0);
	e->target = target;
	e->family = 0;
	e->port = 0;
	__builtin_memset(e->addr, 0, sizeof(e->addr));
	e->path_len = shown;
	/* Verdicts are rate-limited per file: its device and inode. */
	return decide(c, action, rule, e,
		      f->f_inode->i_ino ^ ((__u64)f->f_inode->i_sb->s_dev << 40),
		      __builtin_offsetof(struct ev_verdict, path) + shown);
}

static __always_inline int check_file(__u8 target, struct file *f)
{
	struct policy_cfg *c;
	void *paths = 0;
	__u32 *held;
	int verdict = 0;

	if (stage == STAGE_ATTACH)
		return 0;
	c = policy_for(target);
	if (!c)
		return 0;
	held = policy_hold();
	if (!held)
		return 0;
	c = policy_rules(c, &policy_paths, &paths, held, target);
	if (c && paths)
		verdict = check_file_held(c, paths, target, f);
	policy_release(held);
	return verdict;
}

/* BPF LSM hooks get their arguments, then the verdict of the LSMs before them.
 * Sleepable (lsm.s) so they may call bpf_d_path. */
SEC("lsm.s/bprm_check_security")
int policy_exec(__u64 *ctx)
{
	struct linux_binprm *bprm = (void *)ctx[0];
	int verdict = (int)ctx[1];

	if (verdict)
		return verdict;
	return check_file(TGT_EXEC, bprm->file);
}

SEC("lsm.s/file_open")
int policy_open(__u64 *ctx)
{
	struct file *f = (void *)ctx[0];
	int verdict = (int)ctx[1];

	if (verdict)
		return verdict;
	return check_file(TGT_OPEN, f);
}

/* struct sockaddr_in and sockaddr_in6, stable UAPI layouts. */
struct inet4_addr {
	__u16 family;
	__be16 port;
	__u8 addr[4];
};

struct inet6_addr {
	__u16 family;
	__be16 port;
	__u32 flowinfo;
	__u8 addr[16];
};

/* The first of r's port ranges holding port, if any, into *action and *rule. */
static __always_inline void port_rule(struct net_rule *r, __u16 port, __u8 *action, __u16 *rule)
{
	if (!r)
		return;
	for (int i = 0; i < NET_RANGES; i++) {
		if (i >= r->count)
			break;
		if (port >= r->ranges[i].lo && port <= r->ranges[i].hi) {
			*action = r->ranges[i].action;
			*rule = r->ranges[i].rule;
			return;
		}
	}
}

/* Checks a connect to address, of family, against c and its rules in nets,
 * holding the policy buffers. */
static __always_inline int check_connect_held(struct policy_cfg *c, void *nets, __u16 family,
					      void *address, int addrlen)
{
	struct net_key k = {};
	struct ev_verdict *e;
	__u64 lo, hi;
	__u8 action;
	__u16 rule;

	e = verdict_scratch();
	if (!e)
		return 0;
	__builtin_memset(e->addr, 0, sizeof(e->addr));
	if (family == AF_INET && addrlen >= (int)sizeof(struct inet4_addr)) {
		struct inet4_addr a;

		if (bpf_probe_read_kernel(&a, sizeof(a), address))
			return 0;
		e->port = __builtin_bswap16(a.port);
		__builtin_memcpy(e->addr, a.addr, sizeof(a.addr));
		k.prefixlen = 8 + 32;
	} else if (family == AF_INET6 && addrlen >= (int)sizeof(struct inet6_addr)) {
		struct inet6_addr a;

		if (bpf_probe_read_kernel(&a, sizeof(a), address))
			return 0;
		e->port = __builtin_bswap16(a.port);
		__builtin_memcpy(e->addr, a.addr, sizeof(a.addr));
		k.prefixlen = 8 + 128;
	} else {
		return 0;
	}
	k.data[0] = family == AF_INET ? 4 : 6;
	__builtin_memcpy(k.data + 1, e->addr, sizeof(e->addr));
	action = c->default_deny ? ACT_DENY : ACT_ALLOW;
	rule = DEFAULT_RULE;
	/* An IPv4-mapped IPv6 address reaches the IPv4 host: IPv4 rules decide
	 * first, then IPv6 rules covering the mapped address. */
	if (family == AF_INET6 && !(e->addr[0] | e->addr[1] | e->addr[2] | e->addr[3] |
				    e->addr[4] | e->addr[5] | e->addr[6] | e->addr[7] |
				    e->addr[8] | e->addr[9]) &&
	    e->addr[10] == 0xff && e->addr[11] == 0xff) {
		struct net_key v4 = { .prefixlen = 8 + 32 };

		v4.data[0] = 4;
		__builtin_memcpy(v4.data + 1, e->addr + 12, 4);
		port_rule(bpf_map_lookup_elem(nets, &v4), e->port, &action, &rule);
	}
	if (rule == DEFAULT_RULE)
		port_rule(bpf_map_lookup_elem(nets, &k), e->port, &action, &rule);
	fill_hdr(&e->hdr, EV_VERDICT, 0);
	e->target = TGT_CONNECT;
	e->family = family;
	e->path_len = 0;
	/* Rate-limited per destination; copied out to aligned words. */
	__builtin_memcpy(&lo, e->addr, sizeof(lo));
	__builtin_memcpy(&hi, e->addr + 8, sizeof(hi));
	return decide(c, action, rule, e, ((__u64)e->port << 48) ^ lo ^ hi,
		      __builtin_offsetof(struct ev_verdict, path));
}

SEC("lsm/socket_connect")
int policy_connect(__u64 *ctx)
{
	void *address = (void *)ctx[1];
	int addrlen = (int)ctx[2];
	int verdict = (int)ctx[3];
	struct policy_cfg *c;
	void *nets = 0;
	__u16 family = 0;
	__u32 *held;

	if (verdict || stage == STAGE_ATTACH)
		return verdict;
	c = policy_for(TGT_CONNECT);
	if (!c)
		return 0;
	if (addrlen < (int)sizeof(family) || bpf_probe_read_kernel(&family, sizeof(family), address))
		return 0;
	held = policy_hold();
	if (!held)
		return 0;
	c = policy_rules(c, &policy_nets, &nets, held, TGT_CONNECT);
	if (c && nets)
		verdict = check_connect_held(c, nets, family, address, addrlen);
	policy_release(held);
	return verdict;
}

/* Notes the scope's id in c when cg, at path, is c's scope. */
static __always_inline void note_scope(struct policy_cfg *c, struct cgroup *cg, const char *path)
{
	/* On the stack: a preempted check may hold the policy buffers. */
	char seen[POLICY_SCOPE_LEN];
	long n;

	/* Also when the scope is made again: its id is new. */
	if (cg->level != (int)c->scope_level)
		return;
	n = bpf_probe_read_kernel_str(seen, POLICY_SCOPE_LEN, path);
	if (n != (long)c->scope_len + 1)
		return;
	for (int i = 0; i < POLICY_SCOPE_LEN; i++) {
		if (i >= (int)c->scope_len)
			break;
		if (seen[i] != c->scope[i])
			return;
	}
	*(volatile __u64 *)&c->scope_id = cg->kn->id;
}

/* Notes the scope's id whenever it is created, before any process can enter
 * it: in the policy in force, and in the one being put in force, which the
 * observer may have looked for its scope in too early. */
SEC("tp_btf/cgroup_mkdir")
int policy_mkdir(__u64 *ctx)
{
	struct cgroup *cg = (void *)ctx[0];
	const char *path = (void *)ctx[1];
	struct policy_cfg *c = policy_at(0), *next = policy_at(1);

	/* Both may be the same settings, noted twice. */
	if (c)
		note_scope(c, cg, path);
	if (next)
		note_scope(next, cg, path);
	return 0;
}

/* UDP sends (ADR 0022), seen as the kernel hands each datagram to IP: built,
 * with its final destination and data in kernel memory, which the sending
 * process can no longer change. A record per process and destination per dedup
 * window, and for port 53 per question too, with the start of the query.
 * Always deduplicated: a socket can send to one destination thousands of times
 * a second. */
#define DNS_PORT 53
#define IPPROTO_UDP 17
#define IPPROTO_UDPLITE 136
#define UDP_HLEN 8

struct udp_key {
	__u32 tgid;
	__u16 family;
	__u16 port;
	__u8 addr[16];
	/* For port 53, a hash of the query without its id. */
	__u64 query;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct udp_key);
	__type(value, __u64);
} udp_seen SEC(".maps");

/* Whether k was reported within the dedup window. Notes it now if not. */
static __always_inline int udp_seen_lately(struct udp_key *k)
{
	__u64 now = bpf_ktime_get_boot_ns(), *last = bpf_map_lookup_elem(&udp_seen, k);

	if (last && now - *last < dedup_window_ns)
		return 1;
	bpf_map_update_elem(&udp_seen, k, &now, BPF_ANY);
	return 0;
}

/* A query reported: when, and its bytes, its id zeroed. The process chooses the
 * bytes, and could choose two queries with one hash: a query counts as seen
 * only when its bytes are the same, not only its hash. */
struct dns_seen_val {
	__u64 at;
	__u64 len;
	__u8 query[DNS_LEN];
};

/* Queries reported, by process, destination and hash. Evicting one early only
 * reports it again. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct udp_key);
	__type(value, struct dns_seen_val);
} dns_seen SEC(".maps");

#define QUERY_WORDS (DNS_LEN / 8)
_Static_assert(DNS_LEN % 8 == 0, "queries are hashed and compared by words");

/* A hash of the n bytes of q, past them zero. */
static __always_inline __u64 query_hash(const __u8 *q, __u64 n)
{
	__u64 h = HASH_SEED;

	for (int i = 0; i < QUERY_WORDS; i++) {
		if ((__u64)i * 8 >= n)
			break;
		h = (h ^ *(const __u64 *)(q + i * 8)) * WORD_MUL;
	}
	return mix(h ^ n);
}

/* Whether a and b, each n bytes and zero past them, are the same. */
static __always_inline int same_query(const __u8 *a, const __u8 *b, __u64 n)
{
	for (int i = 0; i < QUERY_WORDS; i++) {
		if ((__u64)i * 8 >= n)
			break;
		if (*(const __u64 *)(a + i * 8) != *(const __u64 *)(b + i * 8))
			return 0;
	}
	return 1;
}

/* Whether the query in q was reported to k's destination within the window.
 * Notes it now if not. */
static __always_inline int dns_seen_lately(struct udp_key *k, struct dns_seen_val *q)
{
	__u64 now = bpf_ktime_get_boot_ns();
	struct dns_seen_val *v = bpf_map_lookup_elem(&dns_seen, k);

	if (v && now - v->at < dedup_window_ns && v->len == q->len && same_query(v->query, q->query, q->len))
		return 1;
	q->at = now;
	bpf_map_update_elem(&dns_seen, k, q, BPF_ANY);
	return 0;
}

_Static_assert(DNS_LEN <= 511, "udp_datagram masks the length with 511");

/* Build areas for DNS records and their queries, too big for the stack,
 * sync_task building in scratch. One per program, at its family: a program can
 * be preempted, and the other one run on the CPU meanwhile must not overwrite
 * its query. The kernel does not run a program again on a CPU where it is
 * preempted. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct ev_udp_send);
} udp_buf SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct dns_seen_val);
} dns_buf SEC(".maps");

static __always_inline void fill_udp(struct ev_udp_send *e, const struct udp_key *k, __u64 n)
{
	e->family = k->family;
	e->dport = k->port;
	__builtin_memcpy(e->daddr, k->addr, sizeof(e->daddr));
	e->payload_len = n;
	e->reserved = 0;
}

/* Reports skb if it is a UDP datagram: its IP header at the network header, its
 * UDP header at the transport header, both in the linear part. */
static __always_inline int udp_datagram(struct sk_buff *skb, int v6)
{
	struct udp_key k = {};
	struct sock *sk;
	unsigned char *head;
	__u64 start, end, n = 0, wake;
	struct ev_udp_send *e;
	struct dns_seen_val *q;
	__u16 ports[2];
	__u32 slot;
	__u8 id[2];

	if (stage == STAGE_ATTACH)
		return 0;
	sk = skb->sk;
	if (!sk || (sk->sk_protocol != IPPROTO_UDP && sk->sk_protocol != IPPROTO_UDPLITE))
		return 0;
	head = skb->head;
	if (bpf_probe_read_kernel(ports, sizeof(ports), head + skb->transport_header))
		return 0;
	k.port = __builtin_bswap16(ports[1]);
	if (!k.port)
		return 0;
	k.tgid = bpf_get_current_pid_tgid() >> 32;
	k.family = v6 ? AF_INET6 : AF_INET;
	/* daddr: at 16 in an IPv4 header, at 24 in an IPv6 one. */
	if (bpf_probe_read_kernel(k.addr, v6 ? 16 : 4, head + skb->network_header + (v6 ? 24 : 16)))
		return 0;
	if (k.port != DNS_PORT) {
		if (udp_seen_lately(&k))
			return 0;
		sync_task();
		if (stage == STAGE_LOGIC)
			return 0;
		/* No payload: the record is its fixed part, written in place. */
		wake = wake_flags();
		e = bpf_ringbuf_reserve(&events, __builtin_offsetof(struct ev_udp_send, payload), 0);
		if (!e) {
			count_drop();
			return 0;
		}
		fill_hdr(&e->hdr, EV_UDP_SEND, __builtin_offsetof(struct ev_udp_send, payload));
		fill_udp(e, &k, 0);
		bpf_ringbuf_submit(e, wake);
		return 0;
	}
	slot = v6;
	e = bpf_map_lookup_elem(&udp_buf, &slot);
	q = bpf_map_lookup_elem(&dns_buf, &slot);
	if (!e || !q)
		return 0;
	/* The query is what follows the UDP header in the linear part. Data the
	 * kernel keeps in pages (spliced) is not read: the send has no name. */
	start = (__u64)skb->transport_header + UDP_HLEN;
	end = (__u64)(skb->data - head) + skb->len - skb->data_len;
	if (end > start)
		n = end - start;
	if (n > DNS_LEN)
		n = DNS_LEN;
	__builtin_memset(q->query, 0, sizeof(q->query));
	/* The mask changes nothing but bounds n for the verifier. */
	if (n && bpf_probe_read_kernel(q->query, n & 511, head + start))
		n = 0;
	q->len = n;
	/* The id differs on every query, asked again or not. */
	id[0] = q->query[0];
	id[1] = q->query[1];
	q->query[0] = 0;
	q->query[1] = 0;
	k.query = query_hash(q->query, n);
	if (dns_seen_lately(&k, q))
		return 0;
	sync_task();
	fill_hdr(&e->hdr, EV_UDP_SEND, 0);
	fill_udp(e, &k, n);
	__builtin_memcpy(e->payload, q->query, sizeof(e->payload));
	e->payload[0] = id[0];
	e->payload[1] = id[1];
	output(e, __builtin_offsetof(struct ev_udp_send, payload) + n);
	return 0;
}

/* int ip_send_skb(struct net *net, struct sk_buff *skb) and
 * int ip6_send_skb(struct sk_buff *skb): every UDP datagram, corked or not,
 * from a connected socket or not, goes out through one of them. */
SEC("fentry/ip_send_skb")
int on_udp_send(__u64 *ctx)
{
	return udp_datagram((void *)ctx[1], 0);
}

SEC("fentry/ip6_send_skb")
int on_udp6_send(__u64 *ctx)
{
	return udp_datagram((void *)ctx[0], 1);
}
