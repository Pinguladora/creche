# 0022. UDP egress at send, DNS names read on the host

- Status: Proposed
- Date: 2026-11-29

## Context

The observer reports TCP connects ([0001](0001-observe-inside-the-guest.md)),
but an agent can reach the network without one: DNS queries, QUIC and any other
UDP. DNS is also a classic way out for data, encoded in the names asked. A
destination address says little on its own: the name an agent looked up says
what it meant to reach.

UDP has no connection to report once. A socket can send to a new destination on
every datagram, and a busy one sends thousands a second. The bytes of a query
come from the guest, so whatever reads them reads input a hostile process
chose.

## Decision

The observer reports UDP datagrams from the guest kernel as it hands each one to
IP, built and on its way out: the process, the destination address and the
port, whatever the socket's state (connected or not, corked, an IPv6 socket
sending to IPv4). One record goes out per process and destination per dedup
window, so a busy socket costs a record per window, not per datagram.

For datagrams to port 53, the record also carries their first bytes, enough
for one question. They are read from the built datagram, not from the
process's memory when it asks to send: another thread could change that memory
between the read and the kernel's copy, and the trail would name a query never
sent. The observer only copies the bytes. The sink reads the question's name
and type, checks them strictly, and reports the name with the send. Bytes that
are not a plain query keep the send in the trail without a name. The name is a
claim of the process that sent it: what it asked, not what it got.

A query is reported once per process, destination and question per dedup
window, so each new name shows up. Queries are told apart by their bytes, not
only by a hash: the process chooses the bytes, and could choose two names with
one hash to hide the second.

## Alternatives

- Parse DNS in the BPF program: label walks in bounded loops, harder to verify
  and to test, for no gain. Guest bytes are input either way, and the host can
  parse them in Rust and fuzz the parser.
- Hook the send call: it also sees sends that fail, but reads the query from the
  process's memory, open to the race above. Reading after the kernel's copy
  from there costs two more hooks on every send.
- Only sends that name a destination: cheaper, but a connected UDP socket, as a
  resolver or QUIC client uses, would go unseen after its connect.
- Packet capture on the host: sees every datagram but not which guest process
  sent it ([0001](0001-observe-inside-the-guest.md)).
- Answers as well as questions: would map addresses back to names, but needs a
  receive hook and parsing of guest-supplied answers. Left for later.

## Consequences

- A send the kernel refuses before building a datagram (no route, a pending
  error) is not reported: nothing left the guest.
- DNS over TCP, TLS or HTTPS is not named. Its TCP connect to the resolver still
  shows.
- A query whose bytes the kernel keeps outside the datagram's head (spliced
  pages) shows as a send to port 53 without a name.
- A record says that a process sent to a destination within the window, not how
  much it sent.
- The destination is the datagram's IP destination. When the sender adds a
  routing header or a source route, that is the first hop, where the datagram
  goes, not the endpoint the header names.
- Each UDP datagram pays a hook and a dedup lookup in the guest: about 20 to 60
  ns on one to a destination already reported in the window, and up to 100 ns
  on a DNS question asked again. One that is reported costs about 180 ns, 300 ns
  with a DNS name. A burst of new names faster than the observer drains drops
  records, counted as lost like any other.
- A process can send names it never resolves, or resolve through its own code.
  The trail records what was sent, which is what a reviewer needs.
- Records are a new kind, so a sink that does not know it skips it by length
  ([0004](0004-records-are-the-wire-format.md)).
