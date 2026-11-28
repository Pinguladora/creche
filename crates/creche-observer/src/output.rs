//! Where records go: the host over vsock, or stdout.

use std::fs::File;
use std::io::{self, Stdout, Write};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd};

use nix::errno::Errno;
use nix::sys::socket::{
    AddressFamily, MsgFlags, SockFlag, SockType, VsockAddr, connect, recv, socket,
};

use creche_observer::queue::RecordQueue;

/// Most bytes kept from the host before they are taken: a policy's records
/// come in whole, so the rest waits in the socket.
const INBOX_LIMIT: usize = 1 << 20;

/// The host's context id on the vsock bus.
const VMADDR_CID_HOST: u32 = 2;

/// Destination of the record stream.
#[derive(Clone, Copy, Debug)]
pub enum Target {
    /// The host, on this vsock port.
    Vsock(u32),
    /// Standard output (for testing and capture).
    Stdout,
}

enum Conn {
    Vsock(File),
    Stdout(Stdout),
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Vsock(f) => f.write(buf),
            Self::Stdout(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Vsock(f) => f.flush(),
            Self::Stdout(s) => s.flush(),
        }
    }
}

/// A lazily (re)connected output. Every new connection starts with a hello record.
pub struct Output {
    target: Target,
    conn: Option<Conn>,
    /// Connections made so far, so a new one is told from the last even when
    /// it reuses its descriptor number.
    generation: u64,
}

impl Output {
    /// An output that connects on first use.
    #[must_use]
    pub const fn new(target: Target) -> Self {
        Self {
            target,
            conn: None,
            generation: 0,
        }
    }

    /// Connects if not connected. A new connection starts with the record
    /// `hello` builds. A failed attempt is retried on the next call.
    ///
    /// Returns `true` when this call reconnected: the host may have lost records
    /// sent on the previous connection, and it knows nothing of what was said on
    /// it.
    pub fn connect_if_needed<H: AsRef<[u8]>>(&mut self, hello: impl FnOnce() -> H) -> bool {
        if self.conn.is_some() {
            return false;
        }
        self.conn = self.connect(hello).ok();
        if self.conn.is_none() {
            return false;
        }
        let reconnected = self.generation > 0;
        self.generation = self.generation.saturating_add(1);
        reconnected
    }

    /// Which connection this is: a new one has a new generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Sends the queued records, when connected. A failed connection is
    /// dropped and the records stay queued.
    pub fn flush(&mut self, queue: &mut RecordQueue) {
        if let Some(conn) = &mut self.conn
            && queue.flush(conn).is_err()
        {
            self.conn = None;
        }
    }

    /// The connection's descriptor, to wait on for what the host sends.
    #[must_use]
    pub fn fd(&self) -> Option<BorrowedFd<'_>> {
        match &self.conn {
            Some(Conn::Vsock(f)) => Some(f.as_fd()),
            _ => None,
        }
    }

    /// Appends to `inbox` what the host sent, without waiting. A connection
    /// the host closed, or that failed, is dropped.
    pub fn receive(&mut self, inbox: &mut Vec<u8>) {
        let Some(Conn::Vsock(f)) = &self.conn else {
            return;
        };
        let fd = f.as_raw_fd();
        let mut chunk = [0; 16 * 1024];
        while inbox.len() < INBOX_LIMIT {
            match recv(fd, &mut chunk, MsgFlags::MSG_DONTWAIT) {
                Ok(0) => {
                    // The host closed the connection.
                    self.conn = None;
                    return;
                }
                Ok(n) => inbox.extend_from_slice(chunk.get(..n).unwrap_or_default()),
                Err(Errno::EINTR) => {}
                Err(Errno::EAGAIN) => return,
                Err(_) => {
                    self.conn = None;
                    return;
                }
            }
        }
    }

    /// Drops the connection, the host having sent what it should not.
    pub fn drop_connection(&mut self) {
        self.conn = None;
    }

    fn connect<H: AsRef<[u8]>>(&self, hello: impl FnOnce() -> H) -> io::Result<Conn> {
        let mut conn = match self.target {
            Target::Stdout => Conn::Stdout(io::stdout()),
            Target::Vsock(port) => {
                let fd = socket(
                    AddressFamily::Vsock,
                    SockType::Stream,
                    SockFlag::SOCK_CLOEXEC,
                    None,
                )?;
                connect(fd.as_raw_fd(), &VsockAddr::new(VMADDR_CID_HOST, port))?;
                Conn::Vsock(File::from(fd))
            }
        };
        conn.write_all(hello().as_ref())?;
        Ok(conn)
    }
}
