//! What a session reports to the host: its `Role`, why it closed (`CloseReason`), and the `Event`s
//! that `feed` and `on_tick` return.

/// Which side opened the TCP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// We connected out and send the hello first.
    Connect,
    /// The peer connected to us and sends the hello first.
    Accept,
}

/// What a session has moved: frames and updates sent, updates and heartbeats received.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Frames handed to the host by `poll_output`.
    pub frames_out: u64,
    /// Table updates sent (not the definitions and acknowledgements).
    pub updates_out: u64,
    /// Table updates received and applied.
    pub updates_in: u64,
    /// Heartbeats received.
    pub heartbeats_in: u64,
}

/// The state of one table of a session, as `show peers` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableCursor {
    /// The table's name.
    pub name: String,
    /// The last update the peer acknowledged.
    pub acked: u32,
    /// The last update that was sent.
    pub pushed: u32,
    /// The last local update of the table.
    pub local_update: u32,
}

/// Why a session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseReason {
    /// We refused the handshake with this status (the status line was sent).
    RefusedHandshake(u16),
    /// We refused the handshake because the peer that it names is not a member of the section.
    /// `claimed` is the name as the peer wrote it (it may contain anything).
    UnknownPeer {
        /// The name as the peer wrote it (it may contain anything).
        claimed: String,
    },
    /// We refused the handshake because the peer's certificate does not name it: the name in the
    /// handshake is not among `names`, the names of the certificate.
    UncertifiedPeer {
        /// The name in the handshake.
        claimed: String,
        /// The names of the certificate.
        names: Vec<String>,
    },
    /// The peer that the handshake names has a session which this connection may not replace (see
    /// [`super::Session::set_kept_peers`]). Nothing was answered.
    KeptPeer {
        /// The name in the handshake.
        claimed: String,
    },
    /// The peer answered our hello with this status.
    RejectedHandshake(u16),
    /// The peer sent something we could not accept. A protocol error was sent back.
    ProtocolError,
    /// The peer sent a message over the size limit. A size-limit error was sent back.
    SizeLimit,
    /// The peer sent a protocol error message.
    PeerProtocolError,
    /// The peer sent a size-limit error message.
    PeerSizeLimit,
    /// No handshake or no traffic within the timeout.
    Timeout,
    /// The host called [`Session::close`].
    Shutdown,
}

/// Something the host should know about, returned from `feed` and `on_tick`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Handshake completed in both directions.
    Established,
    /// The peer defined a table. `table` is the peer's id for it. `matched` is false when no
    /// local table has the same name, key type and key length. Its updates are then skipped.
    TableDefined {
        /// The peer's table id.
        table: u32,
        /// Table name (lossy UTF-8).
        name: String,
        /// Whether a local table matches.
        matched: bool,
    },
    /// A peer update was applied to a local table.
    EntryUpdated {
        /// Local table id (1-based, in the order of [`Session::add_table`]).
        table: u32,
        /// The entry key.
        key: Vec<u8>,
        /// The update id from the peer.
        update_id: u32,
    },
    /// The peer acknowledged our updates up to `update_id` for a local table.
    Acked {
        /// Local table id.
        table: u32,
        /// Acknowledged update id.
        update_id: u32,
    },
    /// The peer asked us for a full resync. We are sending it.
    ResyncRequested,
    /// The peer finished a resync with us. `partial` means the peer does not consider itself
    /// up to date.
    ResyncFinished {
        /// Whether the sender is not up to date.
        partial: bool,
    },
    /// The peer sent a heartbeat.
    Heartbeat,
    /// The session ended.
    Closed(CloseReason),
}
