//! What a fetch only passes on: names, limits and counts that the proxy knows of a request, its
//! frontend and its backend. They come through one method, [`Ctx::fact`](crate::ctx::Ctx::fact),
//! so that a new one needs no change in the contexts that wrap another.

/// A fact, by the fetches that give it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fact {
    /// `fe_name`
    FrontendName,
    /// `fc_pp_tlv(<type>)`: a field of the PROXY header that came first.
    Announced(u8),
    /// `fc_err`, `fc_err_name`, `fc_err_str`: why the client got to no request, as a
    /// [`ConnError`](crate::conn_error::ConnError) says it.
    ClientError,
    ClientErrorName,
    ClientErrorText,
    /// `fe_id`: the number that `show stat` has for it.
    FrontendId,
    /// `be_name`; the frontend's before a backend is chosen.
    BackendName,
    /// `be_id`
    BackendId,
    /// `be_connect_timeout`, `cur_connect_timeout`, ... in milliseconds.
    Timeout(Stage, Of),
    /// `be_max_retries`, `cur_max_retries`
    MaxRetries(Of),
    /// `prio_class`, `prio_offset`: of the request in the queue of its servers.
    PriorityClass,
    PriorityOffset,
    /// `http_first_req`
    FirstRequest,
    /// `fs.id`: the number of the stream of an HTTP/2 client, or how many requests an HTTP/1
    /// client has sent on its connection.
    ClientStream,
    /// `bs.id`: the number of the stream on the connection to the server, or how many requests an
    /// HTTP/1 connection has carried with this one.
    ServerStream,
    /// `fs.aborted`, `bs.aborted`: whether the peer has broken off the stream of the request.
    Aborted(Peer),
    /// `fs.rst_code`, `bs.rst_code`: the code that it gave with it.
    ResetCode(Peer),
    /// `srv_name`: of the server that was asked last.
    ServerName,
    /// `so_id`: the number of the listener the connection came in on.
    ListenerId,
    /// `so_name`: the `name` of that listener, when it has one.
    ListenerName,
    /// The client speaks to a proxy (an address as the target), and the site has `proxy_headers`:
    /// its credentials are those of `Proxy-Authorization`.
    AsProxy,
    /// `txn.status`: as in the log.
    Status,
    /// `server_status`: what the server said, whatever the rules made of it.
    ServerStatus,
    /// `when(error)`: whether the exchange went wrong, as the log level sees it. Only known once
    /// the request is over.
    Anomaly,
    /// `when(forwarded)`: whether a backend server answered. Only known once the exchange is
    /// over, as the log sees it.
    Forwarded,
    /// `res.ver`: `1.1`.
    ServerVersion,
    /// `txn.conn_retries`
    Retries,
    /// `txn.redispatched`
    Redispatched,
    /// `txn.sess_term_state`
    End,
    /// `bc_be_queue`: how many waited for any server of the backend.
    QueuedForBackend,
    /// `bc_srv_queue`: how many waited for that server.
    QueuedForServer,
    /// `req.bytes_in`
    FromClient,
    /// `req.bytes_out`
    ToServer,
    /// `res.bytes_in`
    FromServer,
    /// `res.bytes_out`
    ToClient,
    /// `res.cache_hit`
    CacheHit,
    /// `res.cache_name`
    CacheName,
    /// `res.cache_status`: what the cache has done for the request (`$upstream_cache_status` of nginx). Nothing without a
    /// cache.
    CacheStatus,
    /// `res.comp_algo`; without one the response is not compressed (`res.comp`).
    Compression,
    /// `last_rule_file`
    LastRuleFile,
    /// `last_rule_line`
    LastRuleLine,
    /// `last_entity`: `file:line` of that rule. No filter of UniProxy interrupts a request.
    LastEntity,
    /// `waiting_entity`: the rule whose wait had not ended when the request failed (`file:line`).
    WaitingEntity,
    /// `ssl_fc_has_early`, `ssl_fc_early_rcvd`: there only when the client has sent early data; whether its
    /// handshake is still not over.
    EarlyData,
    /// `ssl_fc_client_random`, `ssl_fc_session_key`, `ssl_fc_*_secret`: the keys of the session with the client, only if
    /// the operator has them kept (`tls.keylog`).
    ClientKey(TlsKey),
    /// The same of the session with the server (`ssl_bc_*`).
    ServerKey(TlsKey),
    /// `ssl_fc_*` hello fetches: the ClientHello as the client sent it (bytes, borrowed).
    ClientHello,
    /// `ssl_c_chain_der`: the client's certificate and those above it that were sent and verified, DER, leaf first.
    ClientChain,
    /// `ssl_c_r_dn`: the name of the root CA that they were verified up to, DER.
    ClientRoot,
    /// `ssl_fc_crtname`: the configured name of the certificate shown.
    CrtName,
    /// `ssl_s_*`: the chain the backend server presented, DER, leaf first.
    BackendChain,
    /// `ssl_bc_sni`: the SNI sent to the backend server.
    BackendSni,
    /// `fc_rtt` and its kin: what the system knows of the way to the client.
    ClientPath(Path),
    /// `bc_rtt`, `bc_rttvar`: of the way to the server.
    ServerPath(Path),
    /// `fc_saved_syn`: the headers of the first packet of the client. They are given once.
    ClientSyn,
    /// `fc_glitches`: how often the client has gone against the protocol on its connection.
    ClientGlitches,
    /// `fc_nb_streams`: the requests on the connection of the client at the moment.
    ClientStreams,
    /// `bc_glitches`: the same for the connection to the server.
    ServerGlitches,
    /// `bc_nb_streams`
    ServerStreams,
    /// `cpu_calls`, `lat_ns_tot` and their kin: what the work on the request has cost.
    Cost(Cost),
}

/// One side of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Peer {
    Client,
    Server,
}

/// What the system knows of the way to a peer. The times are in microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Path {
    Rtt,
    RttVar,
    Unacked,
    Sacked,
    Lost,
    Retrans,
    Fackets,
    Reordering,
}

/// The cost of the task that works on a request. The times are in nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cost {
    /// How often it ran.
    Calls,
    Ran,
    RanPerCall,
    /// How long it was ready to run and others were at work.
    Waited,
    WaitedPerCall,
}

/// What a timeout is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage {
    Connect,
    Queue,
    Server,
    Tarpit,
    Tunnel,
    Client,
}

/// Whose value of a limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Of {
    /// That of the configuration of the frontend.
    Frontend,
    /// That of the configuration of the backend.
    Backend,
    /// The one that applies to this request, as the rules have changed it.
    Request,
}

/// What a key log has of a TLS session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlsKey {
    /// The random bytes of the client, by which a session is found.
    Random,
    /// The master secret (TLS 1.2).
    Master,
    ClientEarlyTraffic,
    ClientHandshakeTraffic,
    ServerHandshakeTraffic,
    ClientTraffic0,
    ServerTraffic0,
    Exporter,
}
