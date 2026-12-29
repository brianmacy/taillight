//! What a node's DNS service says of its way out to the internet: the caller asks it, as Taillight does through the
//! PeerAPI, and hands the answer in with [`crate::Failover::way_out`].

/// How a node's DNS service answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// With the root's name servers: it reaches the internet.
    Answered,
    /// A forwarding failure: its DNS service runs, but its resolvers don't answer. Go's PeerAPI says HTTP 500 when they
    /// fail or its own 5 s limit is up; SERVFAIL comes from a resolver behind it.
    Failed,
    /// Nothing that says anything of its way out, so it never counts against the node: no PeerAPI, no DNS service on it
    /// (the fork's own today, older versions), no permission (403: the tailnet's rules don't let this Mac ask), Go's 500
    /// on a system it can't ask the resolvers of, nothing came back in time (the check could not be made), or another
    /// DNS answer: REFUSED (a name the node's rules don't allow, as on an app connector), NOTIMP or NOERROR without
    /// records (some home routers' resolvers, for NS queries).
    Nothing,
}
