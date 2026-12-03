<!-- coderabbit-ai-generated:v1 -->

# Authenticated peer and delegated principal

The host resolves the immediate peer SPIFFE ID and connection ID from the live authenticated mTLS session. Supply a JWT-SVID verified against the correct authenticated trust bundle and service audience. Never take peer identity from a tool argument or an unverified forwarding header. The host must preserve request isolation even during concurrent MCP sessions.

Verify the signed application chain and derive its terminal delegatee. Require the verified SVID subject to equal the live peer, an unexpired SVID with the expected audience, and an explicit grant for the exact peer and delegatee under tenant relay policy. Bind the log of this decision to the action, resource, application audience, policy ID/version and connection ID. The binding digest is lowercase SHA-256 of the RFC 8785 JSON binding fields **excluding binding_digest**. A digest is evidence of recorded inputs; only the TLS endpoint can attest that a live session existed.

The production runtime requires a HostAttestation provider. Its peer method returns request-scoped Peer material including registry dependency digests. Its acceptance method returns HopAcceptance with signed records and independently loaded tenant policy for each hop. Execution may use a new connection for the same authenticated peer and subject. The database compares the peer against the receipt and rechecks revocations under the tenant lock. See [wire schema](../schemas/cross-layer-binding-v1.schema.json).
