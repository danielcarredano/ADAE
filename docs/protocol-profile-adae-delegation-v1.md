<!-- coderabbit-ai-generated:v1 -->

# Delegation profile: adae-delegation/1

The envelope contains exactly a payload and a signature. Sign RFC 8785 canonical JSON bytes of the payload with Ed25519; encode the signature in unpadded canonical base64url. The delegation digest is lowercase hex SHA-256 of the canonical **whole envelope**. Consult [the wire schema](../schemas/delegation-envelope-v1.schema.json) for field names and types.

Start at hop zero with null parent digest. Require a root issuer approved for the tenant and a public signing key from that issuer's trusted registry. For each subsequent hop require the same root ID, the previous envelope digest, the previous delegatee as issuer and the exact signing key delegated by the previous hop. Reject duplicate delegation IDs, repeated principals and cycles. The reference verifier accepts up to 16 hops by default.

At every hop require the requested action, resource and audience to be present (exact string equality), the zero-based hop number to be within max_hops, and not_before <= current Unix seconds < expires_at. Children may only narrow the sets and validity interval, must retain currency, and cannot raise any hop, call or spend ceiling. Implementations must reject noncanonical encodings and private key material. JSON Schema checks wire shape only.

Static verification grants no execution authority. Verify live peer identity, accepted terms and current revocations, and reserve every ancestor's budget atomically before issuing a receipt. Use [portable conformance vectors](../conformance/README.md) to compare decisions.
