# Changelog

## Unreleased

- Certificate verification is stricter: certificates with unprocessed critical extensions, and issuers and trust anchors with name constraints, are now rejected; malformed or non-CA issuers are rejected; extendedKeyUsage and pathLenConstraint are enforced along the chain.
- Because name constraints are not processed yet, servers whose chain ends at a name-constrained root in a PEM or system trust store (for example HARICA RootCA 2011 in `/etc/ssl/cert.pem`) now fail verification.
- The critical flag of an extension must be a DER BOOLEAN (tag 0x01, minimal one-octet length, 0x00 or 0xFF); anything else fails closed. Trust anchors loaded from a PEM file or the system store get the same structural check, and an anchor's pathLenConstraint applies even when its cA flag is an explicit FALSE.
- Roots in a PEM file or the system store that fail the structural check (for example a critical flag that is not a DER BOOLEAN), not only name-constrained ones, are now rejected: they are dropped when the store is loaded, so chains ending at them fail with UnknownCa. A well-formed root in a PEM file is no longer hidden by a malformed one with the same subject.
- Client: Version Negotiation is discarded after a Retry or a server Initial (RFC 9000 §6.2); an Initial CONNECTION_CLOSE datagram is padded to 1200 bytes; server certificate flights up to 32 KiB are buffered, so an oversized leaf fails with BadCertificate.
