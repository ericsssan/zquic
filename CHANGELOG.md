# Changelog

## Unreleased

- Certificate verification is stricter: certificates with unprocessed critical extensions, and issuers and trust anchors with name constraints, are now rejected; malformed or non-CA issuers are rejected; extendedKeyUsage and pathLenConstraint are enforced along the chain.
