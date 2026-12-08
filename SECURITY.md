# Security policy

DatasetProof is a small educational utility for signed dataset commitments and positive record membership proofs. It is not an audited cryptography library or a complete privacy, provenance, or dataset-authentication system.

## Reporting a vulnerability

Please report security issues privately to the repository owner through GitHub's private vulnerability reporting feature, if enabled. Avoid publishing exploit details before a fix is available.

## Security properties and limitations

- A verifier can establish that a disclosed record satisfying one top-level string equality query is in the dataset represented by the signed manifest.
- The verifier does not need the complete dataset. The matching record and its position are revealed; the other records are not.
- DatasetProof does not encrypt data and does not provide zero-knowledge proofs, range proofs, or proofs that no matching record exists.
- The ECDSA signature authenticates a snapshot only relative to a public key the verifier already trusts. The included fingerprint binds the signature file to the supplied key; it does not establish the key owner's identity.
- Signatures do not establish the truth, completeness, safety, lawful collection, or model-training use of the data. They do not provide a trusted timestamp.
- Protect and back up the encrypted private key. A password stored in `DATASETPROOF_PASSPHRASE` can be exposed through the environment or automation context; prefer the hidden interactive prompt for normal use.
- This project has not received an independent security audit. Do not rely on it for high-stakes or adversarial production datasets without review.

The implementation uses .NET `System.Security.Cryptography` for SHA-256 and ECDSA and follows the Merkle construction in [RFC 9162, Section 2.1](https://www.rfc-editor.org/rfc/rfc9162.html).
