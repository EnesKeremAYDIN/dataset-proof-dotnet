# DatasetProof

[![CI](https://github.com/EnesKeremAYDIN/dataset-proof-dotnet/actions/workflows/ci.yml/badge.svg)](https://github.com/EnesKeremAYDIN/dataset-proof-dotnet/actions/workflows/ci.yml)

DatasetProof is a small .NET CLI for answering a narrow dataset-provenance question: **does a committed JSONL dataset contain a record whose field has this exact string value?** The dataset owner can prove a positive answer without sending the verifier the full dataset.

For example, the owner can prove `species=fox`. The verifier receives the matching record, its Merkle inclusion proof, the dataset manifest, the manifest signature, and a public key they already trust. The verifier checks that the publisher signed the dataset root and that the disclosed record both matches the query and belongs to that root.

## What it does

1. `build` reads a JSONL snapshot and creates a manifest containing its record count and SHA-256 Merkle root.
2. `keygen` creates an encrypted P-256 private key and a public key.
3. `sign` signs the manifest with ECDSA P-256 and SHA-256.
4. `prove-match` searches the owner's local dataset for the first record matching a top-level JSON string field, then writes that record and its Merkle inclusion proof.
5. `verify-match` checks the manifest signature against a trusted public key, then checks that the disclosed record matches the requested query and reconstructs the signed root.

Only the selected matching record is disclosed. The rest of the dataset is not sent to the verifier. This is **not encryption**: the dataset owner can read the data, and the verifier learns the matching record. Merkle proofs are not zero-knowledge proofs.

The Merkle construction follows [RFC 9162, Section 2.1](https://www.rfc-editor.org/rfc/rfc9162.html). DatasetProof implements the tree and inclusion proof construction, not the full Certificate Transparency protocol.

## Requirements

- .NET 10 SDK

## Quick start

Run these commands from the repository root. `keygen` and `sign` prompt for the private-key password without echoing it.

```powershell
dotnet run --project src/DatasetProof.Cli -- build samples/animals.jsonl --out manifest.json
dotnet run --project src/DatasetProof.Cli -- keygen --private-key owner-private.pem --public-key owner-public.pem
dotnet run --project src/DatasetProof.Cli -- sign --manifest manifest.json --private-key owner-private.pem --out manifest.sig.json
dotnet run --project src/DatasetProof.Cli -- prove-match samples/animals.jsonl --field species --equals fox --out proof.json
dotnet run --project src/DatasetProof.Cli -- verify-match --proof proof.json --manifest manifest.json --signature manifest.sig.json --public-key owner-public.pem --field species --equals fox
```

The final command prints `PROVEN` when every check succeeds. In a real exchange, the verifier must obtain `owner-public.pem` through a channel they trust. Sending a public key beside the files is not enough to establish who owns it. Keep `owner-private.pem` secret and backed up; losing it means future snapshots cannot be signed with that key.

The sample has 200 synthetic animal records and includes `fox`. For a value that is absent, `prove-match` reports `NO MATCH FOUND LOCALLY` and exits with code `1`. This is a local search result, **not a cryptographic proof that no matching record exists**.

## Query behavior

- Queries select one top-level JSON property whose value must be a string.
- Field names and values use exact, case-sensitive equality: `species=fox` does not match `species=Fox`.
- Nested fields, ranges, partial text, and multiple predicates are not supported.
- If several records match, the first record in dataset order is proved.
- The proof includes the matching record, so the verifier can independently inspect the disclosed value.

## What is authenticated

The ECDSA signature binds the manifest format version, Merkle algorithm identifier, record count, and root hash. The signature document also identifies the signing public key by its SHA-256 fingerprint. During verification, DatasetProof checks that fingerprint against the public key file supplied to the verifier.

The public key's identity still has to be trusted out of band (for example, pinned in a project release or received over an authenticated channel). A valid signature proves that the corresponding private key signed this snapshot; it does not prove that the dataset is truthful, complete, lawfully collected, or used to train a model. It also does not prove when the snapshot existed.

## Cryptographic construction

- Leaf hash: `SHA-256(0x00 || exactRecordBytes)`
- Parent hash: `SHA-256(0x01 || leftHash || rightHash)`
- Signature: ECDSA P-256 with SHA-256 over a versioned, domain-separated binary encoding of the manifest fields.
- Private key file: encrypted PKCS#8 PEM using AES-256-CBC and PBKDF2-HMAC-SHA256 (600,000 iterations), provided by .NET cryptography APIs.

Each JSONL line must be valid UTF-8 JSON. The line ending is excluded from the hash; JSON whitespace, property order, Unicode representation, and record order matter. See [SPEC.md](SPEC.md) for exact formats and [SECURITY.md](SECURITY.md) for limitations.

## Repository layout

```text
src/DatasetProof.Core/     JSONL query, Merkle tree/proofs, manifest signatures, key files
src/DatasetProof.Cli/      build, keygen, sign, prove-match, verify-match commands
tests/DatasetProof.Tests/  hashing, query, proof, signature, and key-file tests
samples/                   deterministic synthetic 200-record animal dataset
```

## Build and test

```powershell
dotnet restore DatasetProof.sln
dotnet build DatasetProof.sln -c Release --no-restore
dotnet test DatasetProof.sln -c Release --no-build
```

## License

MIT. See [LICENSE](LICENSE).
