# DatasetProof format specification

Version 1 defines dataset manifests, ECDSA manifest signatures, query proofs, and the cryptographic checks performed by the CLI. The Merkle tree and inclusion path follow [RFC 9162, Section 2.1](https://www.rfc-editor.org/rfc/rfc9162.html); this project is not a Certificate Transparency log implementation.

## Dataset input

- The dataset is a UTF-8 JSON Lines file: one valid JSON value per line.
- A UTF-8 BOM, blank lines, invalid UTF-8, and invalid JSON records are rejected.
- A record is the exact UTF-8 byte sequence of its line, excluding LF or CRLF. The two line endings therefore produce the same leaf bytes.
- JSON whitespace, property order, Unicode representation, and record order are significant.
- Duplicate records are allowed and remain separate leaves at their zero-based positions.
- An empty dataset has the RFC 9162 empty-tree hash, but cannot produce an inclusion or query proof.

## Merkle tree

The algorithm identifier is `sha256-rfc9162-v1`.

- Leaf: `SHA-256(0x00 || recordBytes)`
- Parent: `SHA-256(0x01 || leftHash || rightHash)`
- Empty tree: `SHA-256(empty byte string)`
- Hashes are 32 raw bytes; child order is significant.
- For more than one leaf, split at the largest power of two strictly less than the leaf count. This fixes the tree shape for any count, including non-powers of two.

## Manifest JSON

`build` writes these fields:

- `formatVersion`: integer, currently `1`
- `hashAlgorithm`: `sha256-rfc9162-v1`
- `leafCount`: non-negative number of records
- `rootHash`: 64-character lowercase hexadecimal root hash

## Manifest signature JSON

`sign` writes these fields:

- `formatVersion`: integer, currently `1`
- `signatureAlgorithm`: `ecdsa-p256-sha256-der-v1`
- `publicKeyFingerprint`: lowercase hex SHA-256 of the DER SubjectPublicKeyInfo encoding of the public key
- `signature`: Base64-encoded ASN.1 DER ECDSA signature

The signature is over the following byte sequence:

1. ASCII bytes `DatasetProof.Manifest.Signature.v1` followed by a zero byte.
2. `formatVersion` as a signed 32-bit big-endian integer.
3. UTF-8 byte length of `hashAlgorithm` as a signed 32-bit big-endian integer.
4. UTF-8 bytes of `hashAlgorithm`.
5. `leafCount` as a signed 64-bit big-endian integer.
6. The 32 raw bytes decoded from `rootHash`.

The signature authenticates the manifest only if the verifier already trusts the public key used for verification. A fingerprint identifies the supplied key; it does not independently establish its owner's identity.

## Query proof JSON

`prove-match` writes:

- `formatVersion`: integer, currently `1`
- `hashAlgorithm`: `sha256-rfc9162-v1`
- `queryField`: exact top-level JSON property name
- `queryValue`: exact expected JSON string value
- `matchingRecord`: the exact record text disclosed to the verifier
- `inclusionProof`: an RFC 9162-style inclusion proof containing `treeSize`, zero-based `leafIndex`, and Base64-encoded 32-byte sibling hashes in `auditPath`

The query is a single top-level property equality check. Property and value comparisons are ordinal and case-sensitive. The property must occur exactly once and have a JSON string value. If multiple records match, the first in dataset order is returned.

## Verification

`verify-match` first validates the manifest signature against the supplied P-256 public key, including the public-key fingerprint. It then confirms that the query in the proof equals the query requested by the verifier, that the disclosed record satisfies that query, that `treeSize` equals the signed manifest `leafCount`, and that the inclusion path reconstructs the signed root hash.

A successful result proves a positive statement: at least one record satisfying the specified query is in the signed snapshot. A failed local search does not create a proof of absence. No range proof, set proof, or zero-knowledge proof is implemented.

## Security and scope limits

The proof discloses one matching record and its position. Other records are not included. Data is not encrypted. A valid proof does not establish that the record is true, that the dataset is complete or safe, that collection was lawful, that a model was trained on it, or when the commitment was created. See [SECURITY.md](SECURITY.md).
