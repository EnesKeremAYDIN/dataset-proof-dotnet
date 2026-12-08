# Contributing

Contributions are welcome. For changes to the Merkle algorithm, query semantics, signature construction, or serialized formats, update `SPEC.md` and include tests for valid and invalid inputs.

## Development

1. Install the .NET 10 SDK.
2. Restore and run the checks:

   ```sh
   dotnet restore DatasetProof.sln
   dotnet build DatasetProof.sln -c Release --no-restore
   dotnet test DatasetProof.sln -c Release --no-build
   ```

3. Keep the CLI focused on dataset commitments, signatures, and positive membership queries.
4. Do not add a cryptography dependency for SHA-256 or ECDSA; use the .NET platform API.
5. Document privacy and security limits, including whether a change discloses additional dataset information.
6. Describe behavior changes and any format compatibility impact in the pull request.

Please do not include real private, personal, or confidential datasets in examples or tests. Use synthetic records.
