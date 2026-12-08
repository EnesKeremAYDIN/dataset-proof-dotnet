using System.Text.Json;
using System.Text;
using DatasetProof.Core.Dataset;

namespace DatasetProof.Core.Merkle;

public static class QueryProofService
{
    public static QueryProof? Create(IReadOnlyList<byte[]> records, RecordQuery query)
    {
        ArgumentNullException.ThrowIfNull(records);
        ArgumentNullException.ThrowIfNull(query);
        query.Validate();

        var tree = new MerkleTree(records);
        for (var index = 0; index < records.Count; index++)
        {
            if (RecordQueryMatcher.Matches(records[index], query))
            {
                return new QueryProof
                {
                    QueryField = query.Field,
                    QueryValue = query.ExpectedValue,
                    MatchingRecord = new UTF8Encoding(false, true).GetString(records[index]),
                    InclusionProof = tree.CreateProof(index)
                };
            }
        }

        return null;
    }

    public static bool Verify(QueryProof proof, DatasetManifest manifest, RecordQuery expectedQuery)
    {
        ArgumentNullException.ThrowIfNull(proof);
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(expectedQuery);
        expectedQuery.Validate();

        if (proof.FormatVersion != 1 ||
            proof.HashAlgorithm != MerkleHash.AlgorithmId ||
            proof.InclusionProof is null ||
            manifest.FormatVersion != 1 ||
            manifest.HashAlgorithm != MerkleHash.AlgorithmId ||
            manifest.LeafCount <= 0 ||
            proof.InclusionProof.TreeSize != manifest.LeafCount ||
            !string.Equals(proof.QueryField, expectedQuery.Field, StringComparison.Ordinal) ||
            !string.Equals(proof.QueryValue, expectedQuery.ExpectedValue, StringComparison.Ordinal))
        {
            return false;
        }

        byte[] record;
        try
        {
            record = new UTF8Encoding(false, true).GetBytes(proof.MatchingRecord);
            if (!RecordQueryMatcher.Matches(record, expectedQuery))
            {
                return false;
            }
        }
        catch (Exception exception) when (exception is ArgumentException or JsonException or InvalidDataException)
        {
            return false;
        }

        return ProofVerifier.Verify(record, proof.InclusionProof, manifest.RootHash);
    }
}
