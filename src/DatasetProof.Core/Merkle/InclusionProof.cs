namespace DatasetProof.Core.Merkle;

/// <summary>A versioned, portable inclusion proof for one ordered dataset record.</summary>
public sealed record InclusionProof
{
    public int FormatVersion { get; init; } = 1;
    public string HashAlgorithm { get; init; } = MerkleHash.AlgorithmId;
    public int TreeSize { get; init; }
    public int LeafIndex { get; init; }
    public List<string> AuditPath { get; init; } = [];
}
