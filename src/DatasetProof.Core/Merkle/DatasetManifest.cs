namespace DatasetProof.Core.Merkle;

/// <summary>Public commitment to one ordered JSONL snapshot.</summary>
public sealed record DatasetManifest
{
    public int FormatVersion { get; init; } = 1;
    public string HashAlgorithm { get; init; } = MerkleHash.AlgorithmId;
    public int LeafCount { get; init; }
    public string RootHash { get; init; } = string.Empty;
}
