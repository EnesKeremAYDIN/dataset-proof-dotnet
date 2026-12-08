using DatasetProof.Core.Dataset;

namespace DatasetProof.Core.Merkle;

/// <summary>A disclosed matching record and its Merkle inclusion path.</summary>
public sealed record QueryProof
{
    public int FormatVersion { get; init; } = 1;
    public string HashAlgorithm { get; init; } = MerkleHash.AlgorithmId;
    public string QueryField { get; init; } = string.Empty;
    public string QueryValue { get; init; } = string.Empty;
    public string MatchingRecord { get; init; } = string.Empty;
    public InclusionProof InclusionProof { get; init; } = new();
}
