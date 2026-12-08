namespace DatasetProof.Core.Crypto;

/// <summary>ECDSA signature metadata for a DatasetProof manifest.</summary>
public sealed record ManifestSignature
{
    public int FormatVersion { get; init; } = 1;
    public string SignatureAlgorithm { get; init; } = ManifestSigner.AlgorithmId;
    public string PublicKeyFingerprint { get; init; } = string.Empty;
    public string Signature { get; init; } = string.Empty;
}
