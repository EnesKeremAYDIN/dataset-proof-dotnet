using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using DatasetProof.Core.Merkle;

namespace DatasetProof.Core.Crypto;

/// <summary>Signs dataset commitments so verifiers can authenticate the expected root.</summary>
public static class ManifestSigner
{
    public const string AlgorithmId = "ecdsa-p256-sha256-der-v1";
    private static readonly byte[] Domain = Encoding.ASCII.GetBytes("DatasetProof.Manifest.Signature.v1\0");

    public static ManifestSignature Sign(DatasetManifest manifest, ECDsa privateKey)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(privateKey);
        ValidateManifest(manifest);
        EnsureP256(privateKey);

        var publicKey = privateKey.ExportSubjectPublicKeyInfo();
        var signature = privateKey.SignData(
            CreateSigningPayload(manifest),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence);

        return new ManifestSignature
        {
            PublicKeyFingerprint = MerkleHash.ToHex(SHA256.HashData(publicKey)),
            Signature = Convert.ToBase64String(signature)
        };
    }

    public static bool Verify(DatasetManifest manifest, ManifestSignature signature, ECDsa publicKey)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(publicKey);

        if (signature.FormatVersion != 1 || signature.SignatureAlgorithm != AlgorithmId)
        {
            return false;
        }

        try
        {
            ValidateManifest(manifest);
            EnsureP256(publicKey);
            var publicKeyFingerprint = MerkleHash.ToHex(SHA256.HashData(publicKey.ExportSubjectPublicKeyInfo()));
            if (!string.Equals(signature.PublicKeyFingerprint, publicKeyFingerprint, StringComparison.Ordinal))
            {
                return false;
            }

            var signatureBytes = Convert.FromBase64String(signature.Signature);
            return publicKey.VerifyData(
                CreateSigningPayload(manifest),
                signatureBytes,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (Exception exception) when (exception is ArgumentException or FormatException or CryptographicException)
        {
            return false;
        }
    }

    public static byte[] CreateSigningPayload(DatasetManifest manifest)
    {
        ValidateManifest(manifest);
        var algorithm = Encoding.UTF8.GetBytes(manifest.HashAlgorithm);
        var root = MerkleHash.ParseHexHash(manifest.RootHash);
        var payload = new byte[Domain.Length + sizeof(int) + sizeof(int) + algorithm.Length + sizeof(long) + MerkleHash.HashLength];
        var offset = 0;

        Domain.CopyTo(payload, offset);
        offset += Domain.Length;
        BinaryPrimitives.WriteInt32BigEndian(payload.AsSpan(offset, sizeof(int)), manifest.FormatVersion);
        offset += sizeof(int);
        BinaryPrimitives.WriteInt32BigEndian(payload.AsSpan(offset, sizeof(int)), algorithm.Length);
        offset += sizeof(int);
        algorithm.CopyTo(payload, offset);
        offset += algorithm.Length;
        BinaryPrimitives.WriteInt64BigEndian(payload.AsSpan(offset, sizeof(long)), manifest.LeafCount);
        offset += sizeof(long);
        root.CopyTo(payload.AsSpan(offset));
        return payload;
    }

    private static void ValidateManifest(DatasetManifest manifest)
    {
        if (manifest.FormatVersion != 1 ||
            manifest.HashAlgorithm != MerkleHash.AlgorithmId ||
            manifest.LeafCount < 0)
        {
            throw new ArgumentException("Manifest has unsupported or invalid fields.", nameof(manifest));
        }

        _ = MerkleHash.ParseHexHash(manifest.RootHash);
    }

    private static void EnsureP256(ECDsa key)
    {
        var curve = key.ExportParameters(includePrivateParameters: false).Curve;
        if (key.KeySize != 256 || curve.Oid.Value != "1.2.840.10045.3.1.7")
        {
            throw new ArgumentException("Manifest signatures require a 256-bit ECDSA key.", nameof(key));
        }
    }
}
