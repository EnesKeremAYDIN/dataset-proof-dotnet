using System.Security.Cryptography;
using DatasetProof.Core.Crypto;
using DatasetProof.Core.Merkle;
using Xunit;

namespace DatasetProof.Tests;

public sealed class ManifestSignerTests
{
    [Fact]
    public void SignatureAuthenticatesManifestWithMatchingP256PublicKey()
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var verifier = ECDsa.Create();
        verifier.ImportSubjectPublicKeyInfo(signer.ExportSubjectPublicKeyInfo(), out _);
        var manifest = CreateManifest();

        var signature = ManifestSigner.Sign(manifest, signer);

        Assert.True(ManifestSigner.Verify(manifest, signature, verifier));
    }

    [Fact]
    public void SignatureRejectsModifiedManifestAndDifferentPublicKey()
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest();
        var signature = ManifestSigner.Sign(manifest, signer);

        Assert.False(ManifestSigner.Verify(manifest with { LeafCount = manifest.LeafCount + 1 }, signature, signer));
        Assert.False(ManifestSigner.Verify(manifest, signature, wrongKey));
    }

    [Fact]
    public void SignatureRejectsTamperedSignatureAndKeyFingerprint()
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var manifest = CreateManifest();
        var signature = ManifestSigner.Sign(manifest, signer);

        Assert.False(ManifestSigner.Verify(manifest, signature with { Signature = "not base64" }, signer));
        Assert.False(ManifestSigner.Verify(manifest, signature with { PublicKeyFingerprint = new string('0', 64) }, signer));
    }

    [Fact]
    public void EncryptedPemKeyPairCanSignAndRejectsWrongPassword()
    {
        const string password = "correct horse battery staple";
        var (privatePem, publicPem) = EcdsaKeyFiles.Generate(password);
        var privatePath = WriteTemporary(privatePem);
        var publicPath = WriteTemporary(publicPem);
        try
        {
            using var privateKey = EcdsaKeyFiles.ImportEncryptedPrivateKey(privatePath, password);
            using var publicKey = EcdsaKeyFiles.ImportPublicKey(publicPath);
            var manifest = CreateManifest();
            var signature = ManifestSigner.Sign(manifest, privateKey);

            Assert.True(ManifestSigner.Verify(manifest, signature, publicKey));
            Assert.Throws<CryptographicException>(() => EcdsaKeyFiles.ImportEncryptedPrivateKey(privatePath, "wrong password"));
        }
        finally
        {
            File.Delete(privatePath);
            File.Delete(publicPath);
        }
    }

    private static DatasetManifest CreateManifest() => new()
    {
        LeafCount = 17,
        RootHash = "d98cb4c0b347fa81d2a8287297b72dfb32f3f9ed159e46f731b47ad6678518ad"
    };

    private static string WriteTemporary(string contents)
    {
        var path = Path.Combine(Path.GetTempPath(), $"dataset-proof-{Guid.NewGuid():N}.pem");
        File.WriteAllText(path, contents);
        return path;
    }
}
