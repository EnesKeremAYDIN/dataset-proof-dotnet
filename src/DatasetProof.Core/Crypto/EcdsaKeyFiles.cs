using System.Security.Cryptography;

namespace DatasetProof.Core.Crypto;

public static class EcdsaKeyFiles
{
    private static readonly PbeParameters PrivateKeyEncryption = new(
        PbeEncryptionAlgorithm.Aes256Cbc,
        HashAlgorithmName.SHA256,
        iterationCount: 600_000);

    public static (string EncryptedPrivateKeyPem, string PublicKeyPem) Generate(string password)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(password);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (
            key.ExportEncryptedPkcs8PrivateKeyPem(password, PrivateKeyEncryption),
            key.ExportSubjectPublicKeyInfoPem());
    }

    public static ECDsa ImportEncryptedPrivateKey(string path, string password)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentException.ThrowIfNullOrWhiteSpace(password);
        var key = ECDsa.Create();
        try
        {
            key.ImportFromEncryptedPem(File.ReadAllText(path), password);
            if (!IsP256(key))
            {
                throw new CryptographicException("The private key is not a P-256 key.");
            }

            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    public static ECDsa ImportPublicKey(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var key = ECDsa.Create();
        try
        {
            key.ImportFromPem(File.ReadAllText(path));
            if (!IsP256(key))
            {
                throw new CryptographicException("The public key is not a P-256 key.");
            }

            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    private static bool IsP256(ECDsa key)
    {
        var curve = key.ExportParameters(includePrivateParameters: false).Curve;
        return key.KeySize == 256 && curve.Oid.Value == "1.2.840.10045.3.1.7";
    }
}
