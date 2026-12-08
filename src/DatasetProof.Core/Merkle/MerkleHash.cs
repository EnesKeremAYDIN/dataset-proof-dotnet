using System.Security.Cryptography;

namespace DatasetProof.Core.Merkle;

/// <summary>RFC 9162 SHA-256 hashing rules for Merkle tree leaves and nodes.</summary>
public static class MerkleHash
{
    public const string AlgorithmId = "sha256-rfc9162-v1";
    public const int HashLength = 32;

    public static byte[] LeafHash(ReadOnlySpan<byte> data)
    {
        var input = new byte[data.Length + 1];
        input[0] = 0x00;
        data.CopyTo(input.AsSpan(1));
        return SHA256.HashData(input);
    }

    public static byte[] NodeHash(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        if (left.Length != HashLength || right.Length != HashLength)
        {
            throw new ArgumentException("Merkle child hashes must each be 32 bytes.");
        }

        Span<byte> input = stackalloc byte[1 + HashLength + HashLength];
        input[0] = 0x01;
        left.CopyTo(input[1..(1 + HashLength)]);
        right.CopyTo(input[(1 + HashLength)..]);
        return SHA256.HashData(input);
    }

    public static byte[] EmptyTreeHash() => SHA256.HashData(ReadOnlySpan<byte>.Empty);

    public static string ToHex(ReadOnlySpan<byte> hash) => Convert.ToHexString(hash).ToLowerInvariant();

    public static byte[] ParseHexHash(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length != HashLength * 2)
        {
            throw new FormatException("A SHA-256 root hash must contain exactly 64 hexadecimal characters.");
        }

        try
        {
            return Convert.FromHexString(value);
        }
        catch (FormatException exception)
        {
            throw new FormatException("The root hash is not valid hexadecimal.", exception);
        }
    }
}
