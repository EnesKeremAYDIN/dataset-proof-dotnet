using System.Security.Cryptography;

namespace DatasetProof.Core.Merkle;

/// <summary>Verifies a record and audit path against a separately trusted root hash.</summary>
public static class ProofVerifier
{
    public static bool Verify(ReadOnlySpan<byte> record, InclusionProof proof, string expectedRootHash)
    {
        ArgumentNullException.ThrowIfNull(proof);
        ArgumentNullException.ThrowIfNull(expectedRootHash);

        if (proof.FormatVersion != 1 ||
            proof.HashAlgorithm != MerkleHash.AlgorithmId ||
            proof.TreeSize <= 0 ||
            proof.LeafIndex < 0 ||
            proof.LeafIndex >= proof.TreeSize ||
            proof.AuditPath is null ||
            proof.AuditPath.Count > 64)
        {
            return false;
        }

        byte[] expectedRoot;
        try
        {
            expectedRoot = MerkleHash.ParseHexHash(expectedRootHash);
        }
        catch (FormatException)
        {
            return false;
        }

        var siblings = new List<byte[]>(proof.AuditPath.Count);
        foreach (var item in proof.AuditPath)
        {
            if (item is null)
            {
                return false;
            }

            byte[] hash;
            try
            {
                hash = Convert.FromBase64String(item);
            }
            catch (FormatException)
            {
                return false;
            }

            if (hash.Length != MerkleHash.HashLength)
            {
                return false;
            }

            siblings.Add(hash);
        }

        try
        {
            var pathIndex = 0;
            var computedRoot = Reconstruct(
                MerkleHash.LeafHash(record),
                siblings,
                proof.LeafIndex,
                proof.TreeSize,
                ref pathIndex);

            return pathIndex == siblings.Count && CryptographicOperations.FixedTimeEquals(computedRoot, expectedRoot);
        }
        catch (InvalidDataException)
        {
            return false;
        }
    }

    private static byte[] Reconstruct(
        byte[] currentHash,
        IReadOnlyList<byte[]> siblings,
        int leafIndex,
        int treeSize,
        ref int pathIndex)
    {
        if (treeSize == 1)
        {
            return currentHash;
        }

        var leftSize = MerkleTree.LargestPowerOfTwoLessThan(treeSize);
        if (leafIndex < leftSize)
        {
            var leftHash = Reconstruct(currentHash, siblings, leafIndex, leftSize, ref pathIndex);
            var rightHash = NextSibling(siblings, ref pathIndex);
            return MerkleHash.NodeHash(leftHash, rightHash);
        }

        var rightSubtreeHash = Reconstruct(currentHash, siblings, leafIndex - leftSize, treeSize - leftSize, ref pathIndex);
        var leftHashAtParent = NextSibling(siblings, ref pathIndex);
        return MerkleHash.NodeHash(leftHashAtParent, rightSubtreeHash);
    }

    private static byte[] NextSibling(IReadOnlyList<byte[]> siblings, ref int pathIndex)
    {
        if (pathIndex >= siblings.Count)
        {
            throw new InvalidDataException("The proof does not contain enough sibling hashes.");
        }

        return siblings[pathIndex++];
    }
}
