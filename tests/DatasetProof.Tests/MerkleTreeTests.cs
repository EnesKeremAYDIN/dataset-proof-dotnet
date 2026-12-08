using Xunit;
using System.Text;
using DatasetProof.Core.Merkle;

namespace DatasetProof.Tests;

public sealed class MerkleTreeTests
{
    [Fact]
    public void LeafHashMatchesRfc9162EmptyInputVector()
    {
        var hash = MerkleHash.LeafHash(ReadOnlySpan<byte>.Empty);

        Assert.Equal("6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d", MerkleHash.ToHex(hash));
    }

    [Fact]
    public void ThreeRecordRootMatchesRfc9162TreeConstruction()
    {
        var records = new[] { Bytes("a"), Bytes("b"), Bytes("c") };
        var tree = new MerkleTree(records);

        Assert.Equal("36642e73c2540ab121e3a6bf9545b0a24982cd830eb13d3cd19de3ce6c021ec1", tree.RootHash);
    }

    [Fact]
    public void EmptyDatasetHasRfc9162EmptyTreeHash()
    {
        var tree = new MerkleTree([]);

        Assert.Equal("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", tree.RootHash);
        Assert.Throws<InvalidOperationException>(() => tree.CreateProof(0));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(16)]
    [InlineData(200)]
    public void EveryRecordCanBeProvenForDifferentTreeSizes(int count)
    {
        var records = Enumerable.Range(0, count).Select(index => Bytes($"animal-{index:D3}")).ToArray();
        var tree = new MerkleTree(records);

        for (var index = 0; index < count; index++)
        {
            var proof = tree.CreateProof(index);
            Assert.Equal(count, proof.TreeSize);
            Assert.Equal(index, proof.LeafIndex);
            Assert.True(ProofVerifier.Verify(records[index], proof, tree.RootHash), $"Proof for index {index} of {count} failed.");
            Assert.True(VerifyWithRfc9162BitwiseVerifier(records[index], proof, tree.RootHash), $"RFC-style verification for index {index} of {count} failed.");
        }
    }

    [Fact]
    public void TreeKeepsAnImmutableSnapshotOfTheRecords()
    {
        var first = Bytes("first");
        var records = new List<byte[]> { first, Bytes("second") };
        var tree = new MerkleTree(records);
        var root = tree.RootHash;
        first[0] = (byte)'X';
        records.Add(Bytes("third"));

        Assert.Equal(2, tree.Count);
        Assert.Equal(root, tree.RootHash);
        Assert.True(ProofVerifier.Verify(Bytes("first"), tree.CreateProof(0), root));
    }
    [Fact]
    public void VerificationFailsForModifiedRecord()
    {
        var records = Records(4);
        var tree = new MerkleTree(records);
        var proof = tree.CreateProof(2);

        Assert.False(ProofVerifier.Verify(Bytes("changed animal"), proof, tree.RootHash));
    }

    [Fact]
    public void VerificationFailsForWrongRoot()
    {
        var records = Records(4);
        var tree = new MerkleTree(records);
        var proof = tree.CreateProof(1);
        var wrongRoot = MerkleHash.ToHex(MerkleHash.LeafHash(Bytes("not the root")));

        Assert.False(ProofVerifier.Verify(records[1], proof, wrongRoot));
    }

    [Fact]
    public void VerificationFailsForWrongIndex()
    {
        var records = Records(5);
        var tree = new MerkleTree(records);
        var proof = tree.CreateProof(0) with { LeafIndex = 1 };

        Assert.False(ProofVerifier.Verify(records[0], proof, tree.RootHash));
    }

    [Fact]
    public void VerificationFailsForMissingOrExtraSiblingHash()
    {
        var records = Records(5);
        var tree = new MerkleTree(records);
        var proof = tree.CreateProof(3);

        Assert.True(proof.AuditPath.Count > 0);
        Assert.False(ProofVerifier.Verify(records[3], proof with { AuditPath = proof.AuditPath.Take(proof.AuditPath.Count - 1).ToList() }, tree.RootHash));
        Assert.False(ProofVerifier.Verify(records[3], proof with { AuditPath = [.. proof.AuditPath, Convert.ToBase64String(new byte[32])] }, tree.RootHash));
    }

    [Fact]
    public void DuplicateRecordsAreDistinctOrderedLeaves()
    {
        var repeated = Bytes("{\"animal\":\"fox\"}");
        var records = new[] { repeated, Bytes("{\"animal\":\"owl\"}"), repeated };
        var tree = new MerkleTree(records);
        var firstProof = tree.CreateProof(0);
        var thirdProof = tree.CreateProof(2);

        Assert.NotEqual(firstProof.LeafIndex, thirdProof.LeafIndex);
        Assert.True(ProofVerifier.Verify(repeated, firstProof, tree.RootHash));
        Assert.True(ProofVerifier.Verify(repeated, thirdProof, tree.RootHash));
    }

    [Fact]
    public void VerificationRejectsUnsupportedVersionAndInvalidIndices()
    {
        var records = Records(2);
        var tree = new MerkleTree(records);
        var proof = tree.CreateProof(0);

        Assert.False(ProofVerifier.Verify(records[0], proof with { FormatVersion = 2 }, tree.RootHash));
        Assert.False(ProofVerifier.Verify(records[0], proof with { LeafIndex = proof.TreeSize }, tree.RootHash));
        Assert.False(ProofVerifier.Verify(records[0], proof, "not-a-hash"));
    }

    private static bool VerifyWithRfc9162BitwiseVerifier(byte[] record, InclusionProof proof, string expectedRoot)
    {
        var fn = proof.LeafIndex;
        var sn = proof.TreeSize - 1;
        var root = MerkleHash.LeafHash(record);

        foreach (var encodedSibling in proof.AuditPath)
        {
            if (sn == 0)
            {
                return false;
            }

            var sibling = Convert.FromBase64String(encodedSibling);
            var fnIsOdd = (fn & 1) == 1;
            if (fnIsOdd || fn == sn)
            {
                root = MerkleHash.NodeHash(sibling, root);
                if (!fnIsOdd)
                {
                    while ((fn & 1) == 0 && fn != 0)
                    {
                        fn >>= 1;
                        sn >>= 1;
                    }
                }
            }
            else
            {
                root = MerkleHash.NodeHash(root, sibling);
            }

            fn >>= 1;
            sn >>= 1;
        }

        return sn == 0 && MerkleHash.ToHex(root) == expectedRoot;
    }
    private static byte[][] Records(int count) => Enumerable.Range(0, count).Select(index => Bytes($"record-{index}")).ToArray();

    private static byte[] Bytes(string value) => Encoding.UTF8.GetBytes(value);
}
