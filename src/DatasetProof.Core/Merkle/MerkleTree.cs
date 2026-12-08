namespace DatasetProof.Core.Merkle;

/// <summary>Builds a deterministic Merkle tree from an ordered list of records.</summary>
public sealed class MerkleTree
{
    private readonly Node? _root;
    private readonly byte[][] _records;

    public MerkleTree(IReadOnlyList<byte[]> records)
    {
        ArgumentNullException.ThrowIfNull(records);
        _records = new byte[records.Count][];
        for (var index = 0; index < records.Count; index++)
        {
            _records[index] = records[index] is null
                ? throw new ArgumentException($"Record at index {index} is null.", nameof(records))
                : (byte[])records[index].Clone();
        }

        _root = _records.Length == 0 ? null : BuildNode(_records, 0, _records.Length);
        RootHash = _root is null
            ? MerkleHash.ToHex(MerkleHash.EmptyTreeHash())
            : MerkleHash.ToHex(_root.Hash);
    }

    public int Count => _records.Length;

    public string RootHash { get; }

    public InclusionProof CreateProof(int leafIndex)
    {
        if (_root is null)
        {
            throw new InvalidOperationException("An empty dataset has no records to prove.");
        }

        if (leafIndex < 0 || leafIndex >= _records.Length)
        {
            throw new ArgumentOutOfRangeException(nameof(leafIndex), "The record index is outside the dataset.");
        }

        var auditPath = new List<string>();
        AddAuditPath(_root, leafIndex, auditPath);
        return new InclusionProof
        {
            TreeSize = _records.Length,
            LeafIndex = leafIndex,
            AuditPath = auditPath
        };
    }

    private static Node BuildNode(IReadOnlyList<byte[]> records, int start, int count)
    {
        if (count == 1)
        {
            return new Node(MerkleHash.LeafHash(records[start]), count, null, null);
        }

        var leftCount = LargestPowerOfTwoLessThan(count);
        var left = BuildNode(records, start, leftCount);
        var right = BuildNode(records, start + leftCount, count - leftCount);
        return new Node(MerkleHash.NodeHash(left.Hash, right.Hash), count, left, right);
    }

    private static void AddAuditPath(Node node, int leafIndex, ICollection<string> path)
    {
        if (node.Count == 1)
        {
            return;
        }

        var left = node.Left!;
        var right = node.Right!;
        if (leafIndex < left.Count)
        {
            AddAuditPath(left, leafIndex, path);
            path.Add(Convert.ToBase64String(right.Hash));
        }
        else
        {
            AddAuditPath(right, leafIndex - left.Count, path);
            path.Add(Convert.ToBase64String(left.Hash));
        }
    }

    internal static int LargestPowerOfTwoLessThan(int value)
    {
        if (value <= 1)
        {
            throw new ArgumentOutOfRangeException(nameof(value), "The value must be greater than one.");
        }

        var power = 1;
        while (power <= (value - 1) / 2)
        {
            power <<= 1;
        }

        return power;
    }

    private sealed record Node(byte[] Hash, int Count, Node? Left, Node? Right);
}
