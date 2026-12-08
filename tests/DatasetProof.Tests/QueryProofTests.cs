using System.Text;
using System.Text.Json;
using DatasetProof.Core.Dataset;
using DatasetProof.Core.Merkle;
using Xunit;

namespace DatasetProof.Tests;

public sealed class QueryProofTests
{
    [Fact]
    public void CreatesAndVerifiesPositiveFieldEqualityProof()
    {
        var records = new[]
        {
            Bytes("{\"id\":\"a\",\"species\":\"owl\"}"),
            Bytes("{\"id\":\"b\",\"species\":\"fox\"}"),
            Bytes("{\"id\":\"c\",\"species\":\"bear\"}")
        };
        var tree = new MerkleTree(records);
        var manifest = new DatasetManifest { LeafCount = records.Length, RootHash = tree.RootHash };
        var query = new RecordQuery("species", "fox");

        var proof = QueryProofService.Create(records, query);

        Assert.NotNull(proof);
        Assert.Equal("fox", proof.QueryValue);
        Assert.Contains("\"species\":\"fox\"", proof.MatchingRecord);
        Assert.True(QueryProofService.Verify(proof, manifest, query));
    }

    [Fact]
    public void DoesNotCreateAbsenceProofWhenNoRecordMatches()
    {
        var records = new[] { Bytes("{\"species\":\"owl\"}"), Bytes("{\"species\":\"bear\"}") };

        Assert.Null(QueryProofService.Create(records, new RecordQuery("species", "fox")));
    }

    [Fact]
    public void VerificationRejectsWrongQueryOrChangedMatchingRecord()
    {
        var records = new[] { Bytes("{\"species\":\"fox\"}") };
        var tree = new MerkleTree(records);
        var manifest = new DatasetManifest { LeafCount = 1, RootHash = tree.RootHash };
        var proof = QueryProofService.Create(records, new RecordQuery("species", "fox"))!;

        Assert.False(QueryProofService.Verify(proof, manifest, new RecordQuery("species", "owl")));
        Assert.False(QueryProofService.Verify(proof with { MatchingRecord = "{\"species\":\"owl\"}" }, manifest, new RecordQuery("species", "fox")));
        Assert.False(QueryProofService.Verify(proof, manifest with { LeafCount = 2 }, new RecordQuery("species", "fox")));
    }

    [Fact]
    public void MatchingIsExactAndCaseSensitive()
    {
        var record = Bytes("{\"species\":\"Fox\"}");

        Assert.True(RecordQueryMatcher.Matches(record, new RecordQuery("species", "Fox")));
        Assert.False(RecordQueryMatcher.Matches(record, new RecordQuery("species", "fox")));
        Assert.False(RecordQueryMatcher.Matches(record, new RecordQuery("Species", "Fox")));
    }

    [Fact]
    public void RejectsAmbiguousDuplicateQueryProperties()
    {
        var record = Bytes("{\"species\":\"fox\",\"species\":\"owl\"}");

        Assert.Throws<InvalidDataException>(() => RecordQueryMatcher.Matches(record, new RecordQuery("species", "fox")));
    }

    [Fact]
    public void SerializedQueryProofRoundTripsAndStillVerifies()
    {
        var records = new[]
        {
            Bytes("{\"id\":\"a\",\"species\":\"owl\"}"),
            Bytes("{\"id\":\"b\",\"species\":\"fox\"}")
        };
        var tree = new MerkleTree(records);
        var manifest = new DatasetManifest { LeafCount = records.Length, RootHash = tree.RootHash };
        var query = new RecordQuery("species", "fox");
        var proof = QueryProofService.Create(records, query)!;
        var json = JsonSerializer.Serialize(proof);

        var restored = JsonSerializer.Deserialize<QueryProof>(json);

        Assert.NotNull(restored);
        Assert.True(QueryProofService.Verify(restored, manifest, query));
    }

    private static byte[] Bytes(string value) => Encoding.UTF8.GetBytes(value);
}
