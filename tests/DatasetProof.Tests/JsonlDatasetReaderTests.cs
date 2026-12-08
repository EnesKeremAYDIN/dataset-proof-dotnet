using Xunit;
using System.Text;
using DatasetProof.Core.Dataset;
using DatasetProof.Core.Merkle;

namespace DatasetProof.Tests;

public sealed class JsonlDatasetReaderTests
{
    [Fact]
    public void ReadsRecordsWithoutLineEndingsAndLfOrCrLfHaveSameRoot()
    {
        var lfPath = WriteTemporary(Encoding.UTF8.GetBytes("{\"id\":1}\n{\"id\":2}\n"));
        var crlfPath = WriteTemporary(Encoding.UTF8.GetBytes("{\"id\":1}\r\n{\"id\":2}\r\n"));
        try
        {
            var lfRecords = JsonlDatasetReader.ReadRecords(lfPath);
            var crlfRecords = JsonlDatasetReader.ReadRecords(crlfPath);

            Assert.Equal(2, lfRecords.Count);
            Assert.Equal(Encoding.UTF8.GetBytes("{\"id\":1}"), lfRecords[0]);
            Assert.Equal(new MerkleTree(lfRecords).RootHash, new MerkleTree(crlfRecords).RootHash);
        }
        finally
        {
            File.Delete(lfPath);
            File.Delete(crlfPath);
        }
    }

    [Fact]
    public void RejectsBlankRecords()
    {
        var path = WriteTemporary(Encoding.UTF8.GetBytes("{\"id\":1}\n\n{\"id\":2}\n"));
        try
        {
            Assert.Throws<InvalidDataException>(() => JsonlDatasetReader.ReadRecords(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void RejectsInvalidJson()
    {
        var path = WriteTemporary(Encoding.UTF8.GetBytes("not json\n"));
        try
        {
            Assert.Throws<InvalidDataException>(() => JsonlDatasetReader.ReadRecords(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void RejectsUtf8Bom()
    {
        var path = WriteTemporary([0xEF, 0xBB, 0xBF, (byte)'{', (byte)'}', (byte)'\n']);
        try
        {
            Assert.Throws<InvalidDataException>(() => JsonlDatasetReader.ReadRecords(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void RejectsInvalidUtf8()
    {
        var path = WriteTemporary([0xC3, 0x28, (byte)'\n']);
        try
        {
            Assert.Throws<DecoderFallbackException>(() => JsonlDatasetReader.ReadRecords(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void RejectsAnEmptyInputLineBetweenRecords()
    {
        var path = WriteTemporary(Encoding.UTF8.GetBytes("\n"));
        try
        {
            Assert.Throws<InvalidDataException>(() => JsonlDatasetReader.ReadRecords(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static string WriteTemporary(byte[] contents)
    {
        var path = Path.Combine(Path.GetTempPath(), $"dataset-proof-{Guid.NewGuid():N}.jsonl");
        File.WriteAllBytes(path, contents);
        return path;
    }
}
