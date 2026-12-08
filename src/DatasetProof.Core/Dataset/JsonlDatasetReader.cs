using System.Text;
using System.Text.Json;

namespace DatasetProof.Core.Dataset;

/// <summary>Reads JSON Lines as exact UTF-8 record bytes, excluding each line ending.</summary>
public static class JsonlDatasetReader
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static IReadOnlyList<byte[]> ReadRecords(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        using var reader = new StreamReader(path, StrictUtf8, detectEncodingFromByteOrderMarks: false);
        var records = new List<byte[]>();
        string? line;
        var lineNumber = 0;

        while ((line = reader.ReadLine()) is not null)
        {
            lineNumber++;
            if (lineNumber == 1 && line.Length > 0 && line[0] == '\uFEFF')
            {
                throw new InvalidDataException("JSONL input must be UTF-8 without a byte order mark (BOM).");
            }

            if (string.IsNullOrWhiteSpace(line))
            {
                throw new InvalidDataException($"Blank JSONL records are not allowed (line {lineNumber}).");
            }

            try
            {
                using var document = JsonDocument.Parse(line);
            }
            catch (JsonException exception)
            {
                throw new InvalidDataException($"Invalid JSON on line {lineNumber}: {exception.Message}", exception);
            }

            records.Add(StrictUtf8.GetBytes(line));
        }

        return records;
    }
}
