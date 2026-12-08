using System.Text.Json;

namespace DatasetProof.Core.Dataset;

public static class RecordQueryMatcher
{
    public static bool Matches(ReadOnlySpan<byte> record, RecordQuery query)
    {
        ArgumentNullException.ThrowIfNull(query);
        query.Validate();

        using var document = JsonDocument.Parse(record.ToArray());
        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        JsonElement matchedValue = default;
        var matchCount = 0;
        foreach (var property in document.RootElement.EnumerateObject())
        {
            if (string.Equals(property.Name, query.Field, StringComparison.Ordinal))
            {
                matchedValue = property.Value;
                matchCount++;
            }
        }

        if (matchCount > 1)
        {
            throw new InvalidDataException($"Record contains the query field '{query.Field}' more than once.");
        }

        return matchCount == 1 &&
            matchedValue.ValueKind == JsonValueKind.String &&
            string.Equals(matchedValue.GetString(), query.ExpectedValue, StringComparison.Ordinal);
    }
}
