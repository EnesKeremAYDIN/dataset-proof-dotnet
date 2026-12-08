namespace DatasetProof.Core.Dataset;

/// <summary>A case-sensitive equality query against one top-level JSON string property.</summary>
public sealed record RecordQuery(string Field, string ExpectedValue)
{
    public void Validate()
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(Field);
        ArgumentNullException.ThrowIfNull(ExpectedValue);
    }
}
