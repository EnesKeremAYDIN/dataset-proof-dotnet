using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using DatasetProof.Core.Crypto;
using DatasetProof.Core.Dataset;
using DatasetProof.Core.Merkle;

var jsonOptions = new JsonSerializerOptions
{
    WriteIndented = true,
    PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
};

if (args.Length == 0 || args[0] is "--help" or "-h" or "help")
{
    PrintHelp();
    return 0;
}

try
{
    return args[0] switch
    {
        "build" => Build(args),
        "keygen" => Keygen(args),
        "sign" => Sign(args),
        "prove-match" => ProveMatch(args),
        "verify-match" => VerifyMatch(args),
        _ => throw new ArgumentException($"Unknown command '{args[0]}'. Run 'dataset-proof --help' for usage.")
    };
}
catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or InvalidDataException or JsonException or FormatException or ArgumentException or InvalidOperationException or OverflowException or CryptographicException)
{
    Console.Error.WriteLine($"error: {exception.Message}");
    return 2;
}

int Build(string[] commandArgs)
{
    if (commandArgs.Length < 2)
    {
        throw new ArgumentException("Usage: dataset-proof build <dataset.jsonl> --out <manifest.json>");
    }

    var options = ParseOptions(commandArgs, 2);
    EnsureOnly(options, "--out");
    var inputPath = Path.GetFullPath(commandArgs[1]);
    var outputPath = RequireOutputPath(options, inputPath);
    var records = JsonlDatasetReader.ReadRecords(inputPath);
    var tree = new MerkleTree(records);
    var manifest = new DatasetManifest
    {
        LeafCount = tree.Count,
        RootHash = tree.RootHash
    };

    WriteJson(outputPath, manifest);
    Console.WriteLine($"Root: {tree.RootHash}");
    Console.WriteLine($"Records: {tree.Count}");
    Console.WriteLine($"Manifest: {outputPath}");
    return 0;
}

int Keygen(string[] commandArgs)
{
    var options = ParseOptions(commandArgs, 1);
    EnsureOnly(options, "--private-key", "--public-key");
    var privatePath = Path.GetFullPath(RequireOption(options, "--private-key"));
    var publicPath = Path.GetFullPath(RequireOption(options, "--public-key"));
    if (string.Equals(privatePath, publicPath, StringComparison.OrdinalIgnoreCase))
    {
        throw new ArgumentException("Private and public keys must use different files.");
    }

    if (File.Exists(privatePath) || File.Exists(publicPath))
    {
        throw new IOException("Key output already exists. Choose new file paths; existing keys are never overwritten.");
    }

    var password = ReadPassphrase("New private-key password: ");
    if (password.Length < 12)
    {
        throw new ArgumentException("Use a private-key password of at least 12 characters.");
    }

    var confirmation = ReadPassphrase("Confirm password: ");
    if (!string.Equals(password, confirmation, StringComparison.Ordinal))
    {
        throw new ArgumentException("The passwords do not match.");
    }

    var (privatePem, publicPem) = EcdsaKeyFiles.Generate(password);
    WriteNewText(privatePath, privatePem);
    try
    {
        WriteNewText(publicPath, publicPem);
    }
    catch
    {
        File.Delete(privatePath);
        throw;
    }

    using var publicKey = EcdsaKeyFiles.ImportPublicKey(publicPath);
    var fingerprint = MerkleHash.ToHex(SHA256.HashData(publicKey.ExportSubjectPublicKeyInfo()));
    Console.WriteLine($"P-256 key pair created. Public-key fingerprint: {fingerprint}");
    Console.WriteLine($"Keep the private key private: {privatePath}");
    Console.WriteLine($"Distribute the public key through a channel verifiers already trust: {publicPath}");
    return 0;
}

int Sign(string[] commandArgs)
{
    var options = ParseOptions(commandArgs, 1);
    EnsureOnly(options, "--manifest", "--private-key", "--out");
    var manifestPath = RequireOption(options, "--manifest");
    var privateKeyPath = RequireOption(options, "--private-key");
    var outputPath = Path.GetFullPath(RequireOption(options, "--out"));
    if (string.Equals(Path.GetFullPath(manifestPath), outputPath, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(Path.GetFullPath(privateKeyPath), outputPath, StringComparison.OrdinalIgnoreCase))
    {
        throw new ArgumentException("Signature output must not overwrite the manifest or private key.");
    }

    var manifest = ReadJson<DatasetManifest>(manifestPath);
    var password = ReadPassphrase("Private-key password: ");
    using var privateKey = EcdsaKeyFiles.ImportEncryptedPrivateKey(privateKeyPath, password);
    var signature = ManifestSigner.Sign(manifest, privateKey);
    WriteJson(outputPath, signature);
    Console.WriteLine($"Manifest signed. Public-key fingerprint: {signature.PublicKeyFingerprint}");
    Console.WriteLine($"Signature: {outputPath}");
    return 0;
}

int ProveMatch(string[] commandArgs)
{
    if (commandArgs.Length < 2)
    {
        throw new ArgumentException("Usage: dataset-proof prove-match <dataset.jsonl> --field <name> --equals <value> --out <proof.json>");
    }

    var options = ParseOptions(commandArgs, 2);
    EnsureOnly(options, "--field", "--equals", "--out");
    var inputPath = Path.GetFullPath(commandArgs[1]);
    var outputPath = RequireOutputPath(options, inputPath);
    var query = new RecordQuery(RequireOption(options, "--field"), RequireOption(options, "--equals"));
    query.Validate();

    var records = JsonlDatasetReader.ReadRecords(inputPath);
    var proof = QueryProofService.Create(records, query);
    if (proof is null)
    {
        Console.WriteLine($"NO MATCH FOUND LOCALLY for {query.Field}={query.ExpectedValue}. No absence proof was created.");
        return 1;
    }

    WriteJson(outputPath, proof);
    Console.WriteLine($"MATCH FOUND and inclusion proof created for {query.Field}={query.ExpectedValue}.");
    Console.WriteLine($"Proof: {outputPath}");
    Console.WriteLine("The matching record is included in the proof and will be disclosed to its verifier.");
    return 0;
}

int VerifyMatch(string[] commandArgs)
{
    var options = ParseOptions(commandArgs, 1);
    EnsureOnly(options, "--proof", "--manifest", "--signature", "--public-key", "--field", "--equals");
    var proofPath = RequireOption(options, "--proof");
    var manifestPath = RequireOption(options, "--manifest");
    var signaturePath = RequireOption(options, "--signature");
    var publicKeyPath = RequireOption(options, "--public-key");
    var query = new RecordQuery(RequireOption(options, "--field"), RequireOption(options, "--equals"));
    query.Validate();

    var proof = ReadJson<QueryProof>(proofPath);
    var manifest = ReadJson<DatasetManifest>(manifestPath);
    var signature = ReadJson<ManifestSignature>(signaturePath);
    using var publicKey = EcdsaKeyFiles.ImportPublicKey(publicKeyPath);
    if (!ManifestSigner.Verify(manifest, signature, publicKey))
    {
        Console.WriteLine("INVALID: the manifest signature is invalid or the public key does not match.");
        return 1;
    }

    if (!QueryProofService.Verify(proof, manifest, query))
    {
        Console.WriteLine("INVALID: the record, query, or Merkle inclusion proof does not match the signed dataset.");
        return 1;
    }

    Console.WriteLine($"PROVEN: at least one record with {query.Field}={query.ExpectedValue} is in the signed dataset snapshot.");
    return 0;
}

void WriteJson<T>(string path, T value)
{
    var contents = JsonSerializer.Serialize(value, jsonOptions) + Environment.NewLine;
    File.WriteAllText(path, contents, new UTF8Encoding(false));
}

T ReadJson<T>(string path) where T : class
{
    var value = JsonSerializer.Deserialize<T>(File.ReadAllText(path), jsonOptions);
    return value ?? throw new JsonException($"'{path}' contains JSON null instead of a {typeof(T).Name} object.");
}

string RequireOutputPath(IReadOnlyDictionary<string, string> options, string inputPath)
{
    var outputPath = Path.GetFullPath(RequireOption(options, "--out"));
    if (string.Equals(inputPath, outputPath, StringComparison.OrdinalIgnoreCase))
    {
        throw new ArgumentException("Output path must not overwrite the input dataset.");
    }

    return outputPath;
}

static void WriteNewText(string path, string contents)
{
    using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
    using var writer = new StreamWriter(stream, new UTF8Encoding(false));
    writer.WriteLine(contents);
}

static string ReadPassphrase(string prompt)
{
    var environmentPassword = Environment.GetEnvironmentVariable("DATASETPROOF_PASSPHRASE");
    if (!string.IsNullOrEmpty(environmentPassword))
    {
        return environmentPassword;
    }

    if (Console.IsInputRedirected)
    {
        throw new InvalidOperationException("For non-interactive use, set DATASETPROOF_PASSPHRASE. Do not pass a password on the command line.");
    }

    Console.Write(prompt);
    var password = new StringBuilder();
    while (true)
    {
        var key = Console.ReadKey(intercept: true);
        if (key.Key == ConsoleKey.Enter)
        {
            Console.WriteLine();
            break;
        }

        if (key.Key == ConsoleKey.Backspace)
        {
            if (password.Length > 0)
            {
                password.Length--;
            }

            continue;
        }

        if (!char.IsControl(key.KeyChar))
        {
            password.Append(key.KeyChar);
        }
    }

    return password.ToString();
}

static Dictionary<string, string> ParseOptions(string[] commandArgs, int startIndex)
{
    var options = new Dictionary<string, string>(StringComparer.Ordinal);
    for (var index = startIndex; index < commandArgs.Length; index += 2)
    {
        var name = commandArgs[index];
        if (!name.StartsWith("--", StringComparison.Ordinal) || index + 1 >= commandArgs.Length)
        {
            throw new ArgumentException($"Expected an option and its value near '{name}'.");
        }

        if (!options.TryAdd(name, commandArgs[index + 1]))
        {
            throw new ArgumentException($"Option '{name}' was supplied more than once.");
        }
    }

    return options;
}

static string RequireOption(IReadOnlyDictionary<string, string> options, string name)
{
    if (!options.TryGetValue(name, out var value) || string.IsNullOrWhiteSpace(value))
    {
        throw new ArgumentException($"Required option '{name}' is missing or empty.");
    }

    return value;
}

static void EnsureOnly(IReadOnlyDictionary<string, string> options, params string[] allowed)
{
    var allowedSet = allowed.ToHashSet(StringComparer.Ordinal);
    var unknown = options.Keys.FirstOrDefault(key => !allowedSet.Contains(key));
    if (unknown is not null)
    {
        throw new ArgumentException($"Unknown option '{unknown}'.");
    }
}

static void PrintHelp()
{
    Console.WriteLine("DatasetProof - prove a JSONL record query against a signed Merkle dataset snapshot.");
    Console.WriteLine();
    Console.WriteLine("Commands:");
    Console.WriteLine("  dataset-proof build <dataset.jsonl> --out <manifest.json>");
    Console.WriteLine("  dataset-proof keygen --private-key <owner-private.pem> --public-key <owner-public.pem>");
    Console.WriteLine("  dataset-proof sign --manifest <manifest.json> --private-key <owner-private.pem> --out <manifest.sig.json>");
    Console.WriteLine("  dataset-proof prove-match <dataset.jsonl> --field <name> --equals <value> --out <proof.json>");
    Console.WriteLine("  dataset-proof verify-match --proof <proof.json> --manifest <manifest.json> --signature <manifest.sig.json> --public-key <owner-public.pem> --field <name> --equals <value>");
    Console.WriteLine();
    Console.WriteLine("The matching record is disclosed in the proof. A no-match result is not a cryptographic proof of absence.");
    Console.WriteLine("Private-key passwords are prompted without echo; DATASETPROOF_PASSPHRASE can be used for automation.");
}
