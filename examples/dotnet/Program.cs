// Offline test of the scip-dotnet 0.2.16 public C# API, independent of MSBuild workspace discovery.
using Google.Protobuf;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.Extensions.FileSystemGlobbing;
using Microsoft.Extensions.Logging.Abstractions;
using ScipDotnet;

var library = Compile("Pricing", "Pricing.cs", """
    namespace Pricing;
    public static class Tariff {
        public static int Quote(int value) => value * 2;
    }
    """);
Compile("Shop", "Checkout.cs", """
    namespace Shop;
    public static class Checkout {
        public static int Total() => Pricing.Tariff.Quote(3);
    }
    """, library);

static MetadataReference Compile(string name, string file, string source, params MetadataReference[] deps)
{
    var tree = CSharpSyntaxTree.ParseText(source, path: file);
    var version = CSharpSyntaxTree.ParseText("[assembly: System.Reflection.AssemblyVersion(\"1.0.0.0\")]");
    var core = MetadataReference.CreateFromFile(typeof(object).Assembly.Location);
    var build = CSharpCompilation.Create(name, [tree, version], [core, ..deps],
        new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
    using var output = new MemoryStream();
    var result = build.Emit(output);
    if (!result.Success) throw new Exception(string.Join("\n", result.Diagnostics));

    var index = new Scip.Index {
        Metadata = new Scip.Metadata {
            ProjectRoot = "file:///samples/" + name,
            ToolInfo = new Scip.ToolInfo { Name = "scip-dotnet", Version = "0.2.16" }
        }
    };
    var doc = new Scip.Document { RelativePath = file, Language = "C#" };
    var opts = new IndexCommandOptions(new FileInfo("."), new FileInfo(name + ".scip"), [],
        NullLogger<IndexCommandOptions>.Instance, new Matcher(), true, 30000, true, null);
    var indexer = new ScipDocumentIndexer(doc, opts, new(SymbolEqualityComparer.Default));
    new ScipCSharpSyntaxWalker(indexer, build.GetSemanticModel(tree)).Visit(tree.GetRoot());
    index.Documents.Add(doc);
    File.WriteAllBytes(name + ".scip", index.ToByteArray());
    return MetadataReference.CreateFromImage(output.ToArray());
}
