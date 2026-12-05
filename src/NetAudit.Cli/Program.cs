using NetAudit.Cli;
using NetAudit.Core.Audit;
using NetAudit.Core.Discovery;
using NetAudit.Core.Model;
using NetAudit.Core.Reporting;
using NetAudit.Core.Scanning;

if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
{
    Console.WriteLine(CliOptions.Usage);
    return 0;
}

CliOptions options;
try
{
    options = CliOptions.Parse(args);
}
catch (UsageException ex)
{
    Console.Error.WriteLine($"error: {ex.Message}\n");
    Console.Error.WriteLine(CliOptions.Usage);
    return 1;
}

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true; // let the scan stop cleanly instead of killing the process mid-write
    cts.Cancel();
};

try
{
    Inventory? baseline = options.BaselinePath is null ? null : InventoryStore.Load(options.BaselinePath);

    var oui = new OuiLookup();
    if (options.OuiPath is not null) oui.LoadCsv(options.OuiPath);

    var scanOptions = new ScanOptions
    {
        Ports = options.Ports,
        ConnectTimeout = TimeSpan.FromMilliseconds(options.TimeoutMs),
        MaxConcurrency = options.Concurrency,
    };

    // Progress goes to stderr so that stdout stays clean if someone pipes the report.
    var progress = new Progress<string>(message => Console.Error.WriteLine(message));
    var inventory = await new NetworkScanner(scanOptions, oui).RunAsync(options.Range, progress, cts.Token);

    var findings = AuditEngine.CreateDefault().Run(new AuditContext(inventory, baseline));
    ConsoleReport.Write(Console.Out, inventory, findings);

    if (options.SavePath is not null)
    {
        InventoryStore.Save(options.SavePath, inventory);
        Console.Error.WriteLine($"Saved inventory to {options.SavePath}");
    }
    if (options.HtmlPath is not null)
    {
        File.WriteAllText(options.HtmlPath, HtmlReport.Render(inventory, findings));
        Console.Error.WriteLine($"Saved HTML report to {options.HtmlPath}");
    }

    return findings.Any(f => f.Severity == Severity.High) ? 2 : 0;
}
catch (OperationCanceledException)
{
    Console.Error.WriteLine("Cancelled.");
    return 1;
}
catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or System.Text.Json.JsonException)
{
    Console.Error.WriteLine($"error: {ex.Message}");
    return 1;
}
