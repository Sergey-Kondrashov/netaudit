using System.Text.Json;
using System.Text.Json.Serialization;
using NetAudit.Core.Model;

namespace NetAudit.Core.Reporting;

/// <summary>Saves and loads inventories as JSON. This file is also what we use as the baseline.</summary>
public static class InventoryStore
{
    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() },
    };

    public static string ToJson(Inventory inventory) => JsonSerializer.Serialize(inventory, Options);

    public static Inventory FromJson(string json) =>
        JsonSerializer.Deserialize<Inventory>(json, Options)
        ?? throw new InvalidDataException("The inventory file is empty.");

    public static void Save(string path, Inventory inventory) => File.WriteAllText(path, ToJson(inventory));

    public static Inventory Load(string path) => FromJson(File.ReadAllText(path));
}
