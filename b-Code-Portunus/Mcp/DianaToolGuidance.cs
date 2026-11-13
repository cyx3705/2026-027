using System.Text.Json;
using System.Text.Json.Nodes;
using HistoryVulcan.Core.Commands;

namespace HistoryPortunus.Mcp;

// REQ-PORTUNUS-GUIDANCE-001: Diana owns knowledge; gateway projects text only, never changes execution policy/schema contracts.
internal sealed class DianaToolGuidance
{
    private readonly JsonObject _entries;
    private DianaToolGuidance(JsonObject entries) => _entries = entries;
    internal static DianaToolGuidance Read(ICommandBus? bus)
    {
        try
        {
            var result = bus?.InvokeAsync("diana.note.plan", "mcp-guidance").GetAwaiter().GetResult();
            if (result is { Success: true, Data: not null })
            {
                var data = JsonSerializer.SerializeToNode(result.Data, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
                if (data?["entries"] is JsonObject entries) return new(entries);
            }
        }
        catch (Exception) { /* Optional control plane may be absent during hot reload; source contracts remain available. */ }
        return new(new JsonObject());
    }
    internal McpToolInfo Apply(McpToolInfo tool)
    {
        if (_entries[tool.CommandName.ToLowerInvariant()] is not JsonObject entry) return tool;
        var description = tool.Description;
        var summary = Text(entry, "summary");
        var example = Text(entry, "example");
        if (summary != null || example != null)
        {
            var split = description.IndexOf("\n示例:", StringComparison.Ordinal);
            var oldSummary = split < 0 ? description : description[..split];
            var oldExample = split < 0 ? "" : description[split..];
            description = (summary ?? oldSummary) + (example == null ? oldExample : "\n示例: " + example);
        }
        var schema = (JsonObject)tool.InputSchema.DeepClone();
        if (entry["parameters"] is JsonObject parameters && schema["properties"] is JsonObject properties)
            foreach (var pair in parameters)
                if (properties.FirstOrDefault(p => p.Key.Equals(pair.Key, StringComparison.OrdinalIgnoreCase)).Value is JsonObject property && pair.Value is JsonValue v && v.TryGetValue<string>(out var text))
                    property["description"] = text;
        return tool with { Description = description, InputSchema = schema, Customized = true };
    }
    internal void Prepend(string command, JsonObject payload)
    {
        // Inner tools/call already projected its own notes. Never append the target notes again at relay boundary.
        if (command.Equals("diana.relay.call", StringComparison.OrdinalIgnoreCase)) return;
        var sections = new List<string>();
        foreach (var scope in Scopes(command))
            if (_entries[scope] is JsonObject entry && entry["notes"] is JsonArray notes && notes.Count > 0)
            {
                var lines = notes.OfType<JsonObject>().Select(n => Text(n, "text")).Where(t => !string.IsNullOrWhiteSpace(t)).Take(6).ToList();
                if (lines.Count > 0) sections.Add("【工具笔记·" + scope + "】\n" + string.Join("\n", lines));
            }
        if (sections.Count > 0 && payload["content"] is JsonArray content)
            content.Insert(0, new JsonObject { ["type"] = "text", ["text"] = string.Join("\n", sections) });
    }
    private static string? Text(JsonObject data, string key) => data[key] is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;
    private static IEnumerable<string> Scopes(string command)
    {
        yield return "*";
        var parts = command.ToLowerInvariant().Split('.');
        for (var i = 1; i < parts.Length; i++) yield return string.Join(".", parts.Take(i)) + ".*";
        yield return command.ToLowerInvariant();
    }
}
