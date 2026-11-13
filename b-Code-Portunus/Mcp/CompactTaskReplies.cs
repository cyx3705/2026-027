using System.Text;
using System.Text.Json;

namespace HistoryPortunus.Mcp;

// REQ-PORTUNUS-CONTEXT-008：仅改变 MCP 展示，不改变模块总线的 Data/说明书。
internal static class CompactTaskReplies
{
    internal static string? QuickList(JsonElement data)
    {
        var keys = new[] { "id", "title", "class", "state", "result", "time" };
        var labels = new[] { "编号", "名称", "类别", "状态", "结果", "时间" };
        if (data.ValueKind != JsonValueKind.Array) return null;
        var rows = data.EnumerateArray().ToArray();
        if (rows.Any(row => row.ValueKind != JsonValueKind.Object
            || row.EnumerateObject().Any(p => !keys.Contains(p.Name) || p.Value.ValueKind != JsonValueKind.String)
            || !row.TryGetProperty("id", out _) || !row.TryGetProperty("title", out _))) return null;
        static string Value(JsonElement row, string key) => row.TryGetProperty(key, out var value) ? value.GetString()! : "";
        var columns = new List<int> { 0, 1 };
        var text = new StringBuilder($"快捷指令：{rows.Length} 项");
        for (var i = 2; i < keys.Length; i++)
        {
            var values = rows.Select(row => Value(row, keys[i])).Distinct().ToArray();
            if (values.All(string.IsNullOrEmpty)) continue;
            if ((i is 2 or 3) && values.Length == 1)
                text.Append('；').Append(labels[i]).Append('：').Append(Cell(values[0]));
            else columns.Add(i);
        }
        text.Append('\n').Append("| ").Append(string.Join(" | ", columns.Select(i => labels[i]))).Append(" |\n| ")
            .Append(string.Join(" | ", columns.Select(_ => "---"))).Append(" |");
        foreach (var row in rows)
            text.Append("\n| ").Append(string.Join(" | ", columns.Select(i => Cell(Value(row, keys[i]))))).Append(" |");
        return text.ToString();
    }

    internal static bool DianaOverviewRequested(JsonElement? arguments)
    {
        string Get(string key) => arguments is { ValueKind: JsonValueKind.Object } args
            ? args.EnumerateObject().FirstOrDefault(p => p.Name.Equals(key, StringComparison.OrdinalIgnoreCase)).Value
                is { ValueKind: JsonValueKind.String } value ? value.GetString()!.Trim() : ""
            : "";
        return Get("domain").Equals("diana", StringComparison.OrdinalIgnoreCase)
            && Get("class").Length == 0 && Get("command").Length == 0;
    }

    internal static string? DianaOverview(string manual)
    {
        var lines = manual.Replace("\r", "").Split('\n');
        var entries = new List<string>();
        for (var i = 0; i < lines.Length; i++)
        {
            if (!lines[i].StartsWith("### ", StringComparison.Ordinal)) continue;
            var header = lines[i][4..];
            var split = header.IndexOf("  [", StringComparison.Ordinal);
            if (split < 0 || !header.EndsWith(']')) return null;
            var name = header[..split];
            if (!name.StartsWith("diana.", StringComparison.Ordinal)) return null;
            var flags = header[(split + 3)..^1].Split('·', StringSplitOptions.TrimEntries)
                .Where(flag => flag is not "HistoryDiana" and not "只读").ToArray();
            var summary = lines.Skip(i + 1).FirstOrDefault(line => !string.IsNullOrWhiteSpace(line));
            if (summary == null || summary.StartsWith('#') || summary.StartsWith("- ", StringComparison.Ordinal)) return null;
            entries.Add("- " + name + (flags.Length == 0 ? "" : " [" + string.Join("·", flags) + "]") + "：" + summary);
        }
        return entries.Count == 0 ? null : $"Diana 指令速览（{entries.Count} 条，未标注者只读）\n" + string.Join("\n", entries)
            + "\n参数与示例：diana.docs.read command=<完整指令名>；按类全文：diana.docs.read domain=diana class=<类>。";
    }

    private static string Cell(string value) => value.Replace("\\", "\\\\").Replace("|", "\\|")
        .Replace("\r\n", "<br>").Replace("\r", "<br>").Replace("\n", "<br>");
}
