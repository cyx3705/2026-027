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

    private static string Cell(string value) => value.Replace("\\", "\\\\").Replace("|", "\\|")
        .Replace("\r\n", "<br>").Replace("\r", "<br>").Replace("\n", "<br>");
}
