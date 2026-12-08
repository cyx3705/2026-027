using System.Text.Json;
using HistoryPortunus.Mcp;
using Xunit;

namespace HistoryPortunus.Contracts;

public sealed class CompactTaskRepliesTests
{
    [Fact]
    public void QuickTableKeepsEveryRowAndNonemptyResultWithoutRepeatingEmptyColumns()
    {
        var rows = JsonSerializer.SerializeToElement(new[] {
            new { id = "one", title = "孔|标注😀", @class = "孔", state = "就绪", result = "", time = "" },
            new { id = "two", title = "尺寸", @class = "尺寸", state = "失败", result = "原因\r\n下一行\\原文", time = "2026-11-13" }
        });
        var text = CompactTaskReplies.QuickList(rows)!;
        Assert.Contains("孔\\|标注😀", text);
        Assert.Contains("原因<br>下一行\\\\原文", text);
        Assert.Contains("2026-11-13", text);
        Assert.Contains("| one |", text);
        Assert.Contains("| two |", text);
        Assert.Contains("| 类别 | 状态 | 结果 | 时间 |", text);
        var empty = CompactTaskReplies.QuickList(JsonSerializer.SerializeToElement(new[] {
            new { id = "one", title = "孔标注", @class = "孔", state = "就绪", result = "", time = "" },
            new { id = "two", title = "尺寸", @class = "孔", state = "就绪", result = "", time = "" }
        }))!;
        Assert.Contains("类别：孔；状态：就绪", empty);
        Assert.Contains("| 编号 | 名称 |", empty);
        Assert.DoesNotContain("| 结果 |", empty);
        Assert.DoesNotContain("| 时间 |", empty);
        Assert.Null(CompactTaskReplies.QuickList(JsonSerializer.SerializeToElement(new[] {
            new { id = "one", title = "名称", future = "不能丢失" }
        })));
        Assert.Null(CompactTaskReplies.QuickList(JsonSerializer.SerializeToElement(new { error = "bad shape" })));
    }
}
