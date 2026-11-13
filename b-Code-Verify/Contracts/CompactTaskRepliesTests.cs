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

    [Fact]
    public void OverviewKeepsEveryCommandAndSafetyFlagsWhileDetailsRemainExplicit()
    {
        const string manual = "## diana.kit\n\n### diana.kit.guid  [HistoryDiana · 只读]\n生成GUID😀\n示例：diana.kit.guid\n\n### diana.z.write  [HistoryDiana · 写 · 执行前确认 · 远端隐藏]\n写入文件\n远端隐藏：内部\n- path（string，必填）：逻辑地址\n示例：diana.z.write path=x";
        var text = CompactTaskReplies.DianaOverview(manual)!;
        Assert.Contains("2 条", text);
        Assert.Contains("diana.kit.guid：生成GUID😀", text);
        Assert.Contains("diana.z.write [写·执行前确认·远端隐藏]", text);
        Assert.DoesNotContain("- path（", text);
        Assert.Contains("command=<完整指令名>", text);
        Assert.Contains("class=<类>", text);
        Assert.Null(CompactTaskReplies.DianaOverview("无法识别的正文"));
        Assert.Null(CompactTaskReplies.DianaOverview("### diana.kit.guid\n格式缺少标记"));
        Assert.True(CompactTaskReplies.DianaOverviewRequested(JsonSerializer.SerializeToElement(new { DOMAIN = " Diana ", @class = " " })));
        Assert.False(CompactTaskReplies.DianaOverviewRequested(JsonSerializer.SerializeToElement(new { domain = "diana", @class = "kit" })));
        Assert.False(CompactTaskReplies.DianaOverviewRequested(JsonSerializer.SerializeToElement(new { domain = "diana", command = "diana.kit.guid" })));
        Assert.False(CompactTaskReplies.DianaOverviewRequested(JsonSerializer.SerializeToElement(new { domain = "janus" })));
    }
}
