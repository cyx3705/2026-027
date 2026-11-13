using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using HistoryVulcan.Core.Commands;
using HistoryVulcan.Core.Logging;
using HistoryPortunus.Mcp;
using Xunit;

namespace HistoryPortunus.Contracts;

[Collection(TestCollections.Gateway)]
public sealed class McpCommandBusIntegrationTests
{
    [Theory]
    [InlineData("中文")]
    [InlineData(@"\u4E2D\u6587")]
    [InlineData("引号\"与\\反斜杠\r\n下一行\t制表😀")]
    [InlineData("")]
    [InlineData("x=1 other=2")]
    public async Task JsonStringArgumentsReachHandlerUnchanged(string input)
    {
        var registry = new TestRegistrar();
        registry.Register(new CommandDescriptor
        {
            Name = "probe.echo",
            Domain = "probe",
            Summary = "echo",
            Readonly = true,
            Parameters = [new ParameterSpec { Name = "text", Description = "input", Required = true }],
            Handler = CommandDescriptor.Sync(ctx => CommandResult.Ok("echo", ctx.GetString("text"))),
        });
        using var json = JsonDocument.Parse(JsonSerializer.Serialize(new { text = input }));
        var command = CommandSchemaExporter.BuildCommandText("probe.echo", json.RootElement);
        var result = await new TestCommandBus(registry).ExecuteAsync(command, "test");
        Assert.True(result.Success, result.Message);
        Assert.Equal(input, result.Data);
    }

    [Fact]
    public async Task ModuleToolsListCallAndReloadUseTheSameLiveBackendRegistry()
    {
        var root = Path.Combine(Path.GetTempPath(), "HistoryVulcan.McpBus", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var previousModule = McpExposurePolicy.ModuleOfCommand;
        var previousExposure = McpExposurePolicy.ModuleExposure;
        try
        {
            var registry = new TestRegistrar();
            var catalog = new TestCatalog(registry);
            RegisterModuleProbe(registry, catalog, "HistoryDiana", "diana.health", "diana-ok");
            RegisterModuleProbe(registry, catalog, "HistoryJanus", "janus.health", "janus-ok");
            RegisterModuleProbe(registry, catalog, "HistoryMercury", "mercury.health", "mercury-ok");
            RegisterModuleProbe(registry, catalog, "HistoryMinerva", "minerva.health", "minerva-ok");
            var settings = new MemorySettings();
            settings.Set(McpSettingKeys.Policy, "standard");
            var log = new NullLog();
            var bus = new TestCommandBus(registry);
            var prompts = new PromptGovernanceStore(root, log);
            McpGateway? gateway = null;
            gateway = new McpGateway(
                () => bus,
                catalog,
                settings,
                log,
                new NullAudit(),
                prompts,
                new HostIdentity("Test", "3.5.0"));
            using (gateway)
            {
                McpCommands.RegisterAll(
                    registry, () => bus, catalog, () => gateway, settings, prompts);
                var exposure = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase)
                {
                    ["HistoryDiana"] = "standard",
                    ["HistoryJanus"] = "standard",
                    ["HistoryMercury"] = "standard",
                    ["HistoryMinerva"] = "standard",
                };
                McpExposurePolicy.ModuleOfCommand = command =>
                {
                    var source = catalog.SourceOf(command);
                    return source.StartsWith("module:", StringComparison.OrdinalIgnoreCase)
                        ? source["module:".Length..]
                        : null;
                };
                McpExposurePolicy.ModuleExposure = module => exposure.GetValueOrDefault(module);

                Assert.True(gateway.Start(FreePort()).Success);
                var originalPort = gateway.Port;
                using var client = CreateClient(gateway.Port);
                using (var listed = await PostRpcAsync(client, 1, "tools/list", new { }))
                {
                    var names = ToolNames(listed);
                    Assert.Contains("diana_health", names);
                    Assert.Contains("janus_health", names);
                    Assert.Contains("mercury_health", names);
                    Assert.Contains("minerva_health", names);
                }

                using (var called = await PostRpcAsync(
                           client,
                           2,
                           "tools/call",
                           new
                           {
                               name = "janus_health",
                               arguments = new { },
                           }))
                {
                    var result = called.RootElement.GetProperty("result");
                    Assert.False(result.GetProperty("isError").GetBoolean());
                    Assert.Contains("janus-ok", result.ToString(), StringComparison.Ordinal);
                }

                registry.Unregister("janus.health");
                RegisterModuleProbe(registry, catalog, "HistoryJanus", "janus.fresh", "fresh-ok");
                exposure["HistoryMercury"] = "hidden";
                using (var reloaded = await PostRpcAsync(client, 3, "tools/list", new { }))
                {
                    var names = ToolNames(reloaded);
                    Assert.DoesNotContain("janus_health", names);
                    Assert.Contains("janus_fresh", names);
                    Assert.DoesNotContain("mercury_health", names);
                }
                Assert.True(gateway.IsRunning);
                Assert.Equal(originalPort, gateway.Port);
            }
        }
        finally
        {
            McpExposurePolicy.ModuleOfCommand = previousModule;
            McpExposurePolicy.ModuleExposure = previousExposure;
            Directory.Delete(root, recursive: true);
        }
    }

    // REQ-PORTUNUS-CATALOG-001：同名同域，只调整 MCP 的描述和返回；内层总线完整目录仍可用。
    [Fact]
    public async Task CommandListProjectsOneShortTableAndLiveCapabilityOverview()
    {
        var root = Path.Combine(Path.GetTempPath(), "CompactCatalog", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var registry = new TestRegistrar();
            var catalog = new TestCatalog(registry);
            string? filter = null;
            var summary = new string('中', 29) + "😀更多内容|下一行\n结束";
            var fullRows = JsonSerializer.SerializeToElement(new[] {
                new { commandName = "probe.data.read", summary, parameters = new[] { "private-details" }, source = "module" },
                new { commandName = "probe.ui.open", summary = "隐藏界面", parameters = new[] { "hidden-details" }, source = "module" },
            });
            registry.Register(new CommandDescriptor
            {
                Name = "vulcan.command.list", Summary = "完整注册表", Readonly = true,
                Parameters = [new ParameterSpec { Name = "filter", Description = "筛选" }],
                Handler = CommandDescriptor.Sync(ctx =>
                {
                    filter = ctx.GetString("filter");
                    return CommandResult.Ok("旧长正文 private-details", fullRows);
                }),
            });
            registry.Register(new CommandDescriptor
            {
                Name = "probe.ui.open", Summary = "隐藏界面", Readonly = true, HiddenReason = "只供界面",
                Handler = CommandDescriptor.Sync(_ => CommandResult.Ok()),
            });
            registry.Register(new CommandDescriptor
            {
                Name = "probe.data.read", Summary = "读取项目资料", Readonly = true,
                Handler = CommandDescriptor.Sync(_ => CommandResult.Ok()),
            });
            var settings = new MemorySettings();
            settings.Set(McpSettingKeys.Policy, "standard");
            var bus = new TestCommandBus(registry);
            using var gateway = new McpGateway(() => bus, catalog, settings, new NullLog(),
                new NullAudit(), new PromptGovernanceStore(root, new NullLog()), new HostIdentity("test", "1"));
            Assert.True(gateway.Start(FreePort()).Success);
            using var client = CreateClient(gateway.Port);
            using var tools = await PostRpcAsync(client, 1, "tools/list", new { });
            var description = tools.RootElement.GetProperty("result").GetProperty("tools").EnumerateArray()
                .Single(tool => tool.GetProperty("name").GetString() == "vulcan_command_list")
                .GetProperty("description").GetString()!;
            Assert.Contains("probe=读取项目资料", description, StringComparison.Ordinal);
            Assert.DoesNotContain("隐藏界面", description, StringComparison.Ordinal);
            using var response = await PostRpcAsync(client, 2, "tools/call",
                new { name = "vulcan_command_list", arguments = new { filter = "probe" } });
            var result = response.RootElement.GetProperty("result");
            Assert.False(result.GetProperty("isError").GetBoolean());
            Assert.Equal("probe", filter);
            var block = Assert.Single(result.GetProperty("content").EnumerateArray());
            var table = block.GetProperty("text").GetString()!;
            Assert.Contains("| probe.data.read | " + new string('中', 29) + "… |", table, StringComparison.Ordinal);
            Assert.DoesNotContain("private-details", table, StringComparison.Ordinal);
            Assert.DoesNotContain("probe.ui.open", table, StringComparison.Ordinal);
            Assert.False(result.TryGetProperty("structuredContent", out _));
            using var overview = await PostRpcAsync(client, 4, "tools/call",
                new { name = "vulcan_command_list", arguments = new { } });
            var overviewBlock = Assert.Single(overview.RootElement.GetProperty("result").GetProperty("content").EnumerateArray());
            var overviewText = overviewBlock.GetProperty("text").GetString()!;
            Assert.Contains("probe (1): data(1)", overviewText, StringComparison.Ordinal);
            Assert.DoesNotContain("probe.data.read", overviewText, StringComparison.Ordinal);
            Assert.DoesNotContain("ui(", overviewText, StringComparison.Ordinal);
            var direct = await bus.InvokeAsync("vulcan.command.list", "module:catalog");
            Assert.Equal(fullRows.GetRawText(), Assert.IsType<JsonElement>(direct.Data).GetRawText());
            registry.Register(new CommandDescriptor
            {
                Name = "fresh.work.open", Summary = "打开工作区", Readonly = true,
                Handler = CommandDescriptor.Sync(_ => CommandResult.Ok()),
            });
            using var refreshed = await PostRpcAsync(client, 3, "tools/list", new { });
            var freshDescription = refreshed.RootElement.GetProperty("result").GetProperty("tools").EnumerateArray()
                .Single(tool => tool.GetProperty("name").GetString() == "vulcan_command_list")
                .GetProperty("description").GetString()!;
            Assert.Contains("fresh=打开工作区", freshDescription, StringComparison.Ordinal);
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    // REQ-PORTUNUS-CONTEXT-002：真实 HTTP 调用跨过两层 MCP 时不再复制内层回执。
    [Fact]
    public async Task ProjectListAndRelaySendOneHumanListWhileBusKeepsData()
    {
        var root = Path.Combine(Path.GetTempPath(), "CompactReplies", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var registry = new TestRegistrar();
            var catalog = new TestCatalog(registry);
            var fullData = new { projects = Enumerable.Range(1, 64).Select(i => new { name = $"project-{i}", details = new string('x', 400) }).ToArray() };
            var message = string.Join("\n", Enumerable.Range(1, 64).Select(i => $"project-{i}"));
            var fail = false;
            registry.Register(new CommandDescriptor
            {
                Name = "janus.proj.list", Summary = "列出项目", Readonly = true,
                Handler = CommandDescriptor.Sync(_ => fail ? CommandResult.Fail("项目读取失败") : CommandResult.Ok(message, fullData)),
            });
            registry.Register(new CommandDescriptor
            {
                Name = "diana.map.find", Summary = "功能与参数", Readonly = true,
                Handler = CommandDescriptor.Sync(_ => CommandResult.Ok(message, fullData)),
            });
            var listData = new { Count = 368, Tools = Enumerable.Range(1, 368)
                .Select(i => new { Name = $"probe_tool_{i}", Description = new string('中', 100) }).ToArray() };
            registry.Register(new CommandDescriptor
            {
                Name = "diana.relay.list", Summary = "工具目录", Readonly = true,
                Handler = CommandDescriptor.Sync(_ => CommandResult.Ok("旧目录说明和名称", listData)),
            });
            var settings = new MemorySettings();
            settings.Set(McpSettingKeys.Policy, "standard");
            var bus = new TestCommandBus(registry);
            using var gateway = new McpGateway(() => bus, catalog, settings, new NullLog(),
                new NullAudit(), new PromptGovernanceStore(root, new NullLog()), new HostIdentity("test", "1"));
            Assert.True(gateway.Start(FreePort()).Success);
            using var client = CreateClient(gateway.Port);
            JsonElement? richReply = null;
            registry.Register(new CommandDescriptor
            {
                Name = "diana.relay.call", Summary = "中继调用",
                Handler = async _ =>
                {
                    if (richReply is { } richPayload)
                        return CommandResult.Ok("rich", new { Tool = "rich", Result = richPayload });
                    using var inner = await PostRpcAsync(client, 10, "tools/call",
                        new { name = "janus_proj_list", arguments = new { } });
                    return CommandResult.Ok("janus_proj_list", new { Tool = "janus_proj_list", Result = inner.RootElement.GetProperty("result").Clone() });
                },
            });
            using var direct = await PostRpcAsync(client, 1, "tools/call", new { name = "janus_proj_list", arguments = new { } });
            using var relayed = await PostRpcAsync(client, 2, "tools/call", new { name = "diana_relay_call", arguments = new { } });
            var result = direct.RootElement.GetProperty("result");
            Assert.Equal(result.GetRawText(), relayed.RootElement.GetProperty("result").GetRawText());
            Assert.Equal(message, Assert.Single(result.GetProperty("content").EnumerateArray()).GetProperty("text").GetString());
            Assert.False(result.TryGetProperty("structuredContent", out _));
            Assert.True(Encoding.UTF8.GetByteCount(result.GetRawText()) < 2048);
            Assert.Same(fullData, (await bus.InvokeAsync("janus.proj.list", "module:test")).Data);
            using var discovered = await PostRpcAsync(client, 7, "tools/call", new { name = "diana_map_find", arguments = new { } });
            Assert.Equal(result.GetRawText(), discovered.RootElement.GetProperty("result").GetRawText());
            using var listed = await PostRpcAsync(client, 8, "tools/call", new { name = "diana_relay_list", arguments = new { } });
            var listResult = listed.RootElement.GetProperty("result");
            var listText = Assert.Single(listResult.GetProperty("content").EnumerateArray()).GetProperty("text").GetString()!;
            Assert.Equal(string.Join("\n", listData.Tools.Select(item => item.Name)), listText);
            Assert.False(listResult.TryGetProperty("structuredContent", out _));
            Assert.True(Encoding.UTF8.GetByteCount(listResult.GetRawText()) < 6500);
            Assert.Same(listData, (await bus.InvokeAsync("diana.relay.list", "module:test")).Data);
            fail = true;
            using var failed = await PostRpcAsync(client, 3, "tools/call", new { name = "diana_relay_call", arguments = new { } });
            Assert.True(failed.RootElement.GetProperty("result").GetProperty("isError").GetBoolean());
            Assert.Contains("项目读取失败", failed.RootElement.GetProperty("result").GetProperty("content")[0].GetProperty("text").GetString());

            // 不得为了精简丢失多模态、资源、结构化字段或扩展元数据。
            var richResult = JsonSerializer.SerializeToElement(new {
                content = new object[] { new { type = "image", data = "cG5n", mimeType = "image/png" },
                    new { type = "resource_link", uri = "https://example.com/report", name = "report" },
                    new { type = "text", text = "{ \"count\" : 64 }" } },
                structuredContent = new { data = new { count = 64 } },
                _meta = new { custom = "kept" }, isError = false,
            });
            richReply = richResult;
            using var rich = await PostRpcAsync(client, 4, "tools/call", new { name = "diana_relay_call", arguments = new { } });
            var richPayloadResult = rich.RootElement.GetProperty("result");
            Assert.Equal(2, richPayloadResult.GetProperty("content").GetArrayLength());
            Assert.Equal("image", richPayloadResult.GetProperty("content")[0].GetProperty("type").GetString());
            Assert.Equal("resource_link", richPayloadResult.GetProperty("content")[1].GetProperty("type").GetString());
            Assert.Equal(64, richPayloadResult.GetProperty("structuredContent").GetProperty("data").GetProperty("count").GetInt32());
            Assert.Equal("kept", richPayloadResult.GetProperty("_meta").GetProperty("custom").GetString());

            richReply = JsonSerializer.SerializeToElement(new { data = fullData });
            using var unpacked = await PostRpcAsync(client, 5, "tools/call", new { name = "diana_relay_call", arguments = new { } });
            var unpackedResult = unpacked.RootElement.GetProperty("result");
            Assert.Single(unpackedResult.GetProperty("content").EnumerateArray());
            Assert.Equal(64, unpackedResult.GetProperty("structuredContent").GetProperty("data").GetProperty("projects").GetArrayLength());
            richReply = JsonSerializer.SerializeToElement(message);
            using var textOnly = await PostRpcAsync(client, 6, "tools/call", new { name = "diana_relay_call", arguments = new { } });
            Assert.Equal(result.GetRawText(), textOnly.RootElement.GetProperty("result").GetRawText());
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    // REQ-PORTUNUS-CONTEXT-004：正文与结构化数据分别只保留一份，失败不被改写成成功。
    [Fact]
    public async Task DiscoveryRepliesKeepOneRepresentationAndPreserveBusData()
    {
        var root = Path.Combine(Path.GetTempPath(), "SingleDiscoveryReply", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var registry = new TestRegistrar();
            var bus = new TestCommandBus(registry);
            var fail = false;
            const string dianaManual = "## diana.kit\n\n### diana.kit.guid  [HistoryDiana · 只读]\n生成唯一标识😀\n示例：diana.kit.guid";
            var cases = new (string Name, string Message, object Data, string ExpectedText, bool Structured)[]
            {
                ("janus.proj.metas", "完整元目录", new[] { new { MetaName = "z-示例" } }, "完整元目录", false),
                ("janus.proj.tree", "完整继承树", new { BranchName = "root", Children = new[] { "child" } }, "完整继承树", false),
                ("vulcan.cli.list", "重复目录", new[] { new { name = "probe.read", mode = "offline", sideEffect = "read", exitCodes = "0=success" }, new { name = "probe.write", mode = "runtime", sideEffect = "write", exitCodes = "0=success" } }, "CLI 白名单: 2 条\nprobe.read [offline/read]\nprobe.write [runtime/write]\n退出码: 0=success", false),
                ("vulcan.cli.show", "重复说明", new { name = "probe.read", parameters = new[] { "arg" } }, "完成", true),
                ("vulcan.host.info", "重复路径", new { version = "8", libraryRoot = "library" }, "完成", true),
                ("aurora.component.list", "重复组件说明", new[] { new { Name = "table", Layer = "page", Summary = "完整说明😀" } }, "完成", true),
                ("aurora.scene.list", "重复场景列表", new[] { new { id = "scene", title = "场景", source = "module", active = true, hidden = false, uses = 2 } }, "完成", true),
                ("strenua.quick.list", "重复状态", new[] { new { id = "probe", title = "孔标注", @class = "孔", state = "就绪", result = "", time = "" } }, "快捷指令：1 项；类别：孔；状态：就绪\n| 编号 | 名称 |\n| --- | --- |\n| probe | 孔标注 |", false),
                ("vulcan.command.show", "重复详情", new { command = new { commandName = "probe.read", parameters = new[] { "arg" }, annotations = new { ui = "page" } }, parameters = new[] { "arg" }, annotations = new { ui = "page" } }, "完成", true),
                ("norma.formula.list", "共2条", new[] {
                    new { id = "formula.list", command = "norma.formula.list", title = "测试|目录😀", topic = "工具", source = "完整出处和长公式" },
                    new { id = "hidden.read", command = "hidden.read", title = "不应出现", topic = "隐藏", source = "内部出处" } },
                    "| 指令 | 名称 | 类别 |\n| --- | --- | --- |\n| norma.formula.list | 测试\\|目录😀 | 工具 |\n详情：norma.formula.show id=<指令去掉 norma. 前缀>", false),
                ("sample.object.read", "完整数据见结构化字段", new { nested = new { value = "中文😀" }, count = 64 }, "完整数据见结构化字段", true),
                ("sample.array.read", "数组", new[] { 1, 2, 3 }, "数组", true),
                ("sample.string.read", "完整文本😀", "完整文本😀", "完成，数据见 structuredContent.data", true),
                ("sample.json.read", "{ \"count\": 64 }", new { count = 64 }, "完成，数据见 structuredContent.data", true),
                ("diana.docs.catalog", "- norma  basic(7)", new { domains = new[] { "norma" } }, "- norma  basic(7)", false),
                ("diana.docs.read", "已读取说明书，正文见 data.manual", new { manual = dianaManual }, dianaManual, false),
                ("diana.relay.find", "匹配工具 1 个", new { total = 1, tools = new[] { new { Name = "norma_basic_fit",
                    InputSchema = new { type = "object", properties = new { fit = new { type = "string", description = "配合主键" } } } } }, more = Array.Empty<string>() },
                    "匹配工具 1 个", true),
                ("diana.context.top", "排行见 data.tools", new { tools = new[] { new { name = "norma_basic_fit", bytes = 2939 } },
                    modules = new[] { new { module = "Norma", bytes = 68076 } } }, "排行见 data.tools", true),
            };
            foreach (var item in cases)
                registry.Register(new CommandDescriptor
                {
                    Name = item.Name, Summary = "发现测试", Readonly = true,
                    Parameters = item.Name == "diana.docs.read"
                        ? new[] { "domain", "class", "command" }.Select(name => new ParameterSpec { Name = name, Description = name }).ToList()
                        : [],
                    Handler = CommandDescriptor.Sync(_ => fail ? CommandResult.Fail("目录暂不可用") : CommandResult.Ok(item.Message, item.Data)),
                });
            var settings = new MemorySettings();
            settings.Set(McpSettingKeys.Policy, "standard");
            using var gateway = new McpGateway(() => bus, new TestCatalog(registry), settings, new NullLog(),
                new NullAudit(), new PromptGovernanceStore(root, new NullLog()), new HostIdentity("test", "1"));
            Assert.True(gateway.Start(FreePort()).Success);
            using var client = CreateClient(gateway.Port);
            var id = 1;
            foreach (var item in cases)
            {
                using var response = await PostRpcAsync(client, id++, "tools/call", new { name = item.Name.Replace('.', '_'), arguments = new { } });
                var result = response.RootElement.GetProperty("result");
                Assert.False(result.GetProperty("isError").GetBoolean());
                Assert.Equal(item.ExpectedText, Assert.Single(result.GetProperty("content").EnumerateArray()).GetProperty("text").GetString());
                Assert.Equal(item.Structured, result.TryGetProperty("structuredContent", out var structured));
                if (item.Structured)
                    Assert.Equal(item.Name == "vulcan.command.show"
                        ? JsonSerializer.SerializeToElement(item.Data).GetProperty("command").GetRawText()
                        : JsonSerializer.Serialize(item.Data), structured.GetProperty("data").GetRawText());
                Assert.Same(item.Data, (await bus.InvokeAsync(item.Name, "module:test")).Data);
            }
            foreach (var scope in new[] {
                new { domain = "diana", @class = "", command = "" },
                new { domain = "DIANA", @class = "kit", command = "" },
                new { domain = "diana", @class = "", command = "diana.kit.guid" },
                new { domain = "janus", @class = "", command = "" }
            })
            {
                using var response = await PostRpcAsync(client, id++, "tools/call", new { name = "diana_docs_read", arguments = scope });
                var result = response.RootElement.GetProperty("result");
                var text = Assert.Single(result.GetProperty("content").EnumerateArray()).GetProperty("text").GetString();
                Assert.False(result.GetProperty("isError").GetBoolean());
                Assert.False(result.TryGetProperty("structuredContent", out _));
                if (scope.domain == "diana" && scope.@class.Length == 0 && scope.command.Length == 0)
                {
                    Assert.Contains("指令速览", text);
                    Assert.Contains("diana.kit.guid：生成唯一标识😀", text);
                    Assert.DoesNotContain("示例：diana.kit.guid", text);
                }
                else Assert.Equal(dianaManual, text);
            }
            fail = true;
            foreach (var item in cases)
            {
                using var response = await PostRpcAsync(client, id++, "tools/call", new { name = item.Name.Replace('.', '_'), arguments = new { } });
                var result = response.RootElement.GetProperty("result");
                Assert.True(result.GetProperty("isError").GetBoolean());
                Assert.Equal("目录暂不可用", Assert.Single(result.GetProperty("content").EnumerateArray()).GetProperty("text").GetString());
                Assert.False(result.TryGetProperty("structuredContent", out _));
            }
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    [Fact]
    public async Task DianaGuidanceProjectsLiveDescriptionsAndNotesWithoutChangingBusData()
    {
        var root = Path.Combine(Path.GetTempPath(), "PortunusGuidance-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var registry = new TestRegistrar();
            var enabled = true;
            var fail = false;
            var payload = new { answer = 42 };
            registry.Register(new CommandDescriptor { Name = "probe.echo", Summary = "original", Readonly = true,
                Parameters = [new() { Name = "someText", Description = "original parameter", AllowedValues = ["a", "b"] }],
                Handler = CommandDescriptor.Sync(_ => fail ? CommandResult.Fail("original failure") : CommandResult.Ok("original result", payload)) });
            registry.Register(new CommandDescriptor { Name = "diana.note.plan", Summary = "internal plan", Readonly = true, HiddenReason = "internal",
                Handler = CommandDescriptor.Sync(_ => CommandResult.Ok("plan", new { entries = enabled ? new Dictionary<string, object> {
                    ["probe.*"] = new { notes = new[] { new { id = "n1", text = "class note" } } },
                    ["probe.echo"] = new { summary = "edited summary", example = "probe.echo someText=a", parameters = new { sometext = "edited parameter" }, notes = new[] { new { id = "n2", text = "tool note" } } }
                } : new Dictionary<string, object>() })) });
            var bus = new TestCommandBus(registry);
            var settings = new MemorySettings();
            settings.Set(McpSettingKeys.Policy, "standard");
            using var gateway = new McpGateway(() => bus, new TestCatalog(registry), settings, new NullLog(),
                new NullAudit(), new PromptGovernanceStore(root, new NullLog()), new HostIdentity("test", "1"));
            Assert.True(gateway.Start(FreePort()).Success);
            using var client = CreateClient(gateway.Port);
            using (var list = await PostRpcAsync(client, 1, "tools/list", new { }))
            {
                var tool = Assert.Single(list.RootElement.GetProperty("result").GetProperty("tools").EnumerateArray());
                Assert.Contains("edited summary", tool.GetProperty("description").GetString());
                var property = tool.GetProperty("inputSchema").GetProperty("properties").GetProperty("someText");
                Assert.Equal("edited parameter", property.GetProperty("description").GetString());
                Assert.Equal(2, property.GetProperty("enum").GetArrayLength());
            }
            using (var call = await PostRpcAsync(client, 2, "tools/call", new { name = "probe_echo", arguments = new { someText = "a" } }))
            {
                var result = call.RootElement.GetProperty("result");
                var blocks = result.GetProperty("content").EnumerateArray().ToList();
                Assert.Equal(2, blocks.Count);
                Assert.Equal(1, blocks.Count(b => b.GetProperty("text").GetString()!.Contains("class note")));
                Assert.Contains("tool note", blocks[0].GetProperty("text").GetString());
                Assert.Equal("original result", blocks[1].GetProperty("text").GetString());
                Assert.Equal(42, result.GetProperty("structuredContent").GetProperty("data").GetProperty("answer").GetInt32());
            }
            Assert.Same(payload, (await bus.InvokeAsync("probe.echo someText=a", "test")).Data);
            fail = true;
            using (var call = await PostRpcAsync(client, 3, "tools/call", new { name = "probe_echo", arguments = new { } }))
            {
                var result = call.RootElement.GetProperty("result");
                Assert.True(result.GetProperty("isError").GetBoolean());
                Assert.Equal("original failure", result.GetProperty("content")[1].GetProperty("text").GetString());
            }
            enabled = false;
            using var reset = await PostRpcAsync(client, 4, "tools/list", new { });
            Assert.Equal("original", Assert.Single(reset.RootElement.GetProperty("result").GetProperty("tools").EnumerateArray()).GetProperty("description").GetString());
        }
        finally { Directory.Delete(root, true); }
    }

    private static void RegisterModuleProbe(
        TestRegistrar registry,
        TestCatalog catalog,
        string owner,
        string name,
        string result)
    {
        registry.Register(new CommandDescriptor
        {
            Name = name,
            Domain = name.Split('.')[0],
            Summary = name,
            Readonly = true,
            Handler = CommandDescriptor.Sync(_ => CommandResult.Ok(result)),
        });
        catalog.SetSource(name, $"module:{owner}");
    }

    private static HttpClient CreateClient(int port)
    {
        var client = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{port}/") };
        client.DefaultRequestHeaders.TryAddWithoutValidation(
            "MCP-Protocol-Version", McpGateway.SupportedProtocols[0]);
        return client;
    }

    private static IReadOnlyList<string?> ToolNames(JsonDocument response)
        => response.RootElement.GetProperty("result").GetProperty("tools")
            .EnumerateArray()
            .Select(tool => tool.GetProperty("name").GetString())
            .ToList();

    private static async Task<JsonDocument> PostRpcAsync(
        HttpClient client,
        int id,
        string method,
        object parameters)
    {
        var json = JsonSerializer.Serialize(new
        {
            jsonrpc = "2.0",
            id,
            method,
            @params = parameters,
        });
        using var content = new StringContent(json, Encoding.UTF8, "application/json");
        using var response = await client.PostAsync("mcp", content);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync());
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private sealed class MemorySettings : ISettingsService
    {
        private readonly Dictionary<string, string> _values = new(StringComparer.OrdinalIgnoreCase);
        public string? Get(string key) => _values.GetValueOrDefault(key);
        public int GetInt(string key, int fallback) => int.TryParse(Get(key), out var value) ? value : fallback;
        public void Set(string key, string value) => _values[key] = value;
        public IReadOnlyList<KeyValuePair<string, string>> All() => _values.ToList();
    }

    private sealed class NullAudit : IMcpAuditLog
    {
        public void RecordMcp(string client, string tool, string arguments, string result, long elapsedMs) { }
    }

    private sealed class NullLog : IModuleLog
    {
        public void Log(ShellLogLevel level, string category, string message) { }
        public IReadOnlyList<ShellLogEntry> Snapshot() => [];
    }
}
