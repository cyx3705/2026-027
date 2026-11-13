using System.Text.Json;
using System.Text.Json.Nodes;
using HistoryVulcan.Core.Commands;

namespace HistoryPortunus.Mcp;

/// <summary>Transport-local session metadata formerly supplied by the host MCP implementation.</summary>
public enum ClientKind
{
    Mcp,
    Shell,
}

/// <summary>Immutable identity for one MCP or loopback Shell caller.</summary>
public sealed record ClientSession(
    string Id,
    ClientKind Kind,
    string Name,
    string ProtocolVersion,
    DateTimeOffset ConnectedAt)
{
    public string? RemoteAddress { get; init; }
    public string? DeviceId { get; init; }
    public string? AuthSubject { get; init; }
    public IReadOnlySet<string> Scopes { get; init; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public bool IsLoopback { get; init; }

    public static ClientSession Create(
        ClientKind kind,
        string name,
        string protocolVersion = "",
        string? id = null,
        string? remoteAddress = null,
        string? deviceId = null,
        string? authSubject = null,
        IEnumerable<string>? scopes = null,
        bool isLoopback = false)
        => new(
            id ?? Guid.NewGuid().ToString("N"),
            kind,
            name,
            protocolVersion,
            DateTimeOffset.UtcNow)
        {
            RemoteAddress = remoteAddress,
            DeviceId = deviceId,
            AuthSubject = authSubject,
            Scopes = new HashSet<string>(scopes ?? [], StringComparer.OrdinalIgnoreCase),
            IsLoopback = isLoopback,
        };
}

/// <summary>Records one MCP invocation without coupling the transport to a host service.</summary>
public interface IMcpAuditLog
{
    void RecordMcp(string client, string tool, string arguments, string result, long elapsedMs);

    void RecordMcp(ClientSession session, string tool, string arguments, string result, long elapsedMs)
        => RecordMcp($"{session.Id}/{session.Name}", tool, arguments, result, elapsedMs);
}

/// <summary>Read-only description projection retained for Portunus' own schema exporter.</summary>
public interface IMcpPromptGovernanceView
{
    IReadOnlyDictionary<string, string> EffectiveDescriptions();
    IReadOnlyDictionary<string, int> OpenProposalCounts();
    IReadOnlyDictionary<string, int> IncidentCounts();
    string? CurrentRevisionId(string commandName);
}

/// <summary>Keys persisted by the Portunus transport configuration store.</summary>
public static class McpSettingKeys
{
    public const string Port = "mcp.port";
    public const string Policy = "mcp.policy";
    public const string Token = "mcp.token";
    public const string Autostart = "mcp.autostart";
    public const string Timeout = "mcp.timeout";
    public const string Confirm = "mcp.confirm";
    public const string ConfirmTimeout = "mcp.confirm.timeout";
    public const string PortRetries = "mcp.portretries";
    public const string SessionLimit = "mcp.sessionlimit";

    /// <summary>最近一次成功读到的列法计划；Diana 暂不可读时沿用它，设置不因模块热装回落到完整。</summary>
    public const string SurfaceCache = "mcp.surface.cache";

    public static string ResolvePolicy(ISettingsService settings)
    {
        var configured = settings.Get(Policy);
        if (string.IsNullOrWhiteSpace(configured))
            return "standard";
        return configured.Equals("readonly", StringComparison.OrdinalIgnoreCase)
            ? "readonly"
            : "standard";
    }
}

/// <summary>一个模块的列法覆盖：模块名与 compact/full。</summary>
public sealed record SurfaceOverride(string Module, string Mode);

/// <summary>
/// Portunus 对 Diana 列法计划的只读投影。控制点与设置都在 Diana（<c>diana.surface</c>），
/// 本模块只在 tools/list 时取一次计划并机械执行；Diana 自己由计划里的 alwaysFull 保证永远 full。
/// 计划会缓存在本模块设置里：Diana 热重载或短暂不可读时沿用上次结果，不退回「全部完整」。
/// </summary>
public sealed class SurfacePlan
{
    /// <summary>取不到计划时的安全缺省：全部逐条列出。</summary>
    public static SurfacePlan Full { get; } = new(
        "full",
        null,
        [],
        new HashSet<string>(new[] { "HistoryDiana" }, StringComparer.OrdinalIgnoreCase));

    public SurfacePlan(
        string global,
        string? moduleDefault,
        IReadOnlyList<SurfaceOverride> modules,
        IReadOnlySet<string> alwaysFull)
    {
        Global = global;
        ModuleDefault = moduleDefault;
        Modules = modules;
        AlwaysFull = alwaysFull;
    }

    public string Global { get; }

    /// <summary>未单独设置的模块按它；null 表示跟随 <see cref="Global"/>。</summary>
    public string? ModuleDefault { get; }

    /// <summary>显式 compact/full 的模块覆盖（不含跟随全局的模块）。</summary>
    public IReadOnlyList<SurfaceOverride> Modules { get; }

    /// <summary>无论全局是什么都必须逐条列出的模块；Diana 自己恒在此列。</summary>
    public IReadOnlySet<string> AlwaysFull { get; }

    public string Effective(string? module)
    {
        if (module is null)
            return Global;
        if (AlwaysFull.Contains(module))
            return "full";
        var configured = Modules.FirstOrDefault(item => item.Module.Equals(module, StringComparison.OrdinalIgnoreCase));
        return configured?.Mode ?? ModuleDefault ?? Global;
    }

    public bool IsCompact(string? module) => Effective(module) == "compact";

    /// <summary>缓存用的稳定文本；与读回的顺序无关，便于比较是否需要重写设置。</summary>
    public string ToCacheJson() => JsonSerializer.Serialize(new
    {
        global = Global,
        moduleDefault = ModuleDefault,
        modules = Modules
            .OrderBy(item => item.Module, StringComparer.OrdinalIgnoreCase)
            .Select(item => new { module = item.Module, mode = item.Mode })
            .ToList(),
        alwaysFull = AlwaysFull.OrderBy(name => name, StringComparer.OrdinalIgnoreCase).ToList(),
    });

    /// <summary>读回缓存文本；空或不是 JSON 对象时返回 null（不能把坏缓存当成 full 计划）。</summary>
    public static SurfacePlan? FromCacheJson(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return null;
        try
        {
            using var document = JsonDocument.Parse(json);
            return document.RootElement.ValueKind == JsonValueKind.Object
                ? FromData(document.RootElement.Clone())
                : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public static SurfacePlan FromData(object? data)
    {
        if (data is null)
            return Full;
        try
        {
            var root = data is JsonElement element
                ? element
                : JsonSerializer.SerializeToElement(data, new JsonSerializerOptions(JsonSerializerDefaults.Web));
            if (root.ValueKind != JsonValueKind.Object)
                return Full;

            var global = string.Equals(Text(root, "global"), "compact", StringComparison.OrdinalIgnoreCase)
                ? "compact"
                : "full";
            var moduleDefault = Text(root, "moduleDefault") is { } fallback
                                && (fallback.Equals("compact", StringComparison.OrdinalIgnoreCase)
                                    || fallback.Equals("full", StringComparison.OrdinalIgnoreCase))
                ? fallback.ToLowerInvariant()
                : null;
            var modules = new List<SurfaceOverride>();
            if (root.TryGetProperty("modules", out var rows) && rows.ValueKind == JsonValueKind.Array)
            {
                foreach (var row in rows.EnumerateArray())
                {
                    var module = Text(row, "module");
                    var mode = Text(row, "mode");
                    if (!string.IsNullOrWhiteSpace(module)
                        && mode is not null
                        && (mode.Equals("compact", StringComparison.OrdinalIgnoreCase)
                            || mode.Equals("full", StringComparison.OrdinalIgnoreCase)))
                        modules.Add(new SurfaceOverride(module, mode.ToLowerInvariant()));
                }
            }

            var alwaysFull = new HashSet<string>(new[] { "HistoryDiana" }, StringComparer.OrdinalIgnoreCase);
            if (root.TryGetProperty("alwaysFull", out var always) && always.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in always.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String && item.GetString() is { Length: > 0 } name)
                        alwaysFull.Add(name);
                }
            }

            return new SurfacePlan(global, moduleDefault, modules, alwaysFull);
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException or InvalidOperationException)
        {
            return Full;
        }
    }

    private static string? Text(JsonElement element, string name)
        => element.ValueKind == JsonValueKind.Object
           && element.TryGetProperty(name, out var value)
           && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}

/// <summary>Centralized, fail-closed visibility policy for the Portunus MCP projection.</summary>
public static class McpExposurePolicy
{
    public static Func<string, string?>? ModuleOfCommand { get; set; }
    public static Func<string, string?>? ModuleExposure { get; set; }

    public static bool IsReadonlyAllowed(string commandName)
        => commandName.Equals("vulcan.command.list", StringComparison.OrdinalIgnoreCase)
           || commandName.Equals("vulcan.command.show", StringComparison.OrdinalIgnoreCase)
           || commandName.Equals("vulcan.command.domains", StringComparison.OrdinalIgnoreCase)
           // REQ-DIANA-RELAY-001：中继入口本身不写业务状态；内层仍重入 MCP 并校验当前策略。
           || commandName.Equals("diana.relay.call", StringComparison.OrdinalIgnoreCase);

    public static string? HardExclusionReason(CatalogCommand descriptor)
    {
        if (!string.IsNullOrWhiteSpace(descriptor.HiddenReason))
            return descriptor.HiddenReason;

        var name = descriptor.Name;
        // REQ-PORTUNUS-CONTEXT-006：旧宿主尚未切换时也不再提供已退役的全量帮助。
        if (name.Equals("vulcan.command.help", StringComparison.OrdinalIgnoreCase))
            return "retired-command";
        if (name.StartsWith("portunus.mcp.", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("vulcan.mcp.", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("vulcan.module.", StringComparison.OrdinalIgnoreCase)
            || name.Equals("vulcan.app.quit", StringComparison.OrdinalIgnoreCase)
            || name.Equals("vulcan.app.close", StringComparison.OrdinalIgnoreCase))
            return "transport-management";

        var module = ModuleOfCommand?.Invoke(name);
        return module != null && ModuleExposure?.Invoke(module)?.Equals("hidden", StringComparison.OrdinalIgnoreCase) == true
            ? "module-hidden"
            : null;
    }

    public static string State(CatalogCommand descriptor)
    {
        if (HardExclusionReason(descriptor) != null)
            return "hidden";
        return descriptor.Ask ? "ask" : descriptor.Readonly ? "readonly" : "standard";
    }

    public static bool IsVisible(CatalogCommand descriptor, string policy)
    {
        if (HardExclusionReason(descriptor) != null || descriptor.Ask)
            return false;
        return policy.Equals("standard", StringComparison.OrdinalIgnoreCase)
               || descriptor.Readonly
               || IsReadonlyAllowed(descriptor.Name);
    }
}

/// <summary>Flows a successful remote confirmation through the host's existing confirmation gate.</summary>
public static class McpConfirmationScope
{
    private static readonly AsyncLocal<int> Depth = new();

    public static bool PreApproved => Depth.Value > 0;

    public static async Task<T> RunPreApprovedAsync<T>(Func<Task<T>> action)
    {
        Depth.Value++;
        try { return await action().ConfigureAwait(false); }
        finally { Depth.Value--; }
    }
}

/// <summary>Validates persisted description text before it is projected to MCP clients.</summary>
public static class PromptTextIntegrity
{
    public static string ValidateDescription(string text)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(text);
        if (text.Length > 16_384 || text.Any(character => char.IsControl(character) && character is not '\r' and not '\n' and not '\t'))
            throw new ArgumentException("描述包含不允许的字符或超过长度限制", nameof(text));
        return text;
    }
}

/// <summary>Transport-owned MCP schema projection for the host command catalog.</summary>
public sealed class CommandSchemaExporter(ICommandCatalog catalog)
{
    public Func<IReadOnlyDictionary<string, string>>? DescriptionsProvider { get; init; }

    public IReadOnlyList<McpToolInfo> ExportTools()
    {
        var descriptions = DescriptionsProvider?.Invoke()
                           ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var commands = catalog.All()
            .Where(descriptor => McpExposurePolicy.HardExclusionReason(descriptor) == null)
            .OrderBy(descriptor => descriptor.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        return commands
            .Select(descriptor => CreateTool(descriptor, descriptions, used,
                CompactCommandList.Is(descriptor.Name) ? CompactCommandList.Describe(commands) : null))
            .ToList();
    }

    public McpToolInfo? Find(string nameOrTool)
        => ExportTools().FirstOrDefault(tool => tool.ToolName.Equals(nameOrTool, StringComparison.OrdinalIgnoreCase)
                                             || tool.CommandName.Equals(nameOrTool, StringComparison.OrdinalIgnoreCase));

    public static string MakeToolName(string commandName, HashSet<string> used)
    {
        var normalized = new string(commandName.Select(character => char.IsAsciiLetterOrDigit(character) ? character : '_').ToArray());
        var candidate = normalized;
        for (var suffix = 2; !used.Add(candidate); suffix++)
            candidate = $"{normalized}_{suffix}";
        return candidate;
    }

    public static string BuildCommandText(string commandName, JsonElement? arguments)
    {
        if (arguments is not { ValueKind: JsonValueKind.Object } values)
            return commandName;

        var argumentsText = values.EnumerateObject().Select(property =>
        {
            var value = property.Value.ValueKind == JsonValueKind.String
                ? property.Value.GetString() ?? ""
                : property.Value.GetRawText();
            // Command text has its own quoting grammar, not JSON string escapes.
            value = CommandParser.QuoteArg(value);
            return $"{property.Name}={value}";
        });
        return string.Join(' ', new[] { commandName }.Concat(argumentsText));
    }

    private static McpToolInfo CreateTool(
        CatalogCommand descriptor,
        IReadOnlyDictionary<string, string> descriptions,
        HashSet<string> used,
        string? catalogDescription)
    {
        var defaultDescription = string.IsNullOrWhiteSpace(descriptor.Example)
            ? descriptor.Summary
            : $"{descriptor.Summary}\n示例: {descriptor.Example}";
        var customized = descriptions.TryGetValue(descriptor.Name, out var description);
        var properties = new JsonObject();
        var required = new JsonArray();
        foreach (var parameter in descriptor.Parameters)
        {
            var schema = new JsonObject
            {
                ["type"] = parameter.Type.ToLowerInvariant() switch
                {
                    "int" => "integer",
                    "double" => "number",
                    "bool" => "boolean",
                    _ => "string",
                },
                ["description"] = parameter.Description,
            };
            if (parameter.AllowedValues is { Count: > 0 })
                schema["enum"] = new JsonArray(parameter.AllowedValues
                    .Select(value => (JsonNode?)JsonValue.Create(value)).ToArray());
            if (!string.IsNullOrWhiteSpace(parameter.Default))
                schema["default"] = parameter.Default;
            properties[parameter.Name] = schema;
            if (parameter.Required)
                required.Add(parameter.Name);
        }

        var inputSchema = new JsonObject
        {
            ["type"] = "object",
            ["properties"] = properties,
            ["additionalProperties"] = descriptor.AllowUnspecifiedParameters,
        };
        if (required.Count > 0)
            inputSchema["required"] = required;

        return new McpToolInfo(
            MakeToolName(descriptor.Name, used),
            descriptor.Name,
            catalogDescription ?? (customized ? description! : defaultDescription),
            inputSchema,
            descriptor.Ask,
            defaultDescription,
            customized);
    }
}

/// <summary>One MCP tool schema and its source command.</summary>
public sealed record McpToolInfo(
    string ToolName,
    string CommandName,
    string Description,
    JsonObject InputSchema,
    bool Dangerous,
    string DefaultDescription,
    bool Customized);
