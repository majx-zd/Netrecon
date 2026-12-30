using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace NetRecon.UI.Services.Vendors;

/// <summary>Small JSON-over-HTTPS client with a cookie jar, used by the controller / cloud connectors.</summary>
public sealed class VendorHttp : IDisposable
{
    private readonly HttpClient _http;
    public CookieContainer Cookies { get; } = new();
    public Uri Base { get; }
    public Dictionary<string, string> Headers { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HttpResponseMessage? Last { get; private set; }

    public VendorHttp(string baseUrl, bool acceptSelfSigned, int timeoutSeconds = 20)
    {
        Base = new Uri(baseUrl.TrimEnd('/') + "/");
        var h = new HttpClientHandler { CookieContainer = Cookies, UseCookies = true, AllowAutoRedirect = false };
        if (acceptSelfSigned) h.ServerCertificateCustomValidationCallback = (_, _, _, _) => true;
        _http = new HttpClient(h) { Timeout = TimeSpan.FromSeconds(timeoutSeconds) };
        _http.DefaultRequestHeaders.Add("Accept", "application/json");
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("NetRecon/0.18");
    }

    /// <summary>Normalises what the user typed ("192.168.1.1", "ctrl:8443", "https://x") into a base URL.</summary>
    public static string BaseUrl(string host, int port, int defaultPort, string scheme = "https")
    {
        host = (host ?? "").Trim().TrimEnd('/');
        if (host.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || host.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) return host;
        bool hasPort = host.Contains(':') && !host.Contains("::") && int.TryParse(host[(host.LastIndexOf(':') + 1)..], out _);
        if (!hasPort)
        {
            var p = port > 0 ? port : defaultPort;
            if (!(p == 443 && scheme == "https") && !(p == 80 && scheme == "http")) host += ":" + p;
        }
        return $"{scheme}://{host}";
    }

    public async Task<(int code, JsonNode? json, string text)> SendAsync(HttpMethod method, string path, object? body = null, string? form = null, CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(method, new Uri(Base, path.TrimStart('/')));
        foreach (var kv in Headers) req.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
        if (body is not null)
            req.Content = new StringContent(body is JsonNode jn ? jn.ToJsonString() : System.Text.Json.JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        else if (form is not null)
            req.Content = new StringContent(form, Encoding.UTF8, "application/x-www-form-urlencoded");
        var resp = await _http.SendAsync(req, ct);
        Last = resp;
        var text = await resp.Content.ReadAsStringAsync(ct);
        JsonNode? json = null;
        if (text.Length > 0 && (text.TrimStart().StartsWith("{") || text.TrimStart().StartsWith("[")))
            try { json = JsonNode.Parse(text); } catch { }
        return ((int)resp.StatusCode, json, text);
    }

    public Task<(int code, JsonNode? json, string text)> GetAsync(string path, CancellationToken ct = default) => SendAsync(HttpMethod.Get, path, ct: ct);
    public Task<(int code, JsonNode? json, string text)> PostAsync(string path, object? body, CancellationToken ct = default) => SendAsync(HttpMethod.Post, path, body, ct: ct);

    public string? Header(string name) =>
        Last is null ? null : Last.Headers.TryGetValues(name, out var v) ? v.FirstOrDefault() : null;

    public void Dispose() => _http.Dispose();

    // ------------------------------------------------------------------ JSON helpers shared by the connectors
    public static string S(JsonNode? o, string k) => o is JsonObject jo && jo[k] is JsonNode v ? v is JsonValue jv && jv.TryGetValue<string>(out var s) ? s : v.ToJsonString().Trim('"') : "";
    public static double D(JsonNode? o, string k)
    {
        if (o is not JsonObject jo || jo[k] is not JsonValue v) return 0;
        if (v.TryGetValue<double>(out var d)) return d;
        if (v.TryGetValue<long>(out var l)) return l;
        if (v.TryGetValue<bool>(out var b)) return b ? 1 : 0;
        return double.TryParse(v.ToString(), System.Globalization.NumberStyles.Any, System.Globalization.CultureInfo.InvariantCulture, out d) ? d : 0;
    }
    public static bool? B(JsonNode? o, string k)
    {
        if (o is not JsonObject jo || jo[k] is not JsonValue v) return null;
        if (v.TryGetValue<bool>(out var b)) return b;
        if (v.TryGetValue<long>(out var l)) return l != 0;
        var s = v.ToString().ToLowerInvariant();
        return s is "true" or "up" or "yes" or "1" or "connected" ? true : s is "false" or "down" or "no" or "0" ? false : null;
    }
    public static IEnumerable<JsonObject> Arr(JsonNode? n) => (n as JsonArray ?? new JsonArray()).OfType<JsonObject>();

    public static string SpeedText(double mbps) => mbps switch
    {
        <= 0 => "", < 100 => "10M", < 1000 => "100M", < 2500 => "1G", < 5000 => "2.5G", < 10000 => "5G", < 25000 => "10G", < 40000 => "25G", < 100000 => "40G", _ => "100G",
    };

    public static string NormMac(string mac)
    {
        var hex = new string((mac ?? "").Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
        if (hex.Length != 12) return (mac ?? "").ToUpperInvariant();
        return string.Join(":", Enumerable.Range(0, 6).Select(i => hex.Substring(i * 2, 2)));
    }

    public static string Uptime(double seconds)
    {
        if (seconds <= 0) return "";
        var t = TimeSpan.FromSeconds(seconds);
        return t.TotalDays >= 1 ? $"up {(int)t.TotalDays}d {t.Hours}h" : $"up {t.Hours}h {t.Minutes}m";
    }
}

public sealed class VendorException : Exception
{
    public VendorException(string message) : base(message) { }
}
