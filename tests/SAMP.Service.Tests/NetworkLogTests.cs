using System.Text.Json;
using SAMP.Core;
using SAMP.Logging;
using SAMP.Service;
using Xunit;

namespace SAMP.Tests;

public class NetworkLogTests : IDisposable
{
    private const string Win = @"C:\Windows";
    private readonly ApiEnv _env = new();
    private readonly DnsNameCache _names = new();
    private bool _blocking = true;

    private NetBlockRecorder Recorder() => new(_env.Log, _env.E.Settings, _env.E.Clock, _names, () => _blocking,
        () => "10.0.0.0/8\n192.168.0.0/16", Win);

    private NetAttempt Attempt(string app = @"C:\Program Files\Browser\browser.exe", string ip = "142.250.1.1", int port = 443) =>
        new(_env.E.Clock.UtcNow, 100, app, ip, port, "TCP");

    private List<JsonElement> Rows() =>
        NetworkActivity.Recent(_env.Log, null, null, 1000).Select(r => JsonSerializer.SerializeToElement(r)).ToList();

    public void Dispose() => _env.Dispose();

    [Fact]
    public void A_blocked_public_connection_is_recorded_with_the_host_name_Windows_just_looked_up()
    {
        _names.Add("www.example.com.", ["142.250.1.1"], _env.E.Clock.UtcNow);
        Assert.True(Recorder().Record(Attempt()));

        var row = Assert.Single(Rows());
        Assert.Equal("browser.exe", row.GetProperty("process").GetString());
        Assert.Equal("142.250.1.1", row.GetProperty("remoteIp").GetString());
        Assert.Equal(443, row.GetProperty("remotePort").GetInt32());
        Assert.Equal("www.example.com", row.GetProperty("hostname").GetString());
        Assert.Equal(1, row.GetProperty("count").GetInt32());
    }

    [Fact]
    public void Without_a_DNS_answer_the_host_name_is_empty_and_the_address_is_still_logged()
    {
        Recorder().Record(Attempt());
        Assert.Equal("", Assert.Single(Rows()).GetProperty("hostname").GetString());
    }

    [Theory]
    [InlineData("10.1.2.3")]        // the Admin's allowed private range
    [InlineData("192.168.1.20")]
    [InlineData("169.254.10.10")]   // APIPA is always reachable
    [InlineData("127.0.0.1")]
    [InlineData("239.255.255.250")] // multicast
    [InlineData("fe80::1")]         // IPv6 link-local
    public void Connections_the_internet_block_does_not_cover_are_not_recorded(string ip)
    {
        Assert.False(Recorder().Record(Attempt(ip: ip)));
        Assert.Empty(Rows());
    }

    [Fact]
    public void Nothing_is_recorded_while_the_internet_is_not_blocked()
    {
        _blocking = false;
        Assert.False(Recorder().Record(Attempt()));
        Assert.Empty(Rows());
    }

    [Fact]
    public void Windows_own_traffic_is_hidden_until_the_policy_says_to_record_it()
    {
        var r = Recorder();
        Assert.False(r.Record(Attempt(app: @"C:\Windows\System32\svchost.exe")));
        Assert.False(r.Record(Attempt(app: "System", ip: "20.1.1.1")));
        Assert.Empty(Rows());

        _env.E.Settings.Set(SettingKeys.NetLogWindowsTraffic, "1");
        Assert.True(r.Record(Attempt(app: @"C:\Windows\System32\svchost.exe")));
        var row = Assert.Single(Rows());
        Assert.True(row.GetProperty("windowsTraffic").GetBoolean());

        _env.E.Settings.Set(SettingKeys.NetLogWindowsTraffic, "0");
        Assert.False(r.Record(Attempt(app: @"C:\Windows\explorer.exe", ip: "20.2.2.2")));
    }

    [Fact]
    public void Repeats_within_a_minute_are_folded_into_the_next_row_as_a_count()
    {
        var r = Recorder();
        Assert.True(r.Record(Attempt()));
        _env.E.Clock.Advance(TimeSpan.FromSeconds(5));
        Assert.False(r.Record(Attempt()));
        Assert.False(r.Record(Attempt()));
        Assert.Single(Rows());

        _env.E.Clock.Advance(NetBlockRecorder.FoldWindow);
        Assert.True(r.Record(Attempt()));
        var newest = Rows()[0];
        Assert.Equal(3, newest.GetProperty("count").GetInt32());   // this attempt plus the 2 folded ones
    }

    [Fact]
    public void A_burst_of_different_connections_is_capped_and_the_next_row_says_how_many_were_skipped()
    {
        var r = Recorder();
        for (var i = 0; i < NetBlockRecorder.MaxRowsPerMinute + 5; i++)
            r.Record(Attempt(ip: $"8.8.{i / 250}.{i % 250 + 1}"));
        Assert.Equal(NetBlockRecorder.MaxRowsPerMinute, Rows().Count);

        _env.E.Clock.Advance(TimeSpan.FromMinutes(1));
        Assert.True(r.Record(Attempt(ip: "9.9.9.9")));
        Assert.Equal(5, Rows()[0].GetProperty("skippedEarlier").GetInt32());
    }

    [Fact]
    public void The_page_query_respects_the_date_range_and_returns_newest_first()
    {
        var r = Recorder();
        r.Record(Attempt(ip: "1.1.1.1"));
        _env.E.Clock.Advance(TimeSpan.FromDays(2));
        r.Record(Attempt(ip: "2.2.2.2"));

        var all = Rows();
        Assert.Equal("2.2.2.2", all[0].GetProperty("remoteIp").GetString());
        Assert.Equal("1.1.1.1", all[1].GetProperty("remoteIp").GetString());

        var recent = NetworkActivity.Recent(_env.Log, _env.E.Clock.UtcNow.AddHours(-1), null, 100);
        Assert.Single(recent);
    }

    [Fact]
    public void The_DNS_cache_forgets_old_answers_and_stays_bounded()
    {
        var cache = new DnsNameCache(capacity: 8, ttl: TimeSpan.FromMinutes(10));
        var t0 = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        cache.Add("a.example", ["1.1.1.1"], t0);
        Assert.Equal("a.example", cache.Lookup("1.1.1.1", t0.AddMinutes(9)));
        Assert.Null(cache.Lookup("1.1.1.1", t0.AddMinutes(11)));

        for (var i = 0; i < 50; i++) cache.Add($"h{i}.example", [$"5.5.5.{i}"], t0.AddSeconds(i));
        Assert.Equal("h49.example", cache.Lookup("5.5.5.49", t0.AddSeconds(60)));
    }
}
