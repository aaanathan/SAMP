using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SAMP.Service;
using Xunit;

namespace SAMP.Tests;

public class PacketParserTests
{
    private static byte[] Ipv4(byte proto, string src, string dst, int sport, int dport, int total = 60)
    {
        var ip = new byte[20 + 20];
        ip[0] = 0x45; ip[2] = (byte)(total >> 8); ip[3] = (byte)total; ip[9] = proto;
        IPAddress.Parse(src).GetAddressBytes().CopyTo(ip, 12);
        IPAddress.Parse(dst).GetAddressBytes().CopyTo(ip, 16);
        ip[20] = (byte)(sport >> 8); ip[21] = (byte)sport; ip[22] = (byte)(dport >> 8); ip[23] = (byte)dport;
        return ip;
    }

    private static byte[] Ethernet(byte[] ip, int etherType = 0x0800, bool vlan = false)
    {
        var head = new List<byte>(new byte[12]);
        if (vlan) { head.AddRange([0x81, 0x00, 0x00, 0x05]); }
        head.Add((byte)(etherType >> 8)); head.Add((byte)etherType);
        return head.Concat(ip).ToArray();
    }

    [Fact]
    public void An_ethernet_ipv4_tcp_frame_gives_addresses_ports_and_size()
    {
        var frame = Ethernet(Ipv4(PacketParser.Tcp, "10.0.0.5", "93.184.216.34", 51000, 443, total: 1500));
        Assert.True(PacketParser.TryParse(PacketParser.LinkEthernet, frame, out var p));
        Assert.Equal(IPAddress.Parse("10.0.0.5"), p.Source);
        Assert.Equal(IPAddress.Parse("93.184.216.34"), p.Destination);
        Assert.Equal(51000, p.SourcePort);
        Assert.Equal(443, p.DestinationPort);
        Assert.Equal(PacketParser.Tcp, p.Protocol);
        Assert.Equal(1500, p.IpLength);
    }

    [Fact]
    public void A_vlan_tag_is_skipped_and_raw_ip_frames_work_too()
    {
        var ip = Ipv4(PacketParser.Udp, "10.0.0.5", "8.8.8.8", 50000, 53);
        Assert.True(PacketParser.TryParse(PacketParser.LinkEthernet, Ethernet(ip, vlan: true), out var v));
        Assert.Equal(53, v.DestinationPort);
        Assert.True(PacketParser.TryParse(PacketParser.LinkRawIp, ip, out var r));
        Assert.Equal(IPAddress.Parse("8.8.8.8"), r.Destination);
        Assert.True(PacketParser.TryParse(PacketParser.LinkRawIpLegacy, ip, out _));
    }

    [Fact]
    public void An_ipv6_udp_frame_is_read()
    {
        var ip = new byte[40 + 8];
        ip[0] = 0x60; ip[5] = 8; ip[6] = PacketParser.Udp;
        IPAddress.Parse("2001:db8::1").GetAddressBytes().CopyTo(ip, 8);
        IPAddress.Parse("2001:db8::2").GetAddressBytes().CopyTo(ip, 24);
        ip[40] = 0xC3; ip[41] = 0x50; ip[42] = 0x01; ip[43] = 0xBB;   // 50000 -> 443
        Assert.True(PacketParser.TryParse(PacketParser.LinkEthernet, Ethernet(ip, 0x86DD), out var p));
        Assert.Equal(IPAddress.Parse("2001:db8::2"), p.Destination);
        Assert.Equal(443, p.DestinationPort);
        Assert.Equal(48, p.IpLength);
    }

    [Fact]
    public void ICMP_has_no_ports_and_junk_or_other_link_types_are_ignored()
    {
        Assert.True(PacketParser.TryParse(PacketParser.LinkEthernet, Ethernet(Ipv4(PacketParser.Icmp, "10.0.0.5", "1.1.1.1", 8, 0)), out var p));
        Assert.Equal(0, p.SourcePort);
        Assert.Equal(0, p.DestinationPort);

        Assert.False(PacketParser.TryParse(PacketParser.LinkEthernet, new byte[5], out _));
        Assert.False(PacketParser.TryParse(PacketParser.LinkEthernet, Ethernet(new byte[30], 0x0806), out _));   // ARP
        Assert.False(PacketParser.TryParse(0, new byte[100], out _));                                           // loopback link type
    }
}

public class FlowAggregatorTests
{
    private static readonly IPAddress Me = IPAddress.Parse("10.0.0.5");

    private static FlowAggregator Make(Func<byte, int, (int, string)>? resolve = null, int max = 20000) =>
        new(ip => ip.Equals(Me), new FakeResolver(resolve ?? ((_, port) => port == 51000 ? (100, @"C:\apps\browser.exe") : (0, ""))), max);

    private sealed class FakeResolver(Func<byte, int, (int, string)> f) : IProcessResolver
    {
        public (int Pid, string Path) Resolve(byte protocol, int localPort) => f(protocol, localPort);
    }

    private static ParsedPacket Out(string dst, int sport, int dport, int len = 100, byte proto = PacketParser.Tcp) =>
        new(Me, IPAddress.Parse(dst), proto, sport, dport, len);

    private static ParsedPacket In(string src, int sport, int dport, int len = 100, byte proto = PacketParser.Tcp) =>
        new(IPAddress.Parse(src), Me, proto, sport, dport, len);

    [Fact]
    public void Both_directions_of_one_conversation_are_one_row_with_bytes_each_way()
    {
        var a = Make();
        a.Add(Out("93.184.216.34", 51000, 443, 200));
        a.Add(In("93.184.216.34", 443, 51000, 1400));
        a.Add(Out("93.184.216.34", 51000, 443, 60));

        var f = Assert.Single(a.Drain());
        Assert.Equal("Out", f.Direction);
        Assert.Equal(443, f.Port);
        Assert.Equal(260, f.BytesOut);
        Assert.Equal(1400, f.BytesIn);
        Assert.Equal(3, f.Packets);
        Assert.Equal(100, f.Pid);
        Assert.Equal(@"C:\apps\browser.exe", f.Path);
    }

    [Fact]
    public void Many_connections_to_one_server_are_one_row_that_counts_connections()
    {
        var a = Make((_, port) => (100, @"C:\apps\browser.exe"));
        for (var port = 52000; port < 52050; port++) a.Add(Out("93.184.216.34", port, 443));
        var f = Assert.Single(a.Drain());
        Assert.Equal(50, f.Connections);
        Assert.Equal(50, f.Packets);
    }

    [Fact]
    public void Someone_connecting_to_this_PC_is_an_incoming_flow_on_the_local_port()
    {
        var a = Make();
        a.Add(In("93.184.216.34", 60000, 3389, 500));
        a.Add(Out("93.184.216.34", 3389, 60000, 300));
        var f = Assert.Single(a.Drain());
        Assert.Equal("In", f.Direction);
        Assert.Equal(3389, f.Port);
        Assert.Equal(500, f.BytesIn);
        Assert.Equal(300, f.BytesOut);
    }

    [Fact]
    public void Different_programs_to_the_same_server_stay_separate()
    {
        var a = Make((_, port) => port == 51000 ? (100, "a.exe") : (200, "b.exe"));
        a.Add(Out("1.2.3.4", 51000, 443));
        a.Add(Out("1.2.3.4", 51001, 443));
        Assert.Equal(2, a.Drain().Count);
    }

    [Fact]
    public void Packets_without_a_known_program_join_the_one_program_that_talked_to_the_same_address()
    {
        var a = Make((_, port) => port == 51000 ? (100, "a.exe") : (0, ""));
        a.Add(Out("1.2.3.4", 51000, 443));
        a.Add(Out("1.2.3.4", 51999, 443, 500));   // the table had not caught up with this connection yet
        var f = Assert.Single(a.Drain());
        Assert.Equal(100, f.Pid);
        Assert.Equal(600, f.BytesOut);
    }

    [Fact]
    public void Unknown_stays_unknown_when_two_programs_could_own_it_and_when_there_is_none()
    {
        var a = Make((_, port) => port == 51000 ? (100, "a.exe") : port == 51001 ? (200, "b.exe") : (0, ""));
        a.Add(Out("1.2.3.4", 51000, 443));
        a.Add(Out("1.2.3.4", 51001, 443));
        a.Add(Out("1.2.3.4", 51999, 443));
        Assert.Equal(3, a.Drain().Count);

        var b = Make((_, _) => (0, ""));
        b.Add(Out("1.2.3.4", 51999, 443));
        Assert.Equal(0, Assert.Single(b.Drain()).Pid);
    }

    [Theory]
    [InlineData("224.0.0.251")]      // mDNS
    [InlineData("255.255.255.255")]  // broadcast
    [InlineData("239.255.255.250")]  // SSDP
    public void Broadcast_and_multicast_chatter_is_not_recorded(string dst)
    {
        var a = Make();
        a.Add(Out(dst, 5353, 5353, proto: PacketParser.Udp));
        Assert.Empty(a.Drain());
    }

    [Fact]
    public void The_PC_talking_to_itself_is_not_recorded_and_the_table_is_bounded()
    {
        var a = Make(max: 3);
        a.Add(new ParsedPacket(Me, Me, PacketParser.Tcp, 1, 2, 10));
        Assert.Empty(a.Drain());

        for (var i = 1; i <= 10; i++) a.Add(Out($"8.8.8.{i}", 51000, 443));
        Assert.Equal(3, a.Drain().Count);
        Assert.Equal(7, a.Overflow);
    }

    [Fact]
    public void Draining_starts_a_fresh_minute()
    {
        var a = Make();
        a.Add(Out("1.2.3.4", 51000, 443));
        Assert.Single(a.Drain());
        Assert.Empty(a.Drain());
    }
}

public class NetFlowRecorderTests : IDisposable
{
    private readonly ApiEnv _env = new();
    private readonly DnsNameCache _names = new();

    public void Dispose() => _env.Dispose();

    private NetFlowRecorder Recorder()
    {
        var rules = new NetBlockRecorder(_env.Log, _env.E.Settings, _env.E.Clock, _names, () => true, () => "10.0.0.0/8", @"C:\Windows");
        return new NetFlowRecorder(_env.Log, rules, _names, () => _env.E.Clock.UtcNow);
    }

    private static FlowRecord Flow(string path = @"C:\apps\browser.exe", string ip = "93.184.216.34", int port = 443, long outB = 100, long inB = 900)
    {
        var f = new FlowRecord { Protocol = PacketParser.Tcp, Direction = "Out", Remote = IPAddress.Parse(ip), Port = port, Pid = 7, Path = path, BytesOut = outB, BytesIn = inB, Packets = 5 };
        f.NoteLocalPort(50000);
        return f;
    }

    private List<JsonElement> Rows(string kind = "allowed") =>
        NetworkActivity.Recent(_env.Log, null, null, 5000, kind).Select(r => JsonSerializer.SerializeToElement(r)).ToList();

    [Fact]
    public void A_flow_becomes_a_readable_allowed_row_with_the_host_name()
    {
        _names.Add("example.com", ["93.184.216.34"], _env.E.Clock.UtcNow);
        Assert.Equal(1, Recorder().Write([Flow()]));

        var row = Assert.Single(Rows());
        Assert.Equal("browser.exe", row.GetProperty("process").GetString());
        Assert.Equal("Allowed", row.GetProperty("result").GetString());
        Assert.Equal("Out", row.GetProperty("direction").GetString());
        Assert.Equal("example.com", row.GetProperty("hostname").GetString());
        Assert.Equal("TCP", row.GetProperty("protocol").GetString());
        Assert.Equal(100, row.GetProperty("bytesOut").GetInt64());
        Assert.Equal(900, row.GetProperty("bytesIn").GetInt64());
        Assert.Equal(1, row.GetProperty("count").GetInt32());
    }

    [Fact]
    public void Windows_own_flows_are_left_out_until_the_policy_says_otherwise()
    {
        var r = Recorder();
        Assert.Equal(0, r.Write([Flow(path: @"C:\Windows\System32\svchost.exe")]));
        Assert.Equal(0, r.Write([Flow(path: "System")]));
        Assert.Empty(Rows());

        _env.E.Settings.Set(SAMP.Core.SettingKeys.NetLogWindowsTraffic, "1");
        Assert.Equal(1, r.Write([Flow(path: @"C:\Windows\System32\svchost.exe")]));
        Assert.True(Assert.Single(Rows()).GetProperty("windowsTraffic").GetBoolean());
    }

    [Fact]
    public void A_flow_with_an_unknown_program_is_kept_and_named_unknown()
    {
        Recorder().Write([Flow(path: "")]);
        Assert.Equal("(unknown)", Assert.Single(Rows()).GetProperty("process").GetString());
    }

    [Fact]
    public void A_burst_keeps_the_biggest_flows_and_adds_up_the_rest()
    {
        var flows = Enumerable.Range(1, NetFlowRecorder.MaxRowsPerFlush + 20)
            .Select(i => Flow(ip: $"8.{i / 250}.{i % 250}.1", outB: i, inB: 0)).ToList();
        var written = Recorder().Write(flows);
        Assert.Equal(NetFlowRecorder.MaxRowsPerFlush + 1, written);

        var other = Rows().Single(r => r.GetProperty("process").GetString() == "(other flows)");
        Assert.Equal(20, other.GetProperty("count").GetInt32());
        Assert.Equal(Enumerable.Range(1, 20).Sum(), other.GetProperty("bytesOut").GetInt64());   // the 20 smallest
    }

    [Fact]
    public void The_page_can_ask_for_allowed_blocked_or_both()
    {
        var blocking = new NetBlockRecorder(_env.Log, _env.E.Settings, _env.E.Clock, _names, () => true, () => "10.0.0.0/8", @"C:\Windows");
        blocking.Record(new NetAttempt(_env.E.Clock.UtcNow, 1, @"C:\apps\x.exe", "1.1.1.1", 443, "TCP"));
        Recorder().Write([Flow()]);

        Assert.Equal("Allowed", Assert.Single(Rows("allowed")).GetProperty("result").GetString());
        Assert.Equal("Blocked", Assert.Single(Rows("blocked")).GetProperty("result").GetString());
        Assert.Equal(2, Rows("all").Count);
    }

    [Fact]
    public void Flows_do_not_flood_the_device_log_page()
    {
        Recorder().Write([Flow()]);
        _env.Log.Append("device.connected", new { name = "Stick" });

        Assert.Contains(_env.Log.Query(null, null, 100), r => r.EventType == NetFlowRecorder.EventType);
        var page = _env.Log.Query(null, null, 100, [NetFlowRecorder.EventType]);
        Assert.DoesNotContain(page, r => r.EventType == NetFlowRecorder.EventType);
        Assert.Contains(page, r => r.EventType == "device.connected");
    }
}

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public class NetworkLogHostTests : IDisposable
{
    private readonly ApiEnv _env = new();
    public void Dispose() => _env.Dispose();

    [Fact]
    public void The_host_can_create_every_network_log_worker()
    {
        // A missing registration makes the whole service stop at start, and no other test notices (it happened once).
        var services = new ServiceCollection();
        services.AddLogging();
        NetworkLogRegistration.Add(services, _env.Log, _env.E.Settings, _env.E.Clock, _env.Internet, new CaptureStatus());
        using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });

        var hosted = provider.GetServices<IHostedService>().ToList();
        Assert.Contains(hosted, h => h is NetworkLogWorker);
        Assert.Contains(hosted, h => h is PacketCaptureWorker);
    }
}
