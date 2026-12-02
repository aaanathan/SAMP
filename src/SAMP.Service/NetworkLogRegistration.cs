using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SAMP.Core;
using SAMP.Logging;
using SAMP.Usb;

namespace SAMP.Service;

/// <summary>
/// Everything the network log needs, registered in one place so a test can build the same container the service uses and
/// check that the host can create every worker (a missing registration stops the whole service at start).
/// </summary>
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public static class NetworkLogRegistration
{
    public static void Add(IServiceCollection services, DeviceLog log, ISettingsStore settings, IClock clock, InternetAccessManager internet, CaptureStatus status)
    {
        services.TryAddSingleton(log);
        services.TryAddSingleton(internet);
        services.TryAddSingleton(settings);
        services.TryAddSingleton(clock);

        services.AddSingleton<DnsNameCache>();
        services.AddSingleton(sp => new NetBlockRecorder(log, settings, clock, sp.GetRequiredService<DnsNameCache>(),
            () => internet.IsEnabled && internet.GetStatus().IsBlocked, internet.GetAllowedNetworksText));
        services.AddSingleton(status);
        services.AddSingleton<LocalAddresses>();
        services.AddSingleton<IProcessResolver, WindowsProcessResolver>();
        services.AddSingleton(sp => new FlowAggregator(sp.GetRequiredService<LocalAddresses>().IsLocal, sp.GetRequiredService<IProcessResolver>()));
        services.AddSingleton(sp => new NetFlowRecorder(log, sp.GetRequiredService<NetBlockRecorder>(), sp.GetRequiredService<DnsNameCache>(), () => clock.UtcNow));

        services.AddHostedService<NetworkLogWorker>();
        services.AddHostedService<PacketCaptureWorker>();
    }
}
