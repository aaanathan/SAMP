using SAMP.Core;

namespace SAMP.Usb;

/// <summary>A short message for the person at the PC, for example "The internet is now blocked."</summary>
public sealed record NetNotice(long Id, DateTime TimestampUtc, string Text);

/// <summary>
/// The last few "the internet was blocked" notices, in memory (same idea as <see cref="BlockAlertBuffer"/>). The app polls this and shows
/// a Windows notification. Nothing is persisted: after a service restart ids start again from 1, which the app notices and does not replay.
/// </summary>
public sealed class NetNoticeBuffer(IClock clock, int capacity = 20)
{
    private readonly object _lock = new();
    private readonly List<NetNotice> _items = new();
    private long _last;

    public long LatestId { get { lock (_lock) return _last; } }

    public void Add(string text)
    {
        lock (_lock)
        {
            _items.Add(new NetNotice(++_last, clock.UtcNow, text));
            if (_items.Count > capacity) _items.RemoveRange(0, _items.Count - capacity);
        }
    }

    /// <summary>Notices with an id greater than <paramref name="afterId"/>, oldest first.</summary>
    public IReadOnlyList<NetNotice> Since(long afterId)
    {
        lock (_lock) return _items.Where(n => n.Id > afterId).ToList();
    }
}
