namespace BwSshAgent.Linux.Services;

public enum NotificationSeverity
{
    Info,
    Success,
    Warning,
    Error,
}

public sealed record AppNotification(
    string Title,
    string Message,
    NotificationSeverity Severity,
    DateTimeOffset Timestamp);

public interface INotificationSink
{
    void Notify(AppNotification notification);
}

/// <summary>
/// In-memory notification hub used by the Avalonia window to show an in-window
/// toast/banner and update the window title. Notifications never contain
/// secrets, tokens or key material.
/// </summary>
public sealed class NotificationCenter : INotificationSink
{
    private readonly object _gate = new();
    private AppNotification? _latest;

    public event Action<AppNotification>? Notified;

    public AppNotification? Latest
    {
        get
        {
            lock (_gate)
            {
                return _latest;
            }
        }
    }

    public void Notify(AppNotification notification)
    {
        ArgumentNullException.ThrowIfNull(notification);
        lock (_gate)
        {
            _latest = notification;
        }
        Notified?.Invoke(notification);
    }
}
