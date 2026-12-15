using System.Collections.ObjectModel;
using System.Globalization;
using BwSshAgent.Linux.Models;
using BwSshAgent.Linux.Rpc;
using BwSshAgent.Linux.Services;

namespace BwSshAgent.Linux.ViewModels;

public sealed class DeviceEventItemViewModel
{
    public DeviceEventItemViewModel(DeviceLifecycleEvent item)
    {
        Item = item;
    }

    public DeviceLifecycleEvent Item { get; }
    public string EventId => Item.EventId;
    public string EventType => Item.EventType;
    public string Actor => Item.Actor;
    public string Reason => Item.Reason;
    public string EventTimeText => FormatTimestamp(Item.EventTime);
    public string RecordedAtText => FormatTimestamp(Item.RecordedAt);
    public string RequestIdText => string.IsNullOrWhiteSpace(Item.RequestId) ? "—" : Item.RequestId!;

    public string DetailsText
    {
        get
        {
            var details = Item.Details;
            if (details is null)
            {
                return "—";
            }
            var parts = new List<string>();
            if (!string.IsNullOrWhiteSpace(details.ClientType)) parts.Add($"client_type={details.ClientType}");
            if (!string.IsNullOrWhiteSpace(details.Platform)) parts.Add($"platform={details.Platform}");
            if (!string.IsNullOrWhiteSpace(details.Hostname)) parts.Add($"hostname={details.Hostname}");
            if (details.ApprovalCapable is not null) parts.Add($"approval_capable={details.ApprovalCapable.Value.ToString().ToLowerInvariant()}");
            if (details.ApproverTokenTtlSeconds is not null) parts.Add($"approver_token_ttl_seconds={details.ApproverTokenTtlSeconds}");
            if (details.LastSeenAt is not null) parts.Add($"last_seen_at={FormatTimestamp(details.LastSeenAt.Value)}");
            if (details.LastApprovalAt is not null) parts.Add($"last_approval_at={FormatTimestamp(details.LastApprovalAt.Value)}");
            if (details.ApprovalRevokedAt is not null) parts.Add($"approval_revoked_at={FormatTimestamp(details.ApprovalRevokedAt.Value)}");
            if (!string.IsNullOrWhiteSpace(details.RevocationReason)) parts.Add($"revocation_reason={details.RevocationReason}");
            if (!string.IsNullOrWhiteSpace(details.RevokedBy)) parts.Add($"revoked_by={details.RevokedBy}");
            return parts.Count == 0 ? "—" : string.Join(" · ", parts);
        }
    }

    public string SummaryText =>
        $"{EventType} · {EventTimeText} · actor {Actor} · {Reason}";

    private static string FormatTimestamp(DateTimeOffset timestamp) =>
        timestamp.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);
}

/// <summary>
/// Read-only device lifecycle event history (device.events RPC). Empty streams
/// are a valid state; the client never writes heartbeat/status/lifecycle events.
/// </summary>
public sealed class DeviceEventsViewModel : ViewModelBase
{
    public const string EmptyStateText = "No device lifecycle events.";

    private readonly IDaemonRpcClient _client;
    private bool _isBusy;
    private string _stateText = "Loading";
    private string _errorText = "";
    private string? _nextCursor;
    private DateTimeOffset? _serverTime;

    public DeviceEventsViewModel(IDaemonRpcClient client, IUiDispatcher? uiDispatcher = null)
        : base(uiDispatcher)
    {
        _client = client;
        Events = new UiBoundObservableCollection<DeviceEventItemViewModel>(Ui);
    }

    public ObservableCollection<DeviceEventItemViewModel> Events { get; }

    public bool IsBusy
    {
        get => _isBusy;
        private set => SetProperty(ref _isBusy, value);
    }

    public string StateText
    {
        get => _stateText;
        private set => SetProperty(ref _stateText, value);
    }

    public string ErrorText
    {
        get => _errorText;
        private set => SetProperty(ref _errorText, value);
    }

    public string? NextCursor
    {
        get => _nextCursor;
        private set
        {
            if (SetProperty(ref _nextCursor, value))
            {
                OnPropertyChanged(nameof(HasMore));
                OnPropertyChanged(nameof(NextCursorText));
            }
        }
    }

    public bool HasMore => !string.IsNullOrWhiteSpace(NextCursor);
    public string NextCursorText => string.IsNullOrWhiteSpace(NextCursor) ? "none" : NextCursor!;

    public DateTimeOffset? ServerTime
    {
        get => _serverTime;
        private set => SetProperty(ref _serverTime, value);
    }

    public void SetUnavailable(string stateText, string? errorText = null) => Ui.Invoke(() =>
    {
        Events.Clear();
        NextCursor = null;
        StateText = stateText;
        ErrorText = errorText ?? "";
    });

    public async Task<bool> RefreshAsync(CancellationToken cancellationToken = default)
    {
        await Ui.InvokeAsync(() => IsBusy = true).ConfigureAwait(false);
        try
        {
            var result = await _client.CallAsync<DeviceLifecycleEventList>(
                    "device.events",
                    new DeviceEventsParams { Limit = 50 },
                    cancellationToken)
                .ConfigureAwait(false);
            await Ui.InvokeAsync(() =>
            {
                Events.Clear();
                foreach (var item in result.Items)
                {
                    Events.Add(new DeviceEventItemViewModel(item));
                }
                NextCursor = result.NextCursor;
                ServerTime = result.ServerTime;
                StateText = Events.Count == 0 ? EmptyStateText : "Ready";
                ErrorText = "";
            }).ConfigureAwait(false);
            return true;
        }
        catch (DaemonRpcException ex)
        {
            var message = DescribeError("Device events", ex);
            await Ui.InvokeAsync(() =>
            {
                Events.Clear();
                NextCursor = null;
                StateText = "Error";
                ErrorText = message;
            }).ConfigureAwait(false);
            return false;
        }
        finally
        {
            await Ui.InvokeAsync(() => IsBusy = false).ConfigureAwait(false);
        }
    }

    public async Task<bool> LoadMoreAsync(CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(NextCursor))
        {
            return false;
        }
        var cursor = NextCursor;
        await Ui.InvokeAsync(() => IsBusy = true).ConfigureAwait(false);
        try
        {
            var result = await _client.CallAsync<DeviceLifecycleEventList>(
                    "device.events",
                    new DeviceEventsParams { Cursor = cursor, Limit = 50 },
                    cancellationToken)
                .ConfigureAwait(false);
            await Ui.InvokeAsync(() =>
            {
                var existing = Events.Select(e => e.EventId).ToHashSet(StringComparer.OrdinalIgnoreCase);
                foreach (var item in result.Items)
                {
                    if (existing.Add(item.EventId))
                    {
                        Events.Add(new DeviceEventItemViewModel(item));
                    }
                }
                NextCursor = result.NextCursor;
                ServerTime = result.ServerTime;
                StateText = Events.Count == 0 ? EmptyStateText : "Ready";
                ErrorText = "";
            }).ConfigureAwait(false);
            return true;
        }
        catch (DaemonRpcException ex)
        {
            var message = DescribeError("Device events page", ex);
            await Ui.InvokeAsync(() => ErrorText = message).ConfigureAwait(false);
            return false;
        }
        finally
        {
            await Ui.InvokeAsync(() => IsBusy = false).ConfigureAwait(false);
        }
    }

    public static string DescribeError(string operation, DaemonRpcException ex) =>
        RpcErrorMapper.DescribeDeviceEvents(operation, ex);

}
