using System.Windows;
using System.Windows.Controls;
using iCloudKitExtractor.Models;
using iCloudKitExtractor.Services;
using iCloudKitExtractor.Services.Escrow;

namespace iCloudKitExtractor;

/// <summary>
/// Scheda Backup — download selettivo per App.
/// "Select apps…" legge i domini dello snapshot selezionato dai record <c>N:</c>
/// (nome + conteggi, nessun fileList) e l'utente spunta a mano i domini da scaricare;
/// il set finisce in <see cref="DownloadJob.DomainFilter"/> per ogni snapshot della catena.
/// </summary>
public partial class MainWindow
{
    /// <summary>Null = backup completo (nessun filtro).</summary>
    private HashSet<string>? _selectedAppDomains;

    /// <summary><see cref="BackupDevice.DeviceUuid"/> a cui appartiene la selezione.</summary>
    private string? _selectedAppDomainsDeviceId;

    /// <summary>Copia del filtro per il device in download; null se nessuna selezione valida.</summary>
    private HashSet<string>? ResolveAppDomainFilterFor(BackupDevice device)
    {
        if (_selectedAppDomains is not { Count: > 0 })
            return null;
        if (!string.Equals(_selectedAppDomainsDeviceId, device.DeviceUuid, StringComparison.Ordinal))
        {
            ClearAppSelection();
            return null;
        }

        return new HashSet<string>(_selectedAppDomains, StringComparer.Ordinal);
    }

    /// <summary>La selezione vale per un solo device: cambiando device si torna a "tutti".</summary>
    private void ResetAppSelectionIfDeviceChanged()
    {
        if (_selectedAppDomains is null)
            return;
        // Refresh elenco: SelectedItem transitoriamente null → non azzerare.
        if (DevicesGrid.SelectedItem is not BackupDevice current)
            return;
        if (!string.Equals(current.DeviceUuid, _selectedAppDomainsDeviceId, StringComparison.Ordinal))
            ClearAppSelection();
    }

    private void ClearAppSelection()
    {
        _selectedAppDomains = null;
        _selectedAppDomainsDeviceId = null;
        UpdateSelectedAppsUi();
    }

    private void UpdateSelectedAppsUi()
    {
        if (SelectedAppsText is null || ClearAppsButton is null)
            return;
        var n = _selectedAppDomains?.Count ?? 0;
        SelectedAppsText.Text = n == 0
            ? "Apps: all domains"
            : $"Apps: {n:N0} domains selected";
        SelectedAppsText.ToolTip = n == 0
            ? null
            : string.Join(Environment.NewLine,
                _selectedAppDomains!.OrderBy(static d => d, StringComparer.Ordinal));
        ClearAppsButton.Visibility = n == 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    private void ClearAppsButton_Click(object sender, RoutedEventArgs e)
    {
        ClearAppSelection();
        AppendDownloadLog("App selection cleared — full backup download.");
    }

    private async void SelectAppsButton_Click(object sender, RoutedEventArgs e)
    {
        const string title = "Select apps";
        if (_downloadBusy)
            return;

        if (_session is null)
        {
            MessageBox.Show(this, "Session not active.", title, MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (DevicesGrid.SelectedItem is not BackupDevice device || device.Snapshots.Count == 0)
        {
            MessageBox.Show(this, "Select a device with at least one snapshot.", title, MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (SnapshotsGrid.SelectedItem is not BackupSnapshot snapshot)
        {
            MessageBox.Show(this, "Select the snapshot to read the app list from.", title, MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var session = _session;
        var outputRoot = OutputFolderTextBox.Text.Trim();
        IReadOnlyList<BackupDomainInfo> domains;
        try
        {
            _downloadBusy = true;
            DownloadButton.IsEnabled = false;
            SelectAppsButton.IsEnabled = false;
            DownloadProgressBar.IsIndeterminate = true;
            _lastDownloadProgressStatus = "Reading snapshot domains (N: records)…";
            DownloadStatusText.Text = _lastDownloadProgressStatus;
            AppendDownloadLog(
                $"Domain scan: snapshot {snapshot.DateLabel} ({snapshot.ShortUuid}) — names and counts only");

            // Creati sul thread UI: i callback tornano sul dispatcher.
            var progress = new Progress<DownloadProgressReport>(r =>
            {
                if (string.IsNullOrWhiteSpace(r.Status))
                    return;
                _lastDownloadProgressStatus = r.Status;
                DownloadStatusText.Text = r.Status;
            });
            IProgress<string> scanLog = new Progress<string>(PostDownloadLogFromWorker);

            IkeLogOptions.SetQuiet(QuietLogCheckBox.IsChecked == true);
            SyncPersistRunLogsFromUi();
            SyncFgObserveFromUi();
            SyncDiskDumpFromUi();
            WireOrchestratorCallbacks(Orchestrator);

            // Stesso preludio KeySet PCS del download: resta in sessione per il download successivo.
            var pcsDir = EscrowPcsSession.ResolvePcsKeysDirectory(
                DecryptOutputTextBox.Text.Trim(),
                session.PcsKeysDirectory,
                outputRoot);
            System.IO.Directory.CreateDirectory(pcsDir);
            var iCsc = ResolveEscrowIcsc();
            EscrowSmsOptions? sms = EscrowSmsVariantCheckBox.IsChecked == true
                ? new EscrowSmsOptions(
                    Enabled: true,
                    SmsChallengeCode: EscrowSmsCodeBox.Text,
                    RequestSmsChallenge: EscrowRequestSmsCheckBox.IsChecked == true)
                : null;

            domains = await Task.Run(
                async () =>
                {
                    var ensure = await EscrowPcsSession.EnsureKeySetAsync(
                        session, Http, pcsDir, iCsc, sms, scanLog).ConfigureAwait(false);
                    scanLog.Report(
                        ensure.Success
                            ? $"PCS KeySet: presente ({session.PcsEscrowedKeySet?.Length ?? 0} B) ← {ensure.Source}"
                            : $"PCS KeySet: missing — {ensure.Message} (domain scan continues)");

                    return await Orchestrator.ScanSnapshotDomainsAsync(
                        session, device, snapshot, outputRoot, progress, scanLog)
                        .ConfigureAwait(false);
                });
        }
        catch (Exception ex)
        {
            var shown = FlattenDownloadException(ex);
            AppendDownloadLog($"Domain scan error: {shown.GetType().Name}: {shown.Message}");
            if (shown.InnerException is not null)
                AppendDownloadLog($"  inner: {shown.InnerException.GetType().Name}: {shown.InnerException.Message}");
            MessageBox.Show(this, shown.Message, title, MessageBoxButton.OK, MessageBoxImage.Error);
            return;
        }
        finally
        {
            _downloadBusy = false;
            DownloadProgressBar.IsIndeterminate = false;
            UpdateDownloadButtonState();
        }

        if (domains.Count == 0)
        {
            const string none =
                "No Domain records with a per-domain file list were found in this snapshot " +
                "(classic M: catalog, or the N: records could not be read). " +
                "Selective app download is not available for it.";
            AppendDownloadLog("Domain scan: " + none);
            _lastDownloadProgressStatus = "Domain scan: no domains";
            DownloadStatusText.Text = _lastDownloadProgressStatus;
            MessageBox.Show(this, none, title, MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        RecordCaseOp("backup", "domain-scan",
            $"{domains.Count} domains, snapshot {snapshot.ShortUuid}");

        var preselected =
            string.Equals(_selectedAppDomainsDeviceId, device.DeviceUuid, StringComparison.Ordinal)
                ? _selectedAppDomains
                : null;
        var picked = ShowAppDomainPicker(domains, snapshot, preselected);
        if (picked is null)
            return; // Cancel: selezione precedente invariata.

        if (picked.Count == 0)
        {
            ClearAppSelection();
            AppendDownloadLog("App selection empty — full backup download.");
            return;
        }

        _selectedAppDomains = picked;
        _selectedAppDomainsDeviceId = device.DeviceUuid;
        UpdateSelectedAppsUi();
        AppendDownloadLog(
            $"App selection: {picked.Count:N0} domains → " +
            string.Join(", ", picked.OrderBy(static d => d, StringComparer.Ordinal)));
        _lastDownloadProgressStatus = $"Apps: {picked.Count:N0} domains selected — press Download";
        DownloadStatusText.Text = _lastDownloadProgressStatus;
    }

    /// <summary>
    /// Dialog modale con un checkbox per dominio. Ritorna null su Cancel,
    /// altrimenti i nomi dominio spuntati (anche vuoto = nessun filtro).
    /// </summary>
    private HashSet<string>? ShowAppDomainPicker(
        IReadOnlyList<BackupDomainInfo> domains,
        BackupSnapshot snapshot,
        IReadOnlySet<string>? preselected)
    {
        var dlg = new Window
        {
            Title = $"Select apps — snapshot {snapshot.DateLabel} ({snapshot.ShortUuid})",
            Owner = this,
            Width = 820,
            Height = 660,
            MinWidth = 560,
            MinHeight = 380,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            ShowInTaskbar = false,
        };

        var root = new Grid { Margin = new Thickness(16) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var appCount = domains.Count(static d => d.IsAppDomain);
        var intro = new TextBlock
        {
            Text =
                $"{domains.Count:N0} domains in this snapshot ({appCount:N0} app / app group / plugin). " +
                "Tick the domains to download: only their fileLists, Ford records and chunks are fetched. " +
                "An app usually stores data in more than one domain — AppDomain-<bundle id>, plus any " +
                "AppDomainGroup-<group id> (shared container) and AppDomainPlugin-<extension>. " +
                "Counts are cumulative values from the N: records.",
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 10),
        };
        Grid.SetRow(intro, 0);
        root.Children.Add(intro);

        var filterRow = new DockPanel { Margin = new Thickness(0, 0, 0, 8), LastChildFill = true };
        var filterLabel = new TextBlock
        {
            Text = "Filter",
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 8, 0),
        };
        DockPanel.SetDock(filterLabel, Dock.Left);
        var showSystemBox = new CheckBox
        {
            Content = new TextBlock { Text = "Show system domains" },
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(12, 0, 0, 0),
            IsChecked = appCount == 0,
        };
        DockPanel.SetDock(showSystemBox, Dock.Right);
        var filterBox = new TextBox { MinWidth = 200 };
        filterRow.Children.Add(filterLabel);
        filterRow.Children.Add(showSystemBox);
        filterRow.Children.Add(filterBox);
        Grid.SetRow(filterRow, 1);
        root.Children.Add(filterRow);

        var listPanel = new StackPanel { Margin = new Thickness(8) };
        var rows = new List<(CheckBox Box, BackupDomainInfo Info)>(domains.Count);
        foreach (var info in domains)
        {
            // TextBlock come Content: una stringa perderebbe i "_" (access key WPF).
            var box = new CheckBox
            {
                Content = new TextBlock
                {
                    Text = $"{info.DomainName}   ·   {info.Kind}   ·   {info.CountsLabel}",
                    TextTrimming = TextTrimming.CharacterEllipsis,
                },
                ToolTip =
                    $"{info.DomainName}\n" +
                    $"files {info.FileCount:N0}, directories {info.DirectoryCount:N0}, " +
                    $"assets {info.AssetCount:N0}, empty {info.EmptyFileCount:N0}, " +
                    $"symlinks {info.SymLinkCount:N0}\n" +
                    $"fileList {info.FileListSizeBytes:N0} B",
                IsChecked = preselected is not null && preselected.Contains(info.DomainName),
                IsEnabled = info.HasFileList,
                Margin = new Thickness(0, 2, 0, 2),
            };
            if (!info.HasFileList)
                box.IsChecked = false;
            rows.Add((box, info));
            listPanel.Children.Add(box);
        }

        var listBorder = new Border
        {
            BorderBrush = SystemColors.ActiveBorderBrush,
            BorderThickness = new Thickness(1),
            Child = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Content = listPanel,
            },
        };
        Grid.SetRow(listBorder, 2);
        root.Children.Add(listBorder);

        var countText = new TextBlock
        {
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(12, 0, 0, 0),
        };

        void Refresh()
        {
            var needle = filterBox.Text.Trim();
            var showSystem = showSystemBox.IsChecked == true;
            var shown = 0;
            var selected = 0;
            foreach (var (box, info) in rows)
            {
                var isChecked = box.IsChecked == true;
                if (isChecked)
                    selected++;
                var visible =
                    (showSystem || info.IsAppDomain || isChecked)
                    && (needle.Length == 0
                        || info.DomainName.Contains(needle, StringComparison.OrdinalIgnoreCase));
                box.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
                if (visible)
                    shown++;
            }

            countText.Text = $"{selected:N0} selected · {shown:N0} shown of {rows.Count:N0}";
        }

        void RefreshCountOnly()
        {
            var selected = rows.Count(static r => r.Box.IsChecked == true);
            var shown = rows.Count(static r => r.Box.Visibility == Visibility.Visible);
            countText.Text = $"{selected:N0} selected · {shown:N0} shown of {rows.Count:N0}";
        }

        foreach (var (box, _) in rows)
        {
            box.Checked += (_, _) => RefreshCountOnly();
            box.Unchecked += (_, _) => RefreshCountOnly();
        }

        filterBox.TextChanged += (_, _) => Refresh();
        showSystemBox.Checked += (_, _) => Refresh();
        showSystemBox.Unchecked += (_, _) => Refresh();

        var selectVisibleButton = new Button
        {
            Content = "Select shown",
            Margin = new Thickness(0, 0, 8, 0),
        };
        selectVisibleButton.Click += (_, _) =>
        {
            foreach (var (box, _) in rows)
            {
                if (box.IsEnabled && box.Visibility == Visibility.Visible)
                    box.IsChecked = true;
            }
        };
        var clearButton = new Button { Content = "Clear all" };
        clearButton.Click += (_, _) =>
        {
            foreach (var (box, _) in rows)
                box.IsChecked = false;
            Refresh();
        };

        var accepted = false;
        var okButton = new Button
        {
            Content = "Use selection",
            IsDefault = true,
            MinWidth = 110,
            Margin = new Thickness(0, 0, 8, 0),
        };
        if (TryFindResource("PrimaryButtonStyle") is Style primaryStyle)
            okButton.Style = primaryStyle;
        okButton.Click += (_, _) =>
        {
            accepted = true;
            dlg.Close();
        };
        var cancelButton = new Button { Content = "Cancel", IsCancel = true, MinWidth = 90 };

        var bottom = new DockPanel { Margin = new Thickness(0, 12, 0, 0), LastChildFill = false };
        var right = new StackPanel { Orientation = Orientation.Horizontal };
        right.Children.Add(okButton);
        right.Children.Add(cancelButton);
        DockPanel.SetDock(right, Dock.Right);
        var left = new StackPanel { Orientation = Orientation.Horizontal };
        left.Children.Add(selectVisibleButton);
        left.Children.Add(clearButton);
        left.Children.Add(countText);
        DockPanel.SetDock(left, Dock.Left);
        bottom.Children.Add(right);
        bottom.Children.Add(left);
        Grid.SetRow(bottom, 3);
        root.Children.Add(bottom);

        dlg.Content = root;
        Refresh();
        dlg.ShowDialog();
        if (!accepted)
            return null;

        var result = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (box, info) in rows)
        {
            if (box.IsChecked == true)
                result.Add(info.DomainName);
        }

        return result;
    }
}
