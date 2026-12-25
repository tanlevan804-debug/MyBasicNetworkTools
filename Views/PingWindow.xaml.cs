using System;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using Microsoft.Win32;

using MyBasicNetworkTools.Models;
using MyBasicNetworkTools.Native;
using MyBasicNetworkTools.Services;

namespace MyBasicNetworkTools.Views
{
    public partial class PingWindow : Window
    {
        private readonly PingService _pingService;

        private readonly ObservableCollection<PingResult> _results;

        private CancellationTokenSource? _cancellationTokenSource;


        public PingWindow()
        {
            InitializeComponent();

            _pingService = new PingService();

            _results =
                new ObservableCollection<PingResult>();

            ResultGrid.ItemsSource = _results;
        }


        // =========================================================
        // PING BUTTON
        // =========================================================

        private async void PingButton_Click(
            object sender,
            RoutedEventArgs e)
        {
            // -----------------------------------------------------
            // 1. GET HOST
            // -----------------------------------------------------

            string host =
                TargetTextBox.Text.Trim();


            if (string.IsNullOrWhiteSpace(host))
            {
                MessageBox.Show(
                    "Vui lòng nhập IP hoặc tên miền.",
                    "My Ping",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);

                return;
            }


            // -----------------------------------------------------
            // 2. GET COUNT
            // -----------------------------------------------------

            if (!int.TryParse(
                    CountTextBox.Text.Trim(),
                    out int count) ||
                count <= 0)
            {
                MessageBox.Show(
                    "Packet Count phải là số nguyên lớn hơn 0.",
                    "My Ping",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);

                return;
            }


            if (count > 1000)
            {
                MessageBox.Show(
                    "Packet Count tối đa là 1000.",
                    "My Ping",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);

                return;
            }


            // -----------------------------------------------------
            // 3. GET BUFFER SIZE
            // -----------------------------------------------------

            if (!int.TryParse(
                    BufferSizeTextBox.Text.Trim(),
                    out int bufferSize) ||
                bufferSize <= 0)
            {
                MessageBox.Show(
                    "Buffer Size phải là số nguyên lớn hơn 0.",
                    "My Ping",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);

                return;
            }


            if (bufferSize > 65000)
            {
                MessageBox.Show(
                    "Buffer Size tối đa là 65000 bytes.",
                    "My Ping",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);

                return;
            }


            // -----------------------------------------------------
            // 4. GET TIMEOUT
            // -----------------------------------------------------

            if (!int.TryParse(
                    TimeoutTextBox.Text.Trim(),
                    out int timeout) ||
                timeout <= 0)
            {
                MessageBox.Show(
                    "Timeout phải là số nguyên lớn hơn 0.",
                    "My Ping",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);

                return;
            }


            // -----------------------------------------------------
            // 5. GET TTL
            // -----------------------------------------------------

            if (!int.TryParse(
                    TtlTextBox.Text.Trim(),
                    out int ttl) ||
                ttl < 1 ||
                ttl > 255)
            {
                MessageBox.Show(
                    "TTL phải nằm trong khoảng từ 1 đến 255.",
                    "My Ping",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);

                return;
            }


            // -----------------------------------------------------
            // 6. GET DF & INTERVAL
            // -----------------------------------------------------

            bool dontFragment =
                DontFragmentCheckBox.IsChecked == true;

            int interval = 1000;
            if (int.TryParse(IntervalTextBox.Text.Trim(), out int parsedInterval) && parsedInterval >= 50)
            {
                interval = parsedInterval;
            }
            else
            {
                MessageBox.Show(
                    "Interval phải là số nguyên từ 50 ms trở lên.",
                    "My Ping",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                return;
            }


            // -----------------------------------------------------
            // 7. RESET UI
            // -----------------------------------------------------

            _results.Clear();


            SentText.Text =
                "Sent: 0";

            ReceivedText.Text =
                "Received: 0";

            LostText.Text =
                "Lost: 0";

            LossText.Text =
                "Packet Loss: 0%";

            MinText.Text =
                "Minimum: - ms";

            MaxText.Text =
                "Maximum: - ms";

            AverageText.Text =
                "Average: - ms";

            StatusText.Text =
                $"Pinging {host}...";


            // -----------------------------------------------------
            // 8. CREATE CANCELLATION TOKEN
            // -----------------------------------------------------

            _cancellationTokenSource =
                new CancellationTokenSource();


            CancellationToken cancellationToken =
                _cancellationTokenSource.Token;


            // -----------------------------------------------------
            // 9. DISABLE INPUT
            // -----------------------------------------------------

            PingButton.IsEnabled = false;

            StopButton.IsEnabled = true;

            TargetTextBox.IsEnabled = false;

            CountTextBox.IsEnabled = false;

            BufferSizeTextBox.IsEnabled = false;

            TimeoutTextBox.IsEnabled = false;

            TtlTextBox.IsEnabled = false;

            DontFragmentCheckBox.IsEnabled = false;

            IntervalTextBox.IsEnabled = false;


            int sent = 0;

            int received = 0;


            try
            {
                // =================================================
                // SEND PACKETS
                // =================================================

                for (int sequence = 1;
                     sequence <= count;
                     sequence++)
                {
                    // ---------------------------------------------
                    // Check STOP
                    // ---------------------------------------------

                    cancellationToken.ThrowIfCancellationRequested();


                    // ---------------------------------------------
                    // Send ICMP
                    // ---------------------------------------------

                    bool recordRoute = RecordRouteCheckBox.IsChecked == true;

                    IcmpPingResult result =
                        await _pingService.PingAsync(
                            host,
                            bufferSize,
                            timeout,
                            ttl,
                            dontFragment,
                            cancellationToken,
                            recordRoute,
                            (ushort)sequence);


                    // ---------------------------------------------
                    // Check STOP
                    // ---------------------------------------------

                    cancellationToken.ThrowIfCancellationRequested();

                    // Chỉ tăng Sent khi gói ICMP thực sự đã được đẩy qua sendto()
                    if (result.PacketSent)
                    {
                        sent++;
                    }


                    // ---------------------------------------------
                    // Convert result
                    // ---------------------------------------------

                    PingResult pingResult =
                        new PingResult
                        {
                            Sequence = sequence,

                            IPAddress =
                                result.IPAddress,

                            Bytes =
                                result.Bytes,

                            RTT =
                                result.Success
                                    ? result.RTT
                                    : -1,

                            TTL =
                                result.Success
                                    ? result.TTL
                                    : 0,

                            Status =
                                result.Status,

                            IcmpStatusCode =
                                result.IcmpStatus,

                            IcmpType =
                                result.IcmpType,

                            IcmpCode =
                                result.IcmpCode,

                            NextHopMtu =
                                result.NextHopMtu,

                            IcmpTypeCode =
                                PingService.FormatIcmpTypeCode(
                                    result.IcmpType,
                                    result.IcmpCode,
                                    result.NextHopMtu,
                                    result.IcmpStatus),

                            RecordRoute =
                                recordRoute
                                    ? result.RecordRoute
                                    : "",

                            RawHex =
                                (ShowRawHexCheckBox.IsChecked == true)
                                    ? result.RawDataHex
                                    : ""
                        };


                    // ---------------------------------------------
                    // Add to DataGrid
                    // ---------------------------------------------

                    _results.Add(
                        pingResult);


                    // ---------------------------------------------
                    // Count received
                    // ---------------------------------------------

                    if (result.Success)
                    {
                        received++;
                    }


                    // ---------------------------------------------
                    // Statistics
                    // ---------------------------------------------

                    UpdateStatistics(
                        sent,
                        received);


                    // ---------------------------------------------
                    // Status
                    // ---------------------------------------------

                    StatusText.Text =
                        $"Pinging {host}... " +
                        $"{sequence}/{count}";


                    // ---------------------------------------------
                    // Small delay between packets
                    // ---------------------------------------------

                    if (sequence < count)
                    {
                        await Task.Delay(
                            interval,
                            cancellationToken);
                    }
                }


                // =================================================
                // COMPLETED
                // =================================================

                StatusText.Text = (sent == 0 && _results.Count > 0)
                    ? $"Send failed: {host}"
                    : $"Ping completed: {host}";
            }
            catch (OperationCanceledException)
            {
                // =================================================
                // STOPPED
                // =================================================

                StatusText.Text =
                    "Ping stopped";


                UpdateStatistics(
                    sent,
                    received);
            }
            catch (Exception ex)
            {
                StatusText.Text =
                    "Error";

                MessageBox.Show(
                    ex.Message,
                    "My Ping",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
            finally
            {
                // =================================================
                // ENABLE UI
                // =================================================

                PingButton.IsEnabled = true;

                StopButton.IsEnabled = false;

                TargetTextBox.IsEnabled = true;

                CountTextBox.IsEnabled = true;

                BufferSizeTextBox.IsEnabled = true;

                TimeoutTextBox.IsEnabled = true;

                TtlTextBox.IsEnabled = true;

                DontFragmentCheckBox.IsEnabled = true;

                IntervalTextBox.IsEnabled = true;


                _cancellationTokenSource?.Dispose();

                _cancellationTokenSource = null;
            }
        }


        // =========================================================
        // STOP BUTTON
        // =========================================================

        private void StopButton_Click(
            object sender,
            RoutedEventArgs e)
        {
            if (_cancellationTokenSource != null)
            {
                _cancellationTokenSource.Cancel();

                StatusText.Text =
                    "Stopping...";
            }
        }


        // =========================================================
        // CLEAR BUTTON
        // =========================================================

        private void ClearButton_Click(
            object sender,
            RoutedEventArgs e)
        {
            // Không cho Clear trong lúc Ping
            if (_cancellationTokenSource != null)
            {
                MessageBox.Show(
                    "Vui lòng STOP Ping trước khi CLEAR.",
                    "My Ping",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);

                return;
            }


            // Clear results

            _results.Clear();


            // Reset statistics

            SentText.Text =
                "Sent: 0";

            ReceivedText.Text =
                "Received: 0";

            LostText.Text =
                "Lost: 0";

            LossText.Text =
                "Packet Loss: 0%";

            MinText.Text =
                "Minimum: - ms";

            MaxText.Text =
                "Maximum: - ms";

            AverageText.Text =
                "Average: - ms";

            StatusText.Text =
                "Ready";
        }


        // =========================================================
        // EXPORT TXT
        // =========================================================

        private void ExportTxtButton_Click(
            object sender,
            RoutedEventArgs e)
        {
            if (_results.Count == 0)
            {
                MessageBox.Show(
                    "Chưa có kết quả để export.",
                    "My Ping",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);

                return;
            }

            SaveFileDialog dialog = new()
            {
                Title = "Export Ping Results",
                Filter = "Text File (*.txt)|*.txt",
                FileName = "ping_results.txt"
            };

            if (dialog.ShowDialog() != true)
                return;

            try
            {
                StringBuilder sb = new();

                sb.AppendLine("===== Ping Results =====");
                sb.AppendLine();

                // -----------------------------------------------
                // Table header
                // -----------------------------------------------
                sb.AppendLine(
                    $"{"Seq",-6}  " +
                    $"{"IP Address",-18}  " +
                    $"{"Bytes",-7}  " +
                    $"{"RTT (ms)",-10}  " +
                    $"{"TTL",-5}  " +
                    $"{"ICMP Code",-12}  " +
                    $"{"Type/Code",-22}  " +
                    $"Status");

                sb.AppendLine(
                    new string('-', 105));

                // -----------------------------------------------
                // Rows
                // -----------------------------------------------
                foreach (PingResult r in _results)
                {
                    string rttStr =
                        r.RTT >= 0
                            ? $"{r.RTT} ms"
                            : "-";

                    sb.AppendLine(
                        $"{r.Sequence,-6}  " +
                        $"{r.IPAddress,-18}  " +
                        $"{r.Bytes,-7}  " +
                        $"{rttStr,-10}  " +
                        $"{r.TTL,-5}  " +
                        $"{r.IcmpStatusCode,-12}  " +
                        $"{r.IcmpTypeCode,-22}  " +
                        $"{r.Status}");

                    if (!string.IsNullOrWhiteSpace(r.RecordRoute))
                    {
                        sb.AppendLine(
                            $"       Record Route: {r.RecordRoute}");
                    }

                    if (!string.IsNullOrWhiteSpace(r.RawHex))
                    {
                        sb.AppendLine(
                            $"       Raw Hex: {r.RawHex}");
                    }
                }

                sb.AppendLine();

                // -----------------------------------------------
                // Statistics
                // -----------------------------------------------
                int sentCount = _results.Count;
                int receivedCount = _results.Count(x => x.Status == "Success");
                int lostCount = sentCount - receivedCount;

                double lossPercent =
                    sentCount > 0
                        ? (double)lostCount / sentCount * 100
                        : 0;

                var successfulRtts =
                    _results
                        .Where(x => x.RTT >= 0)
                        .Select(x => x.RTT)
                        .ToList();

                sb.AppendLine("===== Statistics =====");
                sb.AppendLine($"Sent:         {sentCount}");
                sb.AppendLine($"Received:     {receivedCount}");
                sb.AppendLine($"Lost:         {lostCount}");
                sb.AppendLine($"Packet Loss:  {lossPercent:F1}%");

                if (successfulRtts.Count > 0)
                {
                    sb.AppendLine(
                        $"RTT Min:      {successfulRtts.Min()} ms");
                    sb.AppendLine(
                        $"RTT Max:      {successfulRtts.Max()} ms");
                    sb.AppendLine(
                        $"RTT Average:  {successfulRtts.Average():F1} ms");
                }

                File.WriteAllText(
                    dialog.FileName,
                    sb.ToString(),
                    Encoding.UTF8);

                MessageBox.Show(
                    "Export TXT thành công.",
                    "My Ping",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    ex.Message,
                    "Export Error",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
        }


        // =========================================================
        // EXPORT CSV
        // =========================================================

        private void ExportCsvButton_Click(
            object sender,
            RoutedEventArgs e)
        {
            if (_results.Count == 0)
            {
                MessageBox.Show(
                    "Chưa có kết quả để export.",
                    "My Ping",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);

                return;
            }

            SaveFileDialog dialog = new()
            {
                Title = "Export Ping Results",
                Filter = "CSV File (*.csv)|*.csv",
                FileName = "ping_results.csv"
            };

            if (dialog.ShowDialog() != true)
                return;

            try
            {
                StringBuilder csv = new();

                csv.AppendLine(
                    "Sequence,IP Address,Bytes,RTT (ms),TTL,ICMP Code,ICMP Type/Code,Status,Record Route,Raw Hex");

                foreach (PingResult r in _results)
                {
                    csv.AppendLine(
                        $"{r.Sequence}," +
                        $"{CsvEscape(r.IPAddress)}," +
                        $"{r.Bytes}," +
                        $"{(r.RTT >= 0 ? r.RTT.ToString() : "-")}," +
                        $"{r.TTL}," +
                        $"{r.IcmpStatusCode}," +
                        $"{CsvEscape(r.IcmpTypeCode)}," +
                        $"{CsvEscape(r.Status)}," +
                        $"{CsvEscape(r.RecordRoute)}," +
                        $"{CsvEscape(r.RawHex)}");
                }

                File.WriteAllText(
                    dialog.FileName,
                    csv.ToString(),
                    Encoding.UTF8);

                MessageBox.Show(
                    "Export CSV thành công.",
                    "My Ping",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    ex.Message,
                    "Export Error",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
        }


        // =========================================================
        // CSV ESCAPE
        // =========================================================

        private static string CsvEscape(string? value)
        {
            if (string.IsNullOrEmpty(value))
                return "";

            if (value.Contains(',') ||
                value.Contains('"') ||
                value.Contains('\n') ||
                value.Contains('\r'))
            {
                return "\"" + value.Replace("\"", "\"\"") + "\"";
            }

            return value;
        }


        // =========================================================
        // UPDATE STATISTICS
        // =========================================================

        private void UpdateStatistics(
            int sent,
            int received)
        {
            int lost =
                sent - received;


            double lossPercent =
                sent > 0
                    ? (double)lost / sent * 100
                    : 0;


            // -----------------------------------------------------
            // Packet statistics
            // -----------------------------------------------------

            SentText.Text =
                $"Sent: {sent}";

            ReceivedText.Text =
                $"Received: {received}";

            LostText.Text =
                $"Lost: {lost}";

            LossText.Text =
                $"Packet Loss: {lossPercent:F1}%";


            // -----------------------------------------------------
            // RTT statistics
            // -----------------------------------------------------

            var successfulResults =
                _results
                    .Where(x =>
                        x.Status == "Success" &&
                        x.RTT >= 0)
                    .Select(x => x.RTT)
                    .ToList();


            if (successfulResults.Count == 0)
            {
                MinText.Text =
                    "Minimum: - ms";

                MaxText.Text =
                    "Maximum: - ms";

                AverageText.Text =
                    "Average: - ms";

                return;
            }


            long minimum =
                successfulResults.Min();

            long maximum =
                successfulResults.Max();

            double average =
                successfulResults.Average();


            MinText.Text =
                $"Minimum: {minimum} ms";

            MaxText.Text =
                $"Maximum: {maximum} ms";

            AverageText.Text =
                $"Average: {average:F1} ms";
        }


        private void TargetTextBox_KeyDown(
            object sender,
            System.Windows.Input.KeyEventArgs e)
        {
            if (e.Key == System.Windows.Input.Key.Enter && PingButton.IsEnabled)
            {
                PingButton_Click(sender, e);
            }
        }

        // =========================================================
        // WINDOW CLOSED
        // =========================================================

        protected override void OnClosed(
            EventArgs e)
        {
            _cancellationTokenSource?.Cancel();

            base.OnClosed(e);
        }
    }
}