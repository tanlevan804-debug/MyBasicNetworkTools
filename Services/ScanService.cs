using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using MyBasicNetworkTools.Models;
using MyBasicNetworkTools.Native;

namespace MyBasicNetworkTools.Services
{
    public class ScanService
    {
        // Toàn bộ ICMP Ping, ARP, Reverse DNS và TCP Port Scan sử dụng tầng lõi NetworkCore.dll

        // Bộ đếm Sequence nguyên tử dùng chung cho mọi luồng Scan IP (1..65535)
        private static int _icmpSequenceCounter = 0;

        internal static ushort NextIcmpSequence()
        {
            int next = Interlocked.Increment(ref _icmpSequenceCounter);
            return (ushort)(((uint)(next - 1) % 65535u) + 1u);
        }

        // ============================================================
        // GENERATE IP LIST FROM CIDR
        // ============================================================

        public List<IPAddress> GenerateIpsFromCidr(string cidr)
        {
            if (string.IsNullOrWhiteSpace(cidr))
                throw new ArgumentException(
                    "CIDR không được để trống.");

            string[] parts =
                cidr.Trim().Split('/');

            if (parts.Length != 2)
            {
                throw new ArgumentException(
                    "CIDR phải có dạng 192.168.1.0/24.");
            }

            if (!IPAddress.TryParse(
                    parts[0],
                    out IPAddress? networkIp))
            {
                throw new ArgumentException(
                    "Network IP không hợp lệ.");
            }

            if (!int.TryParse(
                    parts[1],
                    out int prefixLength))
            {
                throw new ArgumentException(
                    "Prefix CIDR không hợp lệ.");
            }

            if (networkIp.AddressFamily !=
                AddressFamily.InterNetwork)
            {
                throw new ArgumentException(
                    "Chỉ hỗ trợ IPv4.");
            }

            if (prefixLength < 0 ||
                prefixLength > 32)
            {
                throw new ArgumentException(
                    "CIDR phải nằm trong /0 đến /32.");
            }

            uint ip =
                IpToUInt32(networkIp);

            uint mask;

            if (prefixLength == 0)
                mask = 0;
            else
                mask =
                    uint.MaxValue <<
                    (32 - prefixLength);

            uint network =
                ip & mask;

            uint broadcast =
                network | ~mask;

            uint first;
            uint last;

            // /31 và /32 không loại bỏ network/broadcast
            if (prefixLength >= 31)
            {
                first = network;
                last = broadcast;
            }
            else
            {
                first = network + 1;
                last = broadcast - 1;
            }

            List<IPAddress> result =
                new();

            // Giới hạn để tránh vô tình quét Internet-sized subnet
            ulong count =
                (ulong)last -
                first +
                1UL;

            if (count > 65536)
            {
                throw new ArgumentException(
                    "Dải mạng quá lớn. Vui lòng sử dụng subnet nhỏ hơn /16.");
            }

            for (uint current = first;
                 current <= last;
                 current++)
            {
                result.Add(
                    UInt32ToIp(current));

                if (current == uint.MaxValue)
                    break;
            }

            return result;
        }

        // ============================================================
        // GENERATE IP RANGE
        // ============================================================

        public List<IPAddress> GenerateIpsFromRange(
            string startIp,
            string endIp)
        {
            if (!IPAddress.TryParse(
                    startIp.Trim(),
                    out IPAddress? start))
            {
                throw new ArgumentException(
                    "Start IP không hợp lệ.");
            }

            if (!IPAddress.TryParse(
                    endIp.Trim(),
                    out IPAddress? end))
            {
                throw new ArgumentException(
                    "End IP không hợp lệ.");
            }

            if (start.AddressFamily !=
                    AddressFamily.InterNetwork ||
                end.AddressFamily !=
                    AddressFamily.InterNetwork)
            {
                throw new ArgumentException(
                    "Chỉ hỗ trợ IPv4.");
            }

            uint startValue =
                IpToUInt32(start);

            uint endValue =
                IpToUInt32(end);

            if (startValue > endValue)
            {
                throw new ArgumentException(
                    "Start IP phải nhỏ hơn hoặc bằng End IP.");
            }

            ulong count =
                (ulong)endValue -
                startValue +
                1UL;

            if (count > 65536)
            {
                throw new ArgumentException(
                    "Dải IP quá lớn. Tối đa 65536 địa chỉ.");
            }

            List<IPAddress> result =
                new();

            for (uint current = startValue;
                 current <= endValue;
                 current++)
            {
                result.Add(
                    UInt32ToIp(current));

                if (current == uint.MaxValue)
                    break;
            }

            return result;
        }

        // ============================================================
        // SCAN
        // ============================================================

        public async Task<List<ScanResult>> ScanAsync(
            IEnumerable<IPAddress> addresses,
            string scanMode,
            int timeout,
            int concurrency,
            IEnumerable<int> ports,
            IProgress<ScanResult>? progress = null,
            IProgress<int>? progressCount = null,
            CancellationToken cancellationToken = default)
        {
            if (timeout < 100)
                throw new ArgumentException(
                    "Timeout tối thiểu là 100 ms.");

            if (timeout > 60000)
                throw new ArgumentException(
                    "Timeout tối đa là 60000 ms.");

            if (concurrency < 1)
                concurrency = 1;

            if (concurrency > 200)
                concurrency = 200;

            bool fullScan =
                string.Equals(
                    scanMode,
                    "Full Scan (Ping + Ports)",
                    StringComparison.OrdinalIgnoreCase);

            int[] portList =
                ports?
                    .Where(p => p >= 1 && p <= 65535)
                    .Distinct()
                    .ToArray()
                ?? Array.Empty<int>();

            List<IPAddress> ipList =
                addresses
                    .Distinct()
                    .ToList();

            List<ScanResult> results =
                new();

            using SemaphoreSlim semaphore =
                new(concurrency);

            int completed = 0;

            object lockObject =
                new();

            await RunThrottledAsync(
                ipList,
                semaphore,
                async (currentIp) =>
                {
                    ScanResult result =
                        await ScanHostAsync(
                            currentIp,
                            timeout,
                            fullScan,
                            portList,
                            cancellationToken);

                    lock (lockObject)
                    {
                        results.Add(result);
                    }

                    progress?.Report(result);

                    int value =
                        Interlocked.Increment(
                            ref completed);

                    progressCount?.Report(value);
                },
                cancellationToken);

            return results
                .OrderBy(
                    x => IpToUInt32(
                        IPAddress.Parse(x.IPAddress)))
                .ToList();
        }

        // ============================================================
        // SCAN ONE HOST
        // ============================================================

        private async Task<ScanResult> ScanHostAsync(
            IPAddress ip,
            int timeout,
            bool fullScan,
            int[] ports,
            CancellationToken cancellationToken)
        {
            ScanResult result =
                new()
                {
                    IPAddress = ip.ToString(),
                    Status = "Dead",
                    Hostname = "*",
                    RTT = -1,
                    MACAddress = "-",
                    OpenPorts = "-",
                    IsAlive = false,
                    OpenPortCount = 0
                };

            cancellationToken.ThrowIfCancellationRequested();

            // ========================================================
            // ICMP (NetworkCore.dll Raw Socket)
            // ========================================================

            IcmpPingResult pingResult;

            try
            {
                string targetIp = ip.ToString();
                ushort probeSeq = NextIcmpSequence();
                var corePing = await NetworkCoreNative.PingAsync(
                    targetIp,
                    32,
                    128,
                    false,
                    timeout,
                    probeSeq,
                    cancellationToken);

                // Bảo vệ lớp thứ hai ở C#: chỉ chấp nhận Echo Reply có ReplyIp khớp đúng targetIp
                bool ipMatched =
                    corePing.Success == 1 &&
                    string.Equals(corePing.ReplyIp?.Trim(), targetIp, StringComparison.OrdinalIgnoreCase);

                pingResult = new IcmpPingResult
                {
                    Success = ipMatched,
                    IPAddress = targetIp,
                    RTT = ipMatched ? (long)Math.Round(corePing.RttMs) : -1,
                    IcmpStatus = ipMatched ? 0u : (uint)(corePing.WsaError == 10060 ? 11010 : corePing.WsaError)
                };
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                pingResult =
                    new IcmpPingResult
                    {
                        Success = false,
                        IPAddress = ip.ToString(),
                        RTT = -1,
                        IcmpStatus = 11010
                    };
            }

            cancellationToken.ThrowIfCancellationRequested();

            bool icmpAlive =
                pingResult.Success;

            if (icmpAlive)
            {
                result.IsAlive = true;

                result.Status = "Alive";

                result.RTT =
                    pingResult.RTT;
            }

            // ========================================================
            // ARP
            // ========================================================

            string? mac =
                TryGetMacAddress(ip);

            if (!string.IsNullOrWhiteSpace(mac))
            {
                result.MACAddress =
                    mac;

                // ARP có thể phát hiện host nội bộ
                // dù ICMP bị Windows Firewall chặn.
                result.IsAlive = true;

                result.Status = "Alive";

                if (result.RTT < 0)
                {
                    result.RTT = 0;
                }
            }
            else
            {
                result.MACAddress = "-";
            }

            cancellationToken.ThrowIfCancellationRequested();

            // ========================================================
            // HOSTNAME
            // ========================================================

            if (result.IsAlive)
            {
                result.Hostname =
                    await ResolveHostnameAsync(
                        ip,
                        cancellationToken);
            }

            // ========================================================
            // PORT SCAN
            // ========================================================

            if (fullScan &&
                result.IsAlive &&
                ports.Length > 0)
            {
                List<int> openPorts =
                    await ScanPortsAsync(
                        ip,
                        ports,
                        timeout,
                        cancellationToken);

                result.OpenPortCount =
                    openPorts.Count;

                result.OpenPorts =
                    openPorts.Count > 0
                        ? string.Join(
                            ", ",
                            openPorts)
                        : "-";
            }

            return result;
        }

        // ============================================================
        // ARP / MAC
        // ============================================================

        private static string? TryGetMacAddress(IPAddress ip)
        {
            try
            {
                return NetworkCoreNative.SendArp(ip.ToString());
            }
            catch (Exception)
            {
                return null;
            }
        }

        // ============================================================
        // REVERSE DNS
        // ============================================================

        private static async Task<string> ResolveHostnameAsync(
            IPAddress ip,
            CancellationToken cancellationToken)
        {
            try
            {
                return await NetworkCoreNative.ReverseDnsAsync(ip.ToString(), cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                return "*";
            }
        }

        // ============================================================
        // TCP PORT SCAN
        // ============================================================

        private static async Task<List<int>>
            ScanPortsAsync(
                IPAddress ip,
                IEnumerable<int> ports,
                int timeout,
                CancellationToken cancellationToken)
        {
            List<int> openPorts =
                new();

            // Không tạo quá nhiều socket cùng lúc
            using SemaphoreSlim semaphore =
                new(20);

            object lockObject =
                new();

            await RunThrottledAsync(
                ports,
                semaphore,
                async (currentPort) =>
                {
                    bool open =
                        await IsTcpPortOpenAsync(
                            ip,
                            currentPort,
                            timeout,
                            cancellationToken);

                    if (open)
                    {
                        lock (lockObject)
                        {
                            openPorts.Add(
                                currentPort);
                        }
                    }
                },
                cancellationToken);

            openPorts.Sort();

            return openPorts;
        }

        private static async Task RunThrottledAsync<TItem>(
            IEnumerable<TItem> items,
            SemaphoreSlim semaphore,
            Func<TItem, Task> worker,
            CancellationToken cancellationToken)
        {
            List<Task> tasks = new();
            try
            {
                foreach (TItem item in items)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    await semaphore.WaitAsync(cancellationToken);

                    TItem current = item;
                    Task t = Task.Run(async () =>
                    {
                        try
                        {
                            cancellationToken.ThrowIfCancellationRequested();
                            await worker(current);
                        }
                        finally
                        {
                            semaphore.Release();
                        }
                    }, cancellationToken);

                    tasks.Add(t);
                }

                await Task.WhenAll(tasks);
            }
            catch (OperationCanceledException) when (tasks.Count > 0)
            {
                // Chờ toàn bộ tác vụ con đang chạy dở đóng socket & thoát sạch trước khi trả về UI
                try { await Task.WhenAll(tasks); } catch { }
                throw;
            }
        }

        // ============================================================
        // TCP CONNECT
        // ============================================================

        private static async Task<bool> IsTcpPortOpenAsync(
            IPAddress ip,
            int port,
            int timeout,
            CancellationToken cancellationToken)
        {
            try
            {
                return await NetworkCoreNative.CheckTcpPortAsync(
                    ip.ToString(),
                    port,
                    timeout,
                    cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                return false;
            }
        }

        // ============================================================
        // IP CONVERSION
        // ============================================================

        private static uint IpToUInt32(
            IPAddress ip)
        {
            byte[] bytes =
                ip.GetAddressBytes();

            if (bytes.Length != 4)
                throw new ArgumentException(
                    "Chỉ hỗ trợ IPv4.");

            return
                ((uint)bytes[0] << 24) |
                ((uint)bytes[1] << 16) |
                ((uint)bytes[2] << 8) |
                bytes[3];
        }

        private static IPAddress UInt32ToIp(
            uint value)
        {
            return new IPAddress(
                new byte[]
                {
                    (byte)(value >> 24),
                    (byte)(value >> 16),
                    (byte)(value >> 8),
                    (byte)value
                });
        }
    }
}