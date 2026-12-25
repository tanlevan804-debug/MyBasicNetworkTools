using System;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

namespace MyBasicNetworkTools.Native
{
    /// <summary>
    /// Cầu nối P/Invoke gọi trực tiếp tầng lõi NetworkCore.dll (viết bằng C++ / Winsock 2).
    /// Bọc bất đồng bộ qua Task.Run để điều phối đa luồng không làm đơ giao diện WPF.
    /// </summary>
    public static class NetworkCoreNative
    {
        private const string DllName = "NetworkCore.dll";

        [StructLayout(LayoutKind.Sequential, Pack = 1, CharSet = CharSet.Ansi)]// Đảm nảo kích thước struct giống C++
        public struct CorePingResult
        {
            public int Success;
            public int WsaError;
            public byte IcmpType;
            public byte IcmpCode;
            public ushort Sequence;
            public byte ReplyTtl;
            public ushort PayloadBytes;
            public ushort NextHopMtu;
            public double RttMs;

            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
            public string ReplyIp;

            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
            public string StatusMessage;

            public int RawPacketLength;

            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 256)]
            public byte[] RawPacket;
        }

        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        public struct CoreDnsResult
        {
            public int Success;
            public int WsaError;
            public int UsedTcpFallback;
            public ushort TransactionId;
            public ushort Flags;
            public byte RCode;
            public byte Truncated;
            public ushort AnswerCount;
            public ushort AuthorityCount;
            public ushort AdditionalCount;
            public double RttMs;
            public int QueryLength;
            public int ResponseLength;

            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 512)]
            public byte[] QueryPacket;

            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 4096)]
            public byte[] ResponsePacket;
        }

        [StructLayout(LayoutKind.Sequential, Pack = 1, CharSet = CharSet.Ansi)]
        public struct CoreDnsRecord
        {
            public ushort Type;
            public ushort Class;
            public uint Ttl;

            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 16)]
            public string Section;

            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 16)]
            public string TypeName;

            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
            public string Name;

            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 512)]
            public string Value;
        }

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int Core_Init();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        public static extern void Core_Cleanup();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        public static extern void Core_SetThreadCancelFlag(IntPtr cancelFlag);

        /// <summary>
        /// Thực thi lời gọi native C++ trên ThreadPool kèm cờ hủy hợp tác (<= 20ms polling slice)
        /// được gắn trực tiếp với CancellationToken, đảm bảo giải phóng vùng nhớ cờ an toàn khi thoát.
        /// </summary>
        private static Task<T> RunCancellableNative<T>(Func<T> action, CancellationToken cancellationToken)
        {
            return Task.Run(() =>
            {
                cancellationToken.ThrowIfCancellationRequested();
                IntPtr cancelPtr = Marshal.AllocHGlobal(sizeof(int));
                Marshal.WriteInt32(cancelPtr, 0);
                CancellationTokenRegistration reg = default;
                try
                {
                    reg = cancellationToken.Register(() => Marshal.WriteInt32(cancelPtr, 1));
                    if (cancellationToken.IsCancellationRequested)
                    {
                        Marshal.WriteInt32(cancelPtr, 1);
                    }

                    Core_SetThreadCancelFlag(cancelPtr);
                    T result = action();
                    cancellationToken.ThrowIfCancellationRequested();
                    return result;
                }
                finally
                {
                    Core_SetThreadCancelFlag(IntPtr.Zero);
                    reg.Dispose(); // Chờ callback Register đang chạy hoàn tất trước khi FreeHGlobal
                    Marshal.FreeHGlobal(cancelPtr);
                }
            }, cancellationToken);
        }

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        public static extern ushort Core_CalculateChecksum(byte[] buffer, int length);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern int Core_IcmpPing(  // đưa các tham số cấu hình từ C# xuống C++ và nhận kết quả trả về qua out CorePingResult
            string targetHost,
            int payloadSize,
            int ttl,
            int dontFragment,
            int timeoutMs,
            ushort sequence,
            out CorePingResult outResult);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern int Core_IcmpPingRecordRoute(
            string targetHost,
            int payloadSize,
            int ttl,
            int dontFragment,
            int timeoutMs,
            ushort sequence,
            out CorePingResult outResult,
            System.Text.StringBuilder outRouteCsv,
            int routeBufSize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern int Core_GetDnsServersFromRegistry(
            System.Text.StringBuilder outCsvBuffer,
            int bufferSize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern int Core_SendArp(
            string targetIp,
            System.Text.StringBuilder outMacBuffer,
            int bufferSize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern int Core_TcpPortCheck(
            string targetIp,
            ushort port,
            int timeoutMs);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern int Core_ReverseDns(
            string targetIp,
            System.Text.StringBuilder outHostname,
            int bufferSize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern int Core_TraceHop(
            string targetHost,
            int hopTtl,
            int timeoutMs,
            ushort sequence,
            out CorePingResult outResult);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern int Core_DecodeIcmpReplyPacket(
            byte[] recvBuf,
            int bytesRead,
            ushort expectedId,
            ushort expectedSequence,
            int acceptTimeExceeded,
            int recordRoute,
            out CorePingResult outResult,
            System.Text.StringBuilder? outRouteCsv,
            int routeBufSize);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern int Core_DnsQuery(
            string domain,
            string dnsServerIp,
            ushort qtype,
            ushort port,
            int timeoutMs,
            int forceTcp,
            out CoreDnsResult outResult);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern int Core_ParseDnsRecords(
            byte[] responsePacket,
            int responseLength,
            [Out] CoreDnsRecord[] outRecords,
            int maxRecords);

        /// <summary>
        /// Gọi Core_IcmpPing bất đồng bộ (Raw Socket - hỗ trợ hủy hợp tác qua CancellationToken).
        /// </summary>
        public static Task<CorePingResult> PingAsync(// giúp bọc các hàm native bất đồng bộ qua Task.Run để không làm đơ giao diện WPF
            string targetHost,
            int payloadSize = 32,
            int ttl = 128,
            bool dontFragment = false,
            int timeoutMs = 3000,
            ushort sequence = 1,
            CancellationToken cancellationToken = default)
        {
            return RunCancellableNative(() =>
            {
                Core_IcmpPing(targetHost, payloadSize, ttl, dontFragment ? 1 : 0, timeoutMs, sequence, out CorePingResult result);
                return result;
            }, cancellationToken);
        }

        /// <summary>
        /// Gọi Core_IcmpPingRecordRoute (-r / IP_OPTIONS) bất đồng bộ.
        /// </summary>
        public static Task<(CorePingResult Result, string Route)> PingWithRecordRouteAsync(
            string targetHost,
            int payloadSize = 32,
            int ttl = 128,
            bool dontFragment = false,
            int timeoutMs = 3000,
            ushort sequence = 1,
            CancellationToken cancellationToken = default)
        {
            return RunCancellableNative(() =>
            {
                var routeSb = new System.Text.StringBuilder(512);
                Core_IcmpPingRecordRoute(targetHost, payloadSize, ttl, dontFragment ? 1 : 0, timeoutMs, sequence, out CorePingResult result, routeSb, routeSb.Capacity);
                return (result, routeSb.ToString());
            }, cancellationToken);
        }

        /// <summary>
        /// Đọc danh sách DNS Server từ Windows Registry thông qua NetworkCore.dll.
        /// </summary>
        public static string[] GetDnsServersFromRegistry()
        {
            var sb = new System.Text.StringBuilder(1024);
            int count = Core_GetDnsServersFromRegistry(sb, sb.Capacity);
            if (count <= 0 || sb.Length == 0)
            {
                return Array.Empty<string>();
            }

            return sb.ToString().Split(',', StringSplitOptions.RemoveEmptyEntries);
        }

        /// <summary>
        /// Phân giải địa chỉ MAC Layer 2 qua SendARP trong NetworkCore.dll.
        /// </summary>
        public static string? SendArp(string targetIp)
        {
            var sb = new System.Text.StringBuilder(32);
            return Core_SendArp(targetIp, sb, sb.Capacity) == 1 ? sb.ToString() : null;
        }

        /// <summary>
        /// Kiểm tra cổng TCP mở bằng non-blocking connect + select trong NetworkCore.dll.
        /// </summary>
        public static Task<bool> CheckTcpPortAsync(
            string targetIp,
            int port,
            int timeoutMs,
            CancellationToken cancellationToken = default)
        {
            return RunCancellableNative(
                () => Core_TcpPortCheck(targetIp, (ushort)port, timeoutMs) == 1,
                cancellationToken);
        }

        /// <summary>
        /// Phân giải ngược IP sang Hostname qua getnameinfo trong NetworkCore.dll.
        /// </summary>
        public static Task<string> ReverseDnsAsync(
            string targetIp,
            CancellationToken cancellationToken = default)
        {
            return RunCancellableNative(() =>
            {
                var sb = new System.Text.StringBuilder(256);
                return Core_ReverseDns(targetIp, sb, sb.Capacity) == 1 && sb.Length > 0
                    ? sb.ToString()
                    : "*";
            }, cancellationToken);
        }

        /// <summary>
        /// Gọi Core_TraceHop bất đồng bộ (Raw Socket - hỗ trợ hủy hợp tác qua CancellationToken).
        /// </summary>
        public static Task<CorePingResult> TraceHopAsync(
            string targetHost,
            int hopTtl,
            int timeoutMs = 2000,
            ushort sequence = 1,
            CancellationToken cancellationToken = default)
        {
            return RunCancellableNative(() =>
            {
                Core_TraceHop(targetHost, hopTtl, timeoutMs, sequence, out CorePingResult result);
                return result;
            }, cancellationToken);
        }

        /// <summary>
        /// Gọi Core_ParseDnsRecords trong NetworkCore.dll để giải mã bản ghi DNS (0xC0 pointer compression).
        /// </summary>
        public static CoreDnsRecord[] ParseDnsRecords(byte[] responsePacket, int maxRecords = 128)
        {
            if (responsePacket == null || responsePacket.Length < 12)
                return Array.Empty<CoreDnsRecord>();

            var buffer = new CoreDnsRecord[maxRecords];
            int count = Core_ParseDnsRecords(responsePacket, responsePacket.Length, buffer, maxRecords);
            if (count <= 0)
                return Array.Empty<CoreDnsRecord>();

            var result = new CoreDnsRecord[count];
            Array.Copy(buffer, result, count);
            return result;
        }

        /// <summary>
        /// Gọi Core_DnsQuery bất đồng bộ (UDP + TCP Fallback RFC 7766, hỗ trợ hủy hợp tác).
        /// </summary>
        public static Task<CoreDnsResult> DnsQueryAsync(
            string domain,
            string dnsServerIp = "8.8.8.8",
            ushort qtype = 1,
            ushort port = 53,
            int timeoutMs = 5000,
            bool forceTcp = false,
            CancellationToken cancellationToken = default)
        {
            return RunCancellableNative(() =>
            {
                Core_DnsQuery(domain, dnsServerIp, qtype, port, timeoutMs, forceTcp ? 1 : 0, out CoreDnsResult result);
                return result;
            }, cancellationToken);
        }
    }
}

