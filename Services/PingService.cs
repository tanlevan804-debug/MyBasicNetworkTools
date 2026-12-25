using System;
using System.Threading;
using System.Threading.Tasks;
using MyBasicNetworkTools.Models;
using MyBasicNetworkTools.Native;

namespace MyBasicNetworkTools.Services
{
    public class PingService
    {
        /// <summary>
        /// Gửi một ICMP Echo Request thông qua tầng lõi NetworkCore.dll (C++ Winsock 2 Raw Socket).
        /// </summary>
        public async Task<IcmpPingResult> PingAsync(
            // các tham số vào và giá trị mặc định 
            string host,
            int bufferSize = 32,
            int timeout = 3000,
            int ttl = 128,
            bool dontFragment = false,
            CancellationToken cancellationToken = default,
            bool recordRoute = false,
            ushort sequence = 1)
        {
            if (string.IsNullOrWhiteSpace(host))
                throw new ArgumentException("Host không được để trống.", nameof(host));

            bufferSize = Math.Clamp(bufferSize, 0, 65000);
            timeout = Math.Clamp(timeout, 100, 60000);
            ttl = Math.Clamp(ttl, 1, 255);

            cancellationToken.ThrowIfCancellationRequested();// Kiểm tra hủy trước khi gọi hàm native

            NetworkCoreNative.CorePingResult coreRes;// Kết quả trả về từ hàm native
            string routeInfo = "";// Thông tin tuyến đường nếu bật Record Route

            if (recordRoute)
            {
                var rr = await NetworkCoreNative.PingWithRecordRouteAsync(
                    host,
                    bufferSize,
                    ttl,
                    dontFragment,
                    timeout,
                    sequence,
                    cancellationToken);
                coreRes = rr.Result;
                routeInfo = rr.Route;
            }
            else
            {
                coreRes = await NetworkCoreNative.PingAsync(
                    host,
                    bufferSize,
                    ttl,
                    dontFragment,
                    timeout,
                    sequence,
                    cancellationToken);
            }

            cancellationToken.ThrowIfCancellationRequested();

            return MapCorePingResult(coreRes, routeInfo);
        }

        /// <summary>
        /// Ánh xạ kết quả thô CorePingResult từ NetworkCore.dll sang IcmpPingResult,
        /// phân biệt đầy đủ các mã Code của ICMP Type 3 (0, 1, 2, 3, 4) và Type 11.
        /// </summary>
        internal static IcmpPingResult MapCorePingResult(
            NetworkCoreNative.CorePingResult coreRes,
            string routeInfo = "")
        {
            uint icmpStatus;
            if (coreRes.Success == 1)
            {
                icmpStatus = 0u;
            }
            else if (coreRes.IcmpType == 11)
            {
                icmpStatus = coreRes.IcmpCode == 1 ? 11014u : 11013u;
            }
            else if (coreRes.IcmpType == 3)
            {
                icmpStatus = coreRes.IcmpCode switch
                {
                    0 => 11002u, // Network Unreachable
                    1 => 11003u, // Host Unreachable
                    2 => 11004u, // Protocol Unreachable
                    3 => 11005u, // Port Unreachable
                    4 => 11009u, // Fragmentation Needed & DF Set (PMTU-D)
                    _ => 11003u
                };
            }
            else
            {
                icmpStatus = (uint)(coreRes.WsaError == 10060 ? 11010 : (coreRes.WsaError != 0 ? coreRes.WsaError : 11010));
            }

            string rawHex = "";
            if (coreRes.RawPacket != null && coreRes.RawPacketLength > 0)
            {
                int hexLen = Math.Min(coreRes.RawPacketLength, coreRes.RawPacket.Length);
                rawHex = BitConverter.ToString(coreRes.RawPacket, 0, hexLen).Replace("-", " ");
            }

            string statusMsg = coreRes.StatusMessage ?? "";
            bool packetSent = coreRes.Success == 1
                || coreRes.RawPacketLength > 0
                || coreRes.IcmpType != 0
                || coreRes.WsaError == 10060
                || statusMsg.StartsWith("recvfrom", StringComparison.OrdinalIgnoreCase)
                || statusMsg.StartsWith("select", StringComparison.OrdinalIgnoreCase);

            return new IcmpPingResult
            {
                Success = coreRes.Success == 1,
                PacketSent = packetSent,
                IPAddress = string.IsNullOrWhiteSpace(coreRes.ReplyIp) ? "*" : coreRes.ReplyIp,
                Bytes = coreRes.PayloadBytes,
                RTT = coreRes.Success == 1 ? (long)Math.Round(coreRes.RttMs) : -1,
                TTL = coreRes.ReplyTtl,
                Status = coreRes.Success == 1 ? "Success" : (string.IsNullOrWhiteSpace(statusMsg) ? "Timed Out" : statusMsg),
                IcmpStatus = icmpStatus,
                IcmpType = coreRes.IcmpType,
                IcmpCode = coreRes.IcmpCode,
                NextHopMtu = coreRes.NextHopMtu,
                RawDataHex = rawHex,
                RecordRoute = routeInfo
            };
        }

        /// <summary>
        /// Định dạng chuỗi hiển thị rõ ICMP Type, Code và Next-Hop MTU (nếu là Type 3 Code 4).
        /// Chỉ hiển thị Type/Code khi thực sự nhận được thông điệp ICMP phản hồi.
        /// </summary>
        public static string FormatIcmpTypeCode(byte icmpType, byte icmpCode, ushort nextHopMtu, uint icmpStatus)
        {
            if (icmpStatus != 0 && icmpType == 0)
                return "-";

            if (icmpType == 3 && icmpCode == 4 && nextHopMtu > 0)
                return $"Type {icmpType}, Code {icmpCode} (MTU={nextHopMtu})";

            return $"Type {icmpType}, Code {icmpCode}";
        }
    }
}