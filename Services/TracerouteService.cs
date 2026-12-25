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
    public class TracerouteService
    {
        // Toàn bộ các hop đều được thăm dò qua tầng lõi NetworkCore.dll (Core_TraceHop)

        // =====================================================
        // TRACEROUTE
        // =====================================================

        public async Task TraceAsync(
            string host,
            int maxHops,
            int timeout,
            int probesPerHop,
            bool resolveHostnames,
            string protocol = "ICMP Echo",
            IProgress<TracerouteResult>? progress = null,
            CancellationToken cancellationToken = default)
        {
            // =================================================
            // 1. VALIDATE INPUT
            // =================================================

            if (string.IsNullOrWhiteSpace(host))
            {
                throw new ArgumentException(
                    "Target Host không được để trống.");
            }

            if (maxHops < 1 || maxHops > 255)
            {
                throw new ArgumentException(
                    "Max Hops phải nằm trong khoảng 1 - 255.");
            }

            if (timeout < 100 || timeout > 60000)
            {
                throw new ArgumentException(
                    "Timeout phải nằm trong khoảng 100 - 60000 ms.");
            }

            if (probesPerHop < 1 || probesPerHop > 3)
            {
                throw new ArgumentException(
                    "Probes per Hop chỉ hỗ trợ 1 - 3.");
            }

            cancellationToken.ThrowIfCancellationRequested();


            // =================================================
            // 2. RESOLVE TARGET HOST -> IPv4
            // =================================================

            string targetIp =
                await ResolveIPv4Async(
                    host,
                    cancellationToken);

            cancellationToken.ThrowIfCancellationRequested();


            // =================================================
            // 3. TRACE TỪNG HOP
            // =================================================

            for (int ttl = 1; ttl <= maxHops; ttl++)
            {
                cancellationToken.ThrowIfCancellationRequested();// Kiểm tra hủy trước khi gửi probe (stop)


                // =================================================
                // TẠO KẾT QUẢ CHO HOP
                // =================================================

                TracerouteResult hop =
                    new TracerouteResult
                    {
                        Hop = ttl,

                        IPAddress = "*",

                        Hostname = "*",

                        RTT1 = -1,

                        RTT2 = -1,

                        RTT3 = -1,

                        AverageRTT = -1,

                        Status = "Timed Out"
                    };


                List<long> rtts = new();


                bool destinationReached = false;

                bool networkUnreachable = false;

                bool hostUnreachable = false;

                bool protocolUnreachable = false;

                bool portUnreachable = false;

                bool fragmentationNeeded = false;

                bool otherUnreachable = false;

                bool ttlExpired = false;

                IcmpPingResult? lastIcmpReply = null;


                // =================================================
                // 4. GỬI PROBE
                // =================================================

                for (int probe = 1;
                     probe <= probesPerHop;
                     probe++)
                {
                    cancellationToken.ThrowIfCancellationRequested();


                    IcmpPingResult result;


                    try
                    {
                        var coreRes = await NetworkCoreNative.TraceHopAsync(
                            targetIp,
                            ttl,
                            timeout,
                            (ushort)(ttl * 10 + probe),
                            cancellationToken);

                        if (coreRes.WsaError == 10013)
                        {
                            throw new UnauthorizedAccessException(
                                "NetworkCore.dll (Raw Socket) yêu cầu chạy ứng dụng với quyền Administrator (Run as Administrator).");
                        }

                        result = MapCoreHopResult(coreRes);
                    }
                    catch (UnauthorizedAccessException)
                    {
                        // Lỗi quyền Administrator đối với raw socket
                        throw;
                    }
                    catch (OperationCanceledException)
                    {
                        throw;
                    }
                    catch
                    {
                        // Probe lỗi -> bỏ qua probe này
                        continue;
                    }


                    cancellationToken.ThrowIfCancellationRequested();


                    // =================================================
                    // 5. PHÂN TÍCH STATUS (PHÂN BIỆT CÁC CODE TYPE 3)
                    // =================================================

                    string status =
                        GetTracerouteStatus(
                            result,
                            targetIp);


                    switch (status)
                    {
                        case "Destination Reached":

                            destinationReached = true;

                            break;


                        case "Network Unreachable":

                            networkUnreachable = true;

                            break;


                        case "Host Unreachable":

                            hostUnreachable = true;

                            break;


                        case "Protocol Unreachable":

                            protocolUnreachable = true;

                            break;


                        case "Port Unreachable":

                            portUnreachable = true;

                            break;


                        case "Fragmentation Needed":

                            // Type 3 Code 4 là nghẽn MTU trên đường đi, không phải đích không tồn tại/bị chặn
                            fragmentationNeeded = true;

                            break;


                        case "Destination Unreachable":

                            otherUnreachable = true;

                            break;


                        case "TTL Expired":

                            ttlExpired = true;

                            break;
                    }


                    // =================================================
                    // 6. XÁC ĐỊNH RESPONSE HỢP LỆ
                    // =================================================
                    //
                    // Bao gồm Echo Reply (Type 0), Time Exceeded (Type 11),
                    // và Destination Unreachable / Fragmentation Needed (Type 3)
                    // để vẫn ghi nhận IP router/host phản hồi và RTT thực tế.
                    // =================================================

                    bool validResponse =
                        result.Success ||
                        result.IcmpStatus == 11013 ||
                        result.IcmpStatus == 11014 ||
                        result.IcmpStatus == 11002 ||
                        result.IcmpStatus == 11003 ||
                        result.IcmpStatus == 11004 ||
                        result.IcmpStatus == 11005 ||
                        result.IcmpStatus == 11009;

                    if (validResponse)
                    {
                        lastIcmpReply = result;
                    }


                    // =================================================
                    // 7. LẤY IP ROUTER / DESTINATION
                    // =================================================
                    //
                    // Chỉ lấy IP nếu thật sự nhận được ICMP response.
                    //
                    // Timeout:
                    //      IP = *
                    //
                    // TTL Expired:
                    //      IP = IP của router trung gian
                    //
                    // Destination:
                    //      IP = IP đích
                    // =================================================

                    if (validResponse &&
                        !string.IsNullOrWhiteSpace(result.IPAddress) &&
                        result.IPAddress != "*")
                    {
                        hop.IPAddress =
                            result.IPAddress;
                    }


                    // =================================================
                    // 8. LẤY RTT
                    // =================================================

                    if (validResponse &&
                        result.RTT >= 0)
                    {
                        rtts.Add(result.RTT);


                        if (probe == 1)
                        {
                            hop.RTT1 =
                                result.RTT;
                        }
                        else if (probe == 2)
                        {
                            hop.RTT2 =
                                result.RTT;
                        }
                        else if (probe == 3)
                        {
                            hop.RTT3 =
                                result.RTT;
                        }
                    }
                }


                // =================================================
                // 9. TÍNH RTT AVERAGE
                // =================================================

                if (rtts.Count > 0)
                {
                    hop.AverageRTT =
                        Math.Round(
                            rtts.Average(),
                            1);
                }


                // =================================================
                // 10. XÁC ĐỊNH STATUS CUỐI CÙNG & GHI RÕ TYPE/CODE
                // =================================================

                if (destinationReached)
                {
                    hop.Status =
                        "Destination Reached";
                }
                else if (networkUnreachable)
                {
                    hop.Status =
                        "Network Unreachable";
                }
                else if (hostUnreachable)
                {
                    hop.Status =
                        "Host Unreachable";
                }
                else if (protocolUnreachable)
                {
                    hop.Status =
                        "Protocol Unreachable";
                }
                else if (portUnreachable)
                {
                    hop.Status =
                        "Port Unreachable";
                }
                else if (fragmentationNeeded)
                {
                    hop.Status =
                        "Fragmentation Needed";
                }
                else if (otherUnreachable)
                {
                    hop.Status =
                        "Destination Unreachable";
                }
                else if (ttlExpired)
                {
                    hop.Status =
                        "TTL Expired";
                }
                else if (rtts.Count > 0)
                {
                    hop.Status =
                        "Success";
                }
                else
                {
                    hop.Status =
                        "Timed Out";
                }

                if (lastIcmpReply != null)
                {
                    hop.IcmpType = lastIcmpReply.IcmpType;
                    hop.IcmpCode = lastIcmpReply.IcmpCode;
                    hop.NextHopMtu = lastIcmpReply.NextHopMtu;
                    hop.IcmpTypeCode = PingService.FormatIcmpTypeCode(
                        lastIcmpReply.IcmpType,
                        lastIcmpReply.IcmpCode,
                        lastIcmpReply.NextHopMtu,
                        lastIcmpReply.IcmpStatus);
                }
                else
                {
                    hop.IcmpTypeCode = "-";
                }


                // =================================================
                // 11. REVERSE DNS
                // =================================================

                if (resolveHostnames &&
                    hop.IPAddress != "*" &&
                    !string.IsNullOrWhiteSpace(
                        hop.IPAddress))
                {
                    hop.Hostname =
                        await ResolveHostnameAsync(
                            hop.IPAddress,
                            cancellationToken);
                }


                // =================================================
                // 12. GỬI KẾT QUẢ VỀ UI
                // =================================================

                progress?.Report(hop);


                // =================================================
                // 13. KIỂM TRA ĐIỀU KIỆN DỪNG PHÙ HỢP
                // =================================================

                if (ShouldStopAfterHop(
                    destinationReached,
                    networkUnreachable,
                    hostUnreachable,
                    protocolUnreachable,
                    portUnreachable,
                    fragmentationNeeded,
                    otherUnreachable))
                {
                    break;
                }
            }
        }

        /// <summary>
        /// Ánh xạ CorePingResult sang IcmpPingResult cho Traceroute, phân biệt đủ Type 3 Code 0..4 và Type 11.
        /// </summary>
        internal static IcmpPingResult MapCoreHopResult(NetworkCoreNative.CorePingResult coreRes)
        {
            uint icmpStatus;
            if (coreRes.IcmpType == 0 && coreRes.Success == 1)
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
                    4 => 11009u, // Fragmentation Needed & DF Set (MTU bottleneck)
                    _ => 11003u
                };
            }
            else
            {
                icmpStatus = (uint)(coreRes.WsaError == 10060 ? 11010 : (coreRes.WsaError != 0 ? coreRes.WsaError : 11010));
            }

            bool hasIcmpReply =
                coreRes.Success == 1 ||
                coreRes.IcmpType == 11 ||
                coreRes.IcmpType == 3;

            return new IcmpPingResult
            {
                Success = coreRes.IcmpType == 0 && coreRes.Success == 1,
                IPAddress = string.IsNullOrWhiteSpace(coreRes.ReplyIp) ? "*" : coreRes.ReplyIp,
                RTT = hasIcmpReply ? (long)Math.Round(coreRes.RttMs) : -1,
                TTL = coreRes.ReplyTtl,
                IcmpStatus = icmpStatus,
                IcmpType = coreRes.IcmpType,
                IcmpCode = coreRes.IcmpCode,
                NextHopMtu = coreRes.NextHopMtu,
                Status = string.IsNullOrWhiteSpace(coreRes.StatusMessage) ? "Timed Out" : coreRes.StatusMessage
            };
        }

        /// <summary>
        /// Xác định điều kiện dừng Traceroute:
        /// - Dừng khi tới đích (Type 0) hoặc đích/mạng/giao thức/cổng không thể truy cập (Type 3 Code 0, 1, 2, 3...).
        /// - Dừng riêng khi gặp Type 3 Code 4 (Fragmentation Needed &amp; DF Set) do gói vượt MTU không thể qua chặng này
        ///   (không đánh đồng với lỗi Unreachable).
        /// </summary>
        internal static bool ShouldStopAfterHop(
            bool destinationReached,
            bool networkUnreachable,
            bool hostUnreachable,
            bool protocolUnreachable,
            bool portUnreachable,
            bool fragmentationNeeded,
            bool otherUnreachable)
        {
            return destinationReached ||
                   networkUnreachable ||
                   hostUnreachable ||
                   protocolUnreachable ||
                   portUnreachable ||
                   fragmentationNeeded ||
                   otherUnreachable;
        }


        // =====================================================
        // RESOLVE DOMAIN -> IPv4
        // =====================================================

        private static async Task<string> ResolveIPv4Async(
            string host,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();


            // -------------------------------------------------
            // Nếu nhập IPv4 trực tiếp
            // -------------------------------------------------

            if (IPAddress.TryParse(
                    host,
                    out IPAddress? address))
            {
                if (address.AddressFamily ==
                    AddressFamily.InterNetwork)
                {
                    return address.ToString();
                }

                throw new Exception(
                    "Chỉ hỗ trợ địa chỉ IPv4.");
            }


            // -------------------------------------------------
            // Nếu nhập domain
            // -------------------------------------------------

            try
            {
                IPAddress[] addresses =
                    await Dns.GetHostAddressesAsync(
                        host);

                cancellationToken.ThrowIfCancellationRequested();


                foreach (IPAddress ip in addresses)
                {
                    if (ip.AddressFamily ==
                        AddressFamily.InterNetwork)
                    {
                        return ip.ToString();
                    }
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw new Exception(
                    $"Không thể phân giải '{host}': {ex.Message}");
            }


            throw new Exception(
                $"Không tìm thấy IPv4 cho '{host}'.");
        }


        // =====================================================
        // REVERSE DNS
        // =====================================================

        private static async Task<string> ResolveHostnameAsync(
            string ip,
            CancellationToken cancellationToken)
        {
            try
            {
                cancellationToken.ThrowIfCancellationRequested();


                // -------------------------------------------------
                // Gửi Reverse DNS qua NetworkCore.dll (Core_ReverseDns)
                // -------------------------------------------------

                Task<string> dnsTask =
                    NetworkCoreNative.ReverseDnsAsync(ip, cancellationToken);

                // -------------------------------------------------
                // Timeout 1.5 giây
                // -------------------------------------------------

                Task timeoutTask =
                    Task.Delay(
                        1500,
                        cancellationToken);

                Task completedTask =
                    await Task.WhenAny(
                        dnsTask,
                        timeoutTask);

                cancellationToken.ThrowIfCancellationRequested();

                if (completedTask != dnsTask)
                {
                    return "*";
                }

                string hostname =
                    (await dnsTask)?.Trim() ?? "";


                // -------------------------------------------------
                // Không có hostname
                // -------------------------------------------------

                if (string.IsNullOrWhiteSpace(
                        hostname))
                {
                    return "*";
                }


                // -------------------------------------------------
                // DNS trả lại chính IP
                // -------------------------------------------------

                if (string.Equals(
                        hostname,
                        ip,
                        StringComparison.OrdinalIgnoreCase))
                {
                    return "*";
                }


                return hostname;
            }
            catch (OperationCanceledException)
            {
                // STOP phải được truyền ra ngoài
                throw;
            }
            catch
            {
                // Không có PTR hoặc DNS lỗi
                return "*";
            }
        }


        // =====================================================
        // PHÂN TÍCH ICMP STATUS
        // =====================================================

        private static string GetTracerouteStatus(
            IcmpPingResult result,
            string targetIp)
        {
            // =================================================
            // DESTINATION REACHED
            // =================================================

            if (result.Success)
            {
                if (string.Equals(
                        result.IPAddress,
                        targetIp,
                        StringComparison.OrdinalIgnoreCase))
                {
                    return "Destination Reached";
                }

                return "Success";
            }


            // =================================================
            // ICMP STATUS
            // =================================================

            switch (result.IcmpStatus)
            {
                // ---------------------------------------------
                // TTL EXPIRED
                // ---------------------------------------------

                case 11013:
                case 11014:

                    return "TTL Expired";


                // ---------------------------------------------
                // NETWORK UNREACHABLE (Type 3, Code 0)
                // ---------------------------------------------

                case 11002:

                    return "Network Unreachable";


                // ---------------------------------------------
                // HOST UNREACHABLE (Type 3, Code 1 hoặc các Code khác)
                // ---------------------------------------------

                case 11003:

                    return (result.IcmpType == 3 && result.IcmpCode > 4)
                        ? "Destination Unreachable"
                        : "Host Unreachable";


                // ---------------------------------------------
                // PROTOCOL UNREACHABLE (Type 3, Code 2)
                // ---------------------------------------------

                case 11004:

                    return "Protocol Unreachable";


                // ---------------------------------------------
                // PORT UNREACHABLE (Type 3, Code 3)
                // ---------------------------------------------

                case 11005:

                    return "Port Unreachable";


                // ---------------------------------------------
                // FRAGMENTATION NEEDED & DF SET (Type 3, Code 4)
                // ---------------------------------------------

                case 11009:

                    return "Fragmentation Needed";


                // ---------------------------------------------
                // TIMEOUT
                // ---------------------------------------------

                case 11010:

                    return "Timed Out";


                // ---------------------------------------------
                // BAD DESTINATION
                // ---------------------------------------------

                case 11018:

                    return "Bad Destination";


                // ---------------------------------------------
                // PARAMETER PROBLEM
                // ---------------------------------------------

                case 11015:

                    return "Parameter Problem";


                // ---------------------------------------------
                // GENERAL FAILURE
                // ---------------------------------------------

                case 11050:

                    return "General Failure";


                // ---------------------------------------------
                // UNKNOWN
                // ---------------------------------------------

                default:

                    return "Timed Out";
            }
        }
    }
}