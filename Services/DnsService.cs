using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace MyBasicNetworkTools.Services
{
    public class DnsService
    {
        // ============================================================
        // DNS RECORD TYPES
        // ============================================================

        private static readonly Dictionary<string, ushort> RecordTypes =
            new(StringComparer.OrdinalIgnoreCase)
            {
                { "A", 1 },
                { "NS", 2 },
                { "CNAME", 5 },
                { "SOA", 6 },
                { "PTR", 12 },
                { "MX", 15 },
                { "TXT", 16 },
                { "AAAA", 28 },
                { "SRV", 33 },
                { "DNAME", 39 },
                { "OPT", 41 },
                { "DS", 43 },
                { "RRSIG", 46 },
                { "NSEC", 47 },
                { "DNSKEY", 48 },
                { "ANY", 255 }
            };

        private const ushort DNS_CLASS_IN = 1;

        // EDNS(0)
        private const ushort EDNS_TYPE_OPT = 41;

        // ============================================================
        // PUBLIC API
        // ============================================================

        public async Task<DnsQueryResult> QueryAsync(
            string domain,
            string dnsServer,
            string recordType,
            int timeout = 5000,
            int port = 53,
            string protocol = "Auto",
            CancellationToken cancellationToken = default)
        {
            if (string.IsNullOrWhiteSpace(domain))
                throw new ArgumentException("Domain không được để trống.");

            if (string.IsNullOrWhiteSpace(dnsServer))
                throw new ArgumentException("DNS Server không được để trống.");

            if (!IPAddress.TryParse(dnsServer, out IPAddress? dnsIp) ||
                dnsIp.AddressFamily != AddressFamily.InterNetwork)
            {
                throw new ArgumentException(
                    "DNS Server phải là địa chỉ IPv4 hợp lệ.");
            }

            if (!RecordTypes.TryGetValue(recordType.Trim(), out ushort qtype))
            {
                throw new ArgumentException(
                    $"Record type không được hỗ trợ: {recordType}");
            }

            if (timeout < 100)
                timeout = 100;

            if (timeout > 60000)
                timeout = 60000;

            if (port < 1 || port > 65535)
                throw new ArgumentException("Port phải nằm trong khoảng 1-65535.");

            // --------------------------------------------------------
            // IDN / PUNYCODE
            // --------------------------------------------------------

            string normalizedDomain = NormalizeDomain(domain);

            // PTR:
            // Input:
            // 8.8.8.8
            //
            // Query:
            // 8.8.8.8.in-addr.arpa
            //
            if (qtype == 12 &&
                IPAddress.TryParse(normalizedDomain, out IPAddress? ptrIp))
            {
                normalizedDomain = IPv4ToPtr(ptrIp);
            }

            // ========================================================
            // NETWORKCORE.DLL (C++ WINSOCK 2 ENGINE - CHỈ DÙNG DLL)
            // ========================================================

            bool forceTcp = protocol != null &&
                            protocol.Contains("Force TCP", StringComparison.OrdinalIgnoreCase);

            var coreDns = await MyBasicNetworkTools.Native.NetworkCoreNative.DnsQueryAsync(
                normalizedDomain,
                dnsIp.ToString(),
                qtype,
                (ushort)port,
                timeout,
                forceTcp,
                cancellationToken);

            if (coreDns.Success != 1 || coreDns.ResponseLength < 12)
            {
                throw new InvalidOperationException(
                    $"NetworkCore.dll DNS Query thất bại (WSA Error: {coreDns.WsaError}).");
            }

            byte[] queryBytes = coreDns.QueryPacket.Take(coreDns.QueryLength).ToArray();
            byte[] respBytes = coreDns.ResponsePacket.Take(coreDns.ResponseLength).ToArray();

            // Đọc Header/Flags/Questions và giải mã bản ghi DNS trực tiếp trong NetworkCore.dll
            DnsQueryResult coreParsed = ParseDnsResponse(respBytes, coreDns.TransactionId);
            var nativeRecords = MyBasicNetworkTools.Native.NetworkCoreNative.ParseDnsRecords(respBytes);

            foreach (var rec in nativeRecords)
            {
                if (rec.Type == EDNS_TYPE_OPT)
                {
                    coreParsed.EdnsPresent = true;
                    coreParsed.EdnsUdpPayloadSize = rec.Class;
                    coreParsed.EdnsExtendedRCode = (int)((rec.Ttl >> 24) & 0xFF);
                    coreParsed.EdnsVersion = (int)((rec.Ttl >> 16) & 0xFF);
                    coreParsed.EdnsFlags = (ushort)(rec.Ttl & 0xFFFF);
                }

                coreParsed.Records.Add(new DnsRecord
                {
                    Section = rec.Section,
                    RecordType = rec.TypeName,
                    RecordTypeCode = rec.Type,
                    Name = rec.Name,
                    Value = rec.Value,
                    TTL = rec.Ttl,
                    Class = rec.Class
                });
            }

            coreParsed.Protocol = forceTcp
                ? "NetworkCore.dll (TCP)"
                : (coreDns.UsedTcpFallback == 1
                    ? "NetworkCore.dll (UDP -> TCP Fallback)"
                    : "NetworkCore.dll (UDP)");
            coreParsed.RawQueryHex = BytesToHex(queryBytes);
            coreParsed.RawPacketHex = BytesToHex(respBytes);
            coreParsed.TotalQueryTime = (long)Math.Round(coreDns.RttMs);
            coreParsed.QueryTime = coreParsed.TotalQueryTime;
            coreParsed.UdpQueryTime = (forceTcp || coreDns.UsedTcpFallback == 1) ? 0 : coreParsed.TotalQueryTime;
            coreParsed.TcpQueryTime = (forceTcp || coreDns.UsedTcpFallback == 1) ? coreParsed.TotalQueryTime : 0;

            return coreParsed;
        }
        // ============================================================

        private static DnsQueryResult ParseDnsResponse(
            byte[] packet,
            ushort expectedTransactionId)
        {
            if (packet == null || packet.Length < 12)
            {
                throw new InvalidOperationException(
                    "DNS packet không hợp lệ: thiếu Header.");
            }

            int offset = 0;

            // --------------------------------------------------------
            // HEADER
            // --------------------------------------------------------

            ushort transactionId =
                ReadUInt16(packet, ref offset);

            ushort flags =
                ReadUInt16(packet, ref offset);

            ushort questionCount =
                ReadUInt16(packet, ref offset);

            ushort answerCount =
                ReadUInt16(packet, ref offset);

            ushort authorityCount =
                ReadUInt16(packet, ref offset);

            ushort additionalCount =
                ReadUInt16(packet, ref offset);

            // --------------------------------------------------------
            // TRANSACTION ID
            // --------------------------------------------------------

            if (transactionId != expectedTransactionId)
            {
                throw new InvalidOperationException(
                    $"Transaction ID không khớp. " +
                    $"Expected=0x{expectedTransactionId:X4}, " +
                    $"Received=0x{transactionId:X4}");
            }

            // --------------------------------------------------------
            // FLAGS
            // --------------------------------------------------------

            bool isResponse =
                (flags & 0x8000) != 0;

            int opcode =
                (flags >> 11) & 0x0F;

            bool authoritativeAnswer =
                (flags & 0x0400) != 0;

            bool truncated =
                (flags & 0x0200) != 0;

            bool recursionDesired =
                (flags & 0x0100) != 0;

            bool recursionAvailable =
                (flags & 0x0080) != 0;

            int rcode =
                flags & 0x000F;

            // --------------------------------------------------------
            // QR CHECK
            // --------------------------------------------------------

            if (!isResponse)
            {
                throw new InvalidOperationException(
                    "DNS packet không phải Response (QR=0).");
            }

            // --------------------------------------------------------
            // OPCODE
            // --------------------------------------------------------

            if (opcode != 0)
            {
                throw new InvalidOperationException(
                    $"DNS Opcode không được hỗ trợ: {opcode}");
            }

            DnsQueryResult result = new()
            {
                TransactionId = transactionId,

                IsResponse = isResponse,

                Opcode = opcode,

                AuthoritativeAnswer =
                    authoritativeAnswer,

                Truncated = truncated,

                RecursionDesired =
                    recursionDesired,

                RecursionAvailable =
                    recursionAvailable,

                RCode = rcode,

                Status = GetRCodeDescription(rcode),

                QuestionCount =
                    questionCount,

                AnswerCount =
                    answerCount,

                AuthorityCount =
                    authorityCount,

                AdditionalCount =
                    additionalCount
            };

            // ========================================================
            // QUESTION SECTION
            // ========================================================

            for (int i = 0; i < questionCount; i++)
            {
                string questionName =
                    ReadDnsName(packet, ref offset);

                EnsureBytesAvailable(
                    packet,
                    offset,
                    4,
                    "Question QTYPE/QCLASS");

                ushort qtype =
                    ReadUInt16(packet, ref offset);

                ushort qclass =
                    ReadUInt16(packet, ref offset);

                if (qclass != DNS_CLASS_IN)
                {
                    throw new InvalidOperationException(
                        $"DNS Class không được hỗ trợ: {qclass}");
                }

                result.Questions.Add(
                    new DnsQuestion
                    {
                        Name = questionName,
                        Type = GetRecordTypeName(qtype),
                        TypeCode = qtype,
                        Class = qclass
                    });
            }

            return result;
        }

        // ============================================================
        // READ DNS NAME (DECODE 0xC0 POINTER COMPRESSION)
        // ============================================================

        private static string ReadDnsName(
            byte[] packet,
            ref int offset)
        {
            if (packet == null)
                throw new ArgumentNullException(nameof(packet));

            if (offset < 0 ||
                offset >= packet.Length)
            {
                throw new InvalidOperationException(
                    "DNS name offset nằm ngoài packet.");
            }

            int originalOffset = offset;

            int currentOffset = offset;

            bool jumped = false;

            int consumedBytes = 0;

            int pointerSteps = 0;

            const int MAX_POINTER_STEPS = 128;

            HashSet<int> visitedPointers = new();

            List<string> labels = new();

            int totalNameLength = 0;

            while (true)
            {
                if (currentOffset < 0 ||
                    currentOffset >= packet.Length)
                {
                    throw new InvalidOperationException(
                        "DNS name trỏ ra ngoài packet.");
                }

                if (pointerSteps > MAX_POINTER_STEPS)
                {
                    throw new InvalidOperationException(
                        "DNS compression pointer vượt quá giới hạn.");
                }

                byte lengthByte =
                    packet[currentOffset];

                // ----------------------------------------------------
                // ROOT
                // ----------------------------------------------------

                if (lengthByte == 0)
                {
                    if (!jumped)
                    {
                        consumedBytes++;
                    }

                    currentOffset++;

                    break;
                }

                // ----------------------------------------------------
                // COMPRESSION POINTER
                //
                // First two bits = 11
                // ----------------------------------------------------

                if ((lengthByte & 0xC0) == 0xC0)
                {
                    if (currentOffset + 1 >= packet.Length)
                    {
                        throw new InvalidOperationException(
                            "DNS compression pointer bị thiếu byte thứ hai.");
                    }

                    ushort pointer =
                        (ushort)(
                            ((lengthByte & 0x3F) << 8) |
                            packet[currentOffset + 1]);

                    if (pointer >= packet.Length)
                    {
                        throw new InvalidOperationException(
                            $"DNS compression pointer {pointer} " +
                            $"nằm ngoài packet.");
                    }

                    // ------------------------------------------------
                    // LOOP DETECTION
                    // ------------------------------------------------

                    if (!visitedPointers.Add(pointer))
                    {
                        throw new InvalidOperationException(
                            "Phát hiện DNS compression pointer loop.");
                    }

                    pointerSteps++;

                    if (!jumped)
                    {
                        consumedBytes += 2;

                        // offset phải trỏ tới byte sau pointer
                        offset =
                            currentOffset + 2;

                        jumped = true;
                    }

                    currentOffset = pointer;

                    continue;
                }

                // ----------------------------------------------------
                // RESERVED LABEL TYPE
                // ----------------------------------------------------

                if ((lengthByte & 0xC0) != 0)
                {
                    throw new InvalidOperationException(
                        "DNS label có kiểu bit không hợp lệ.");
                }

                int labelLength = lengthByte;

                // DNS label tối đa 63 bytes
                if (labelLength > 63)
                {
                    throw new InvalidOperationException(
                        $"DNS label dài {labelLength} bytes, vượt quá 63.");
                }

                // ----------------------------------------------------
                // CHECK DATA
                // ----------------------------------------------------

                if (currentOffset + 1 + labelLength >
                    packet.Length)
                {
                    throw new InvalidOperationException(
                        "DNS label vượt quá packet.");
                }

                if (!jumped)
                {
                    consumedBytes +=
                        1 + labelLength;
                }

                // ----------------------------------------------------
                // CHECK TOTAL NAME LENGTH
                //
                // DNS full name <= 255 octets.
                // ----------------------------------------------------

                totalNameLength +=
                    labelLength + 1;

                if (totalNameLength > 255)
                {
                    throw new InvalidOperationException(
                        "DNS name vượt quá 255 bytes.");
                }

                string label =
                    Encoding.ASCII.GetString(
                        packet,
                        currentOffset + 1,
                        labelLength);

                labels.Add(label);

                currentOffset +=
                    1 + labelLength;
            }

            if (!jumped)
            {
                offset =
                    originalOffset + consumedBytes;
            }

            if (offset < 0 ||
                offset > packet.Length)
            {
                throw new InvalidOperationException(
                    "DNS name parser tạo offset không hợp lệ.");
            }

            if (labels.Count == 0)
                return ".";

            return string.Join(".", labels);
        }

        // ============================================================
        // ============================================================
        // IDN / PUNYCODE
        // ============================================================

        private static string NormalizeDomain(
            string domain)
        {
            string value =
                domain.Trim();

            if (value.Length == 0)
                throw new ArgumentException(
                    "Domain không hợp lệ.");

            // Root
            if (value == ".")
                return ".";

            // Remove final dot
            value =
                value.TrimEnd('.');

            if (value.Length == 0)
                return ".";

            System.Globalization.IdnMapping idn =
                new();

            string[] labels =
                value.Split(
                    '.',
                    StringSplitOptions.None);

            List<string> asciiLabels = new();

            foreach (string label in labels)
            {
                if (string.IsNullOrWhiteSpace(label))
                {
                    throw new ArgumentException(
                        "Domain chứa label rỗng.");
                }

                string asciiLabel;

                try
                {
                    asciiLabel =
                        idn.GetAscii(label);
                }
                catch (ArgumentException ex)
                {
                    throw new ArgumentException(
                        $"Domain/IDN không hợp lệ: {label}",
                        ex);
                }

                if (asciiLabel.Length > 63)
                {
                    throw new ArgumentException(
                        $"DNS label '{label}' vượt quá 63 ký tự.");
                }

                asciiLabels.Add(
                    asciiLabel.ToLowerInvariant());
            }

            string asciiDomain =
                string.Join(
                    ".",
                    asciiLabels);

            if (asciiDomain.Length > 253)
            {
                throw new ArgumentException(
                    "Domain vượt quá 253 ký tự.");
            }

            return asciiDomain;
        }

        // ============================================================
        // IPv4 -> PTR
        // ============================================================

        private static string IPv4ToPtr(
            IPAddress address)
        {
            byte[] bytes =
                address.GetAddressBytes();

            if (bytes.Length != 4)
            {
                throw new ArgumentException(
                    "PTR hiện chỉ hỗ trợ IPv4.");
            }

            return
                $"{bytes[3]}." +
                $"{bytes[2]}." +
                $"{bytes[1]}." +
                $"{bytes[0]}." +
                "in-addr.arpa";
        }

        // ============================================================
        // RCODE
        // ============================================================

        private static string GetRCodeDescription(
            int rcode)
        {
            return rcode switch
            {
                0 => "NOERROR",
                1 => "FORMERR",
                2 => "SERVFAIL",
                3 => "NXDOMAIN",
                4 => "NOTIMP",
                5 => "REFUSED",
                6 => "YXDOMAIN",
                7 => "YXRRSET",
                8 => "NXRRSET",
                9 => "NOTAUTH",
                10 => "NOTZONE",

                _ => $"RCODE={rcode}"
            };
        }

        // ============================================================
        // RECORD TYPE NAME
        // ============================================================

        private static string GetRecordTypeName(
            ushort type)
        {
            foreach (var pair in RecordTypes)
            {
                if (pair.Value == type)
                    return pair.Key;
            }

            return $"TYPE{type}";
        }

        // ============================================================
        // READ UINT16
        // ============================================================

        private static ushort ReadUInt16(
            byte[] packet,
            ref int offset)
        {
            EnsureBytesAvailable(
                packet,
                offset,
                2,
                "UInt16");

            ushort value =
                (ushort)(
                    (packet[offset] << 8) |
                    packet[offset + 1]);

            offset += 2;

            return value;
        }

        // ============================================================
        // BOUNDS CHECK
        // ============================================================

        private static void EnsureBytesAvailable(
            byte[] packet,
            int offset,
            int requiredBytes,
            string context)
        {
            if (offset < 0 || offset + requiredBytes > packet.Length)
            {
                throw new InvalidOperationException(
                    $"DNS packet bị thiếu dữ liệu khi đọc {context} (offset={offset}, required={requiredBytes}, length={packet.Length}).");
            }
        }

        // ============================================================
        // HEX
        // ============================================================

        private static string BytesToHex(
            byte[] data)
        {
            return BytesToHex(
                data,
                0,
                data.Length);
        }

        private static string BytesToHex(
            byte[] data,
            int offset,
            int length)
        {
            if (data == null)
                return string.Empty;

            if (offset < 0 ||
                length < 0 ||
                offset > data.Length - length)
            {
                throw new ArgumentOutOfRangeException();
            }

            StringBuilder sb =
                new(length * 3);

            for (int i = 0; i < length; i++)
            {
                if (i > 0)
                    sb.Append(' ');

                sb.Append(
                    data[offset + i]
                        .ToString("X2"));
            }

            return sb.ToString();
        }
    }

    // ================================================================
    // DNS QUERY RESULT
    // ================================================================

    public class DnsQueryResult
    {
        public ushort TransactionId { get; set; }

        public bool IsResponse { get; set; }

        public int Opcode { get; set; }

        public int RCode { get; set; }

        public string Status { get; set; } = "";

        public bool AuthoritativeAnswer { get; set; }

        public bool Truncated { get; set; }

        public bool RecursionDesired { get; set; }

        public bool RecursionAvailable { get; set; }

        public ushort QuestionCount { get; set; }

        public ushort AnswerCount { get; set; }

        public ushort AuthorityCount { get; set; }

        public ushort AdditionalCount { get; set; }

        // ------------------------------------------------------------
        // SERVER / PROTOCOL
        // ------------------------------------------------------------

        public string DnsServer { get; set; } = "";

        public string Protocol { get; set; } = "";

        // ------------------------------------------------------------
        // TIMING
        // ------------------------------------------------------------

        public long QueryTime { get; set; }

        public long UdpQueryTime { get; set; }

        public long TcpQueryTime { get; set; }

        public long TotalQueryTime { get; set; }

        // ------------------------------------------------------------
        // EDNS
        // ------------------------------------------------------------

        public bool EdnsPresent { get; set; }

        public ushort EdnsUdpPayloadSize { get; set; }

        public int EdnsExtendedRCode { get; set; }

        public int EdnsVersion { get; set; }

        public ushort EdnsFlags { get; set; }

        // ------------------------------------------------------------
        // QUESTION
        // ------------------------------------------------------------

        public List<DnsQuestion> Questions { get; set; } = new();

        // ------------------------------------------------------------
        // RECORDS
        // ------------------------------------------------------------

        public List<DnsRecord> Records { get; set; } = new();

        // ------------------------------------------------------------
        // RAW PACKET
        // ------------------------------------------------------------

        public string RawQueryHex { get; set; } = "";

        public string RawPacketHex { get; set; } = "";
    }

    // ================================================================
    // DNS QUESTION
    // ================================================================

    public class DnsQuestion
    {
        public string Name { get; set; } = "";

        public string Type { get; set; } = "";

        public ushort TypeCode { get; set; }

        public ushort Class { get; set; }
    }

    // ================================================================
    // DNS RECORD
    // ================================================================

    public class DnsRecord
    {
        public string RecordType { get; set; } = "";

        public ushort RecordTypeCode { get; set; }

        public string Name { get; set; } = "";

        public string Value { get; set; } = "";

        public uint TTL { get; set; }

        public string Section { get; set; } = "";

        public ushort Class { get; set; }
    }
}
