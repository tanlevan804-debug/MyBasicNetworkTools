namespace MyBasicNetworkTools.Models
{
    public class IcmpPingResult
    {
        // Ping thành công hay không
        public bool Success { get; set; }

        // Phân biệt gói đã được gửi đi thành công (true) với lỗi trước/khi sendto() (false)
        public bool PacketSent { get; set; } = true;

        // IP của máy trả lời
        public string IPAddress { get; set; } = "";

        // Kích thước payload
        public int Bytes { get; set; }

        // Round Trip Time
        public long RTT { get; set; }

        // TTL nhận được
        public int TTL { get; set; }

        // Trạng thái
        public string Status { get; set; } = "";

        // ICMP / Windows status code
        public uint IcmpStatus { get; set; }

        // Mã Type & Code gốc của thông điệp ICMP (RFC 792)
        public byte IcmpType { get; set; }

        public byte IcmpCode { get; set; }

        // Next-Hop MTU khi nhận Type 3, Code 4 (Fragmentation Needed & DF Set)
        public ushort NextHopMtu { get; set; }

        /// <summary>
        /// Hex dump của payload hoặc thông tin gói tin phản hồi.
        /// </summary>
        public string RawDataHex { get; set; } = "";

        /// <summary>
        /// Danh sách IP các router ghi được từ IP_OPTIONS Record Route (-r).
        /// </summary>
        public string RecordRoute { get; set; } = "";
    }
}

