namespace MyBasicNetworkTools.Models
{
    public class PingResult
    {
        // Số thứ tự packet
        public int Sequence { get; set; }

        // Địa chỉ IP phản hồi
        public string IPAddress { get; set; } = "";

        // Kích thước payload
        public int Bytes { get; set; }

        // Round Trip Time
        public long RTT { get; set; }

        // TTL của packet nhận được
        public int TTL { get; set; }

        // Trạng thái
        public string Status { get; set; } = "";

        // ICMP / Win32 status code (ví dụ: 11010 = timeout, 11013 = TTL expired)
        public uint IcmpStatusCode { get; set; }

        // Thông tin Type / Code gốc (vd: "Type 0, Code 0", "Type 3, Code 4 (MTU=1400)")
        public byte IcmpType { get; set; }

        public byte IcmpCode { get; set; }

        public ushort NextHopMtu { get; set; }

        public string IcmpTypeCode { get; set; } = "-";

        // Raw payload hex dump (hiển thị khi người dùng bật "Show Raw Hex")
        public string RawHex { get; set; } = "";

        // Tuyến đường ghi được khi bật "Record Route (-r)"
        public string RecordRoute { get; set; } = "";
    }
}