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

        // Raw payload hex dump (hiển thị khi người dùng bật "Show Raw Hex")
        public string RawHex { get; set; } = "";
    }
}