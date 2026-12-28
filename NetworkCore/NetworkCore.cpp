#ifndef NETWORKCORE_EXPORTS
#define NETWORKCORE_EXPORTS
#endif
#define WIN32_LEAN_AND_MEAN

#include "NetworkCore.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "iphlpapi.lib")
#endif

#ifndef IP_OPTIONS
#define IP_OPTIONS 1
#endif
#define IP_RECORD_ROUTE 0x7

#ifndef IP_DONTFRAGMENT
#define IP_DONTFRAGMENT 14
#endif

// ============================================================================
// INTERNAL PROTOCOL HEADERS (RFC 791 / RFC 792)
// ============================================================================

#pragma pack(push, 1)

typedef struct _IcmpEchoHeader {
    uint8_t  Type;       // 8 = Echo Request, 0 = Echo Reply
    uint8_t  Code;       // 0
    uint16_t Checksum;   // 16-bit One's complement sum
    uint16_t Identifier; // Process ID
    uint16_t Sequence;   // Sequence number
} IcmpEchoHeader;

typedef struct _IpOptionHeader {
    uint8_t  Code;       // 0x7 = IP_RECORD_ROUTE
    uint8_t  Len;        // 39
    uint8_t  Ptr;        // Starts at 4
    uint32_t Addr[9];    // Up to 9 recorded IPv4 addresses
} IpOptionHeader;

#pragma pack(pop)

static volatile LONG g_wsaRefCount = 0;
static thread_local const volatile int32_t* t_cancelFlag = NULL;

NETCORE_API void NETCORE_CALL Core_SetThreadCancelFlag(const volatile int32_t* cancelFlag) {
    t_cancelFlag = cancelFlag;
}

static inline int IsThreadCancelled(void) {
    return (t_cancelFlag != NULL && (*t_cancelFlag != 0)) ? 1 : 0;
}

// ============================================================================
// HIGH-RESOLUTION TIMER (QueryPerformanceCounter)
// ============================================================================

static double GetElapsedMs(LARGE_INTEGER start, LARGE_INTEGER end, LARGE_INTEGER freq) {
    if (freq.QuadPart == 0) return 0.0;
    return ((double)(end.QuadPart - start.QuadPart) * 1000.0) / (double)freq.QuadPart;
}

// Wait for socket readability (forWrite=0) or writability (forWrite=1) in <=20ms slices
// so a cooperative CancellationToken from C# aborts blocking Winsock waits promptly.
// Returns: 1 = ready, 0 = timeout expired, -1 = socket error, -2 = cancelled.
static int WaitSocketWithCancel(SOCKET sock, int timeoutMs, int forWrite) {
    if (timeoutMs < 1) timeoutMs = 1;
    LARGE_INTEGER freq, t0, tNow;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    while (1) {
        if (IsThreadCancelled()) return -2;

        QueryPerformanceCounter(&tNow);
        double elapsed = GetElapsedMs(t0, tNow, freq);
        int remaining = (int)((double)timeoutMs - elapsed);
        if (remaining <= 0) return 0;

        int sliceMs = remaining > 20 ? 20 : remaining;
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(sock, &fds);

        struct timeval tv;
        tv.tv_sec = sliceMs / 1000;
        tv.tv_usec = (sliceMs % 1000) * 1000;

        int sel = forWrite
            ? select(0, NULL, &fds, NULL, &tv)
            : select(0, &fds, NULL, NULL, &tv);

        if (sel == SOCKET_ERROR) return -1;
        if (IsThreadCancelled()) return -2;
        if (sel > 0 && FD_ISSET(sock, &fds)) return 1;
    }
}

// ============================================================================
// WINSOCK LIFECYCLE
// ============================================================================

NETCORE_API int32_t NETCORE_CALL Core_Init(void) { 
    WSADATA wsaData;
    int res = WSAStartup(MAKEWORD(2, 2), &wsaData);//Yêu cầu hệ thống khởi tạo Winsock phiên bản 2.2, ghi thông tin phiên bản/cấu hình của stack Winsock vào wsaData
    if (res == 0) {//mã lỗi 0 nếu thành công, khác 0 nếu khởi tạo Winsock thất bại
        InterlockedIncrement(&g_wsaRefCount);//biến đếm tham chiếu g_wsaRefCount mới tăng thêm 1, ghi nhận thêm một lần khởi tạo hợp lệ
    }
    return res;
}

NETCORE_API void NETCORE_CALL Core_Cleanup(void) {
    // Giảm nguyên tử nhưng chặn không cho g_wsaRefCount tụt xuống âm nếu gọi thừa Core_Cleanup
    LONG prev;
    do {
        prev = g_wsaRefCount;
        if (prev <= 0) return;
    } while (InterlockedCompareExchange(&g_wsaRefCount, prev - 1, prev) != prev);
    WSACleanup();//Giải phóng tài nguyên
}

// ============================================================================
// 16-BIT INTERNET CHECKSUM (RFC 792)
// ============================================================================

NETCORE_API uint16_t NETCORE_CALL Core_CalculateChecksum(const uint8_t* buffer, int32_t length) {
    if (!buffer || length <= 0) return 0xFFFF;// Bảo vệ con trỏ NULL và độ dài không hợp lệ

    uint32_t sum = 0;// Dùng 32 bit thay vì 16 bit để không bị mất các bit nhớ (carry) phát sinh khi cộng nhiều từ 16-bit liên tiếp.
    int32_t i = 0;

    // Đọc từng cặp byte theo thứ tự Big-Endian của giao thức (không ép con trỏ uint16_t* để tránh lỗi unaligned access & strict-aliasing UB).
    while (i + 1 < length) {
        uint16_t word = (uint16_t)(((uint16_t)buffer[i] << 8) | (uint16_t)buffer[i + 1]);
        sum += word;
        i += 2;
    }

    // Nếu độ dài lẻ, byte cuối đóng vai trò byte cao của từ 16-bit đệm 0x00 ở cuối theo chuẩn RFC 1071.
    if (i < length) {
        sum += (uint16_t)((uint16_t)buffer[i] << 8);
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);// Cộng dồn toàn bộ các bit nhớ 16 bit cao xuống 16 bit thấp.
    }

    return htons((uint16_t)(~sum));// Lấy phần bù 1 (~) và chuẩn hóa về byte order của từ nhớ để ghi thẳng vào trường Checksum trên mọi kiến trúc CPU.
}

// ============================================================================
// HELPER: RESOLVE HOSTNAME OR IPv4 STRING -> sockaddr_in
// ============================================================================

static int ResolveIPv4(const char* host, struct sockaddr_in* outAddr) {
    if (!host || !outAddr) return WSAEINVAL;//Tránh lỗi truy cập con trỏ NULL.

    memset(outAddr, 0, sizeof(*outAddr));//Xóa sạch vùng nhớ cấu trúc địa chỉ
    outAddr->sin_family = AF_INET;//Đặt họ địa chỉ là IPv4 (AF_INET).

    if (inet_pton(AF_INET, host, &outAddr->sin_addr) == 1) {//Nếu host là một địa chỉ IP 
        return 0;//chuyển thẳng sang 4 byte nhị phân và trả về 0 ngay, không tốn thời gian truy vấn DNS.
    }

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;//lấy địa chỉ IPv4

    struct addrinfo* res = NULL;
    int gaiErr = getaddrinfo(host, NULL, &hints, &res);
    if (gaiErr != 0 || res == NULL) {//Nếu thất bại
        return gaiErr != 0 ? gaiErr : WSAHOST_NOT_FOUND;//trả mã lỗi WSA tương ứng (hoặc WSAHOST_NOT_FOUND).
    }

    struct sockaddr_in* ipv4 = (struct sockaddr_in*)res->ai_addr;//Ép kiểu res->ai_addr sang sockaddr_in*
    outAddr->sin_addr = ipv4->sin_addr;//chép sin_addr vào outAddr->sin_addr.
    freeaddrinfo(res);//để giải phóng danh sách kết quả do getaddrinfo cấp phát, tránh memory leak, rồi trả 0 (thành công).
    return 0;
}

// ============================================================================
// HELPER: FORMAT HUMAN-READABLE ICMP STATUS (RFC 792)
// ============================================================================

static void FormatIcmpStatus(uint8_t type, uint8_t code, uint16_t nextHopMtu, char* buf, size_t bufSize) {
    if (type == 0 && code == 0) {
        snprintf(buf, bufSize, "Echo Reply (Type 0, Code 0)");// Đích phản hồi gói Ping thành công
    } else if (type == 11) {// Time Exceeded
        if (code == 0)
            snprintf(buf, bufSize, "Time Exceeded - TTL Expired (Type 11, Code 0)");// Gói tin hết TTL khi đang di chuyển qua router
        else if (code == 1)
            snprintf(buf, bufSize, "Time Exceeded - Fragment Reassembly (Type 11, Code 1)");// Quá thời gian ghép lại các mảnh gói tin bị phân mảnh
        else
            snprintf(buf, bufSize, "Time Exceeded (Type 11, Code %u)", code);// Các trường hợp khác
    } else if (type == 3) {// Destination Unreachable: phân biệt rõ từng mã Code theo RFC 792 / RFC 1191
        switch (code) {
            case 0: snprintf(buf, bufSize, "Network Unreachable (Type 3, Code 0)"); break;// Không thể đến được mạng đích
            case 1: snprintf(buf, bufSize, "Host Unreachable (Type 3, Code 1)"); break;// Không thể đến được máy đích
            case 2: snprintf(buf, bufSize, "Protocol Unreachable (Type 3, Code 2)"); break;// Không thể đến được giao thức
            case 3: snprintf(buf, bufSize, "Port Unreachable (Type 3, Code 3)"); break;// Cổng đích không mở / không có tiến trình lắng nghe
            case 4:
                if (nextHopMtu > 0)
                    snprintf(buf, bufSize, "Fragmentation Needed & DF Set (Type 3, Code 4, MTU=%u)", nextHopMtu);// Gói tin lớn hơn MTU chặng kế tiếp trong khi cờ DF bật
                else
                    snprintf(buf, bufSize, "Fragmentation Needed & DF Set (Type 3, Code 4)");
                break;
            default: snprintf(buf, bufSize, "Destination Unreachable (Type 3, Code %u)", code); break;
        }
    } else {
        snprintf(buf, bufSize, "ICMP (Type %u, Code %u)", type, code);
    }
}

// ============================================================================
// RAW SOCKET ICMP PING / PROBE
// ============================================================================
//Trích xuất và định dạng các địa chỉ IPv4 được ghi lại trong tùy chọn IP Record Route
static void DecodeIpRecordRouteOptions(const uint8_t* recvBuf, uint8_t ihl, char* outRouteCsv, int32_t routeBufSize) {
    if (!outRouteCsv || routeBufSize <= 0) return;//Chống con trỏ NULL và kích thước đệm không hợp lệ
    outRouteCsv[0] = '\0';//đặt chuỗi rỗng outRouteCsv[0] = '\0'.
    //Header IPv4 chuẩn không có Options dài đúng 20 byte
    if (ihl <= 20) return;//nếu ihl <= 20 nghĩa là gói tin không mang IP Options nào.

    const IpOptionHeader* ipopt = (const IpOptionHeader*)(recvBuf + 20);//Trỏ ipopt tới recvBuf + 20 (vùng ngay sau 20 byte header IPv4 chuẩn).
    if (ipopt->Code != IP_RECORD_ROUTE || ipopt->Ptr < 4) return;//Kiểm tra ipopt->Code == IP_RECORD_ROUTE (0x7) và ipopt->Ptr >= 4 (vì 3 byte đầu là Code, Len, Ptr)

    int count = (ipopt->Ptr / 4) - 1;//ví dụ Ptr = 8 nghĩa là đã ghi 1 IP đầu tiên ở offset 4..7, (8 / 4) - 1 = 1 địa chỉ
    if (count > 9) count = 9;//vì IpOptionHeader (Len = 39 byte) chỉ chứa tối đa 9 địa chỉ IPv4 (3 + 9 * 4 = 39 byte).

    int pos = 0;
    for (int i = 0; i < count; i++) {
        char ipStr[32] = {0};
        struct in_addr addr;
        addr.s_addr = ipopt->Addr[i];
        if (!inet_ntop(AF_INET, &addr, ipStr, sizeof(ipStr))) continue;//đổi từ dạng nhị phân sang chuỗi IPv4.

        int written = snprintf(outRouteCsv + pos, (size_t)(routeBufSize - pos), "%s%s", (pos > 0 ? " -> " : ""), ipStr);//nối các IP liên tiếp nhau qua dấu " -> "
        if (written <= 0 || pos + written >= routeBufSize) break;//dừng sớm nếu ghi lỗi hoặc sắp chạm giới hạn routeBufSize
        pos += written;
    }
}

NETCORE_API int32_t NETCORE_CALL Core_DecodeIcmpReplyPacket(
    const uint8_t* recvBuf,
    int32_t bytesRead,
    uint16_t expectedId,
    uint16_t expectedSequence,
    int32_t acceptTimeExceeded,
    int32_t recordRoute,
    CorePingResult* outResult,
    char* outRouteCsv,
    int32_t routeBufSize)
{
    if (!recvBuf || !outResult || bytesRead < 28) return 0; // Tối thiểu 20B IPv4 + 8B ICMP

    uint8_t ihl = (recvBuf[0] & 0x0F) * 4;
    if (ihl < 20 || bytesRead < ihl + 8) return 0;// Kiểm tra độ dài header IPv4 hợp lệ (ihl >= 20) và đủ dữ liệu ICMP

    uint8_t replyTtl = recvBuf[8];// Lấy giá trị TTL từ header IPv4 của gói phản hồi (byte thứ 8)
    const uint8_t* icmpPtr = recvBuf + ihl;// Trỏ tới vị trí bắt đầu của header ICMP
    int icmpLen = bytesRead - ihl;

    uint8_t icmpType = icmpPtr[0];
    uint8_t icmpCode = icmpPtr[1];

    // Case 1: Echo Reply (Type 0)
    if (icmpType == 0 && icmpLen >= 8) {
        const IcmpEchoHeader* replyHdr = (const IcmpEchoHeader*)icmpPtr;
        uint16_t rId = ntohs(replyHdr->Identifier);
        uint16_t rSeq = ntohs(replyHdr->Sequence);

        if (rId != expectedId || rSeq != expectedSequence) {
            return 0;
        }

        outResult->Success = 1;
        outResult->IcmpType = icmpType;
        outResult->IcmpCode = icmpCode;
        outResult->Sequence = rSeq;
        outResult->ReplyTtl = replyTtl;
        outResult->PayloadBytes = (uint16_t)(icmpLen - 8);
        int copyLen = bytesRead > 256 ? 256 : bytesRead;
        outResult->RawPacketLength = copyLen;
        memcpy(outResult->RawPacket, recvBuf, (size_t)copyLen);

        struct in_addr srcIp;
        memcpy(&srcIp.s_addr, recvBuf + 12, sizeof(uint32_t));
        inet_ntop(AF_INET, &srcIp, outResult->ReplyIp, sizeof(outResult->ReplyIp));
        FormatIcmpStatus(icmpType, icmpCode, 0, outResult->StatusMessage, sizeof(outResult->StatusMessage));
        if (recordRoute && ihl > 20) {
            DecodeIpRecordRouteOptions(recvBuf, ihl, outRouteCsv, routeBufSize);
        }
        return 1;
    }

    // Case 2: ICMP Error Messages (Type 11 Time Exceeded / Type 3 Dest Unreachable)
    // Payload chứa: 8B ICMP error header + Original IP Header + 8B đầu của gói ICMP gốc
    if ((icmpType == 11 || icmpType == 3) && icmpLen >= 8 + 20 + 8) {
        const uint8_t* origIp = icmpPtr + 8;
        uint8_t origIhl = (origIp[0] & 0x0F) * 4;
        if (origIhl < 20 || origIp[9] != IPPROTO_ICMP) return 0;
        if (icmpLen < 8 + origIhl + 8) return 0;

        const IcmpEchoHeader* origIcmp = (const IcmpEchoHeader*)(origIp + origIhl);
        uint16_t origId = ntohs(origIcmp->Identifier);
        uint16_t origSeq = ntohs(origIcmp->Sequence);

        if (origId != expectedId || origSeq != expectedSequence) {
            return 0;
        }

        outResult->Success = (acceptTimeExceeded && icmpType == 11) ? 1 : 0;
        outResult->IcmpType = icmpType;
        outResult->IcmpCode = icmpCode;
        outResult->Sequence = origSeq;
        outResult->ReplyTtl = replyTtl;
        int copyLen = bytesRead > 256 ? 256 : bytesRead;
        outResult->RawPacketLength = copyLen;
        memcpy(outResult->RawPacket, recvBuf, (size_t)copyLen);

        // Trích xuất Next-Hop MTU cho Type 3 Code 4 (Fragmentation Needed and DF Set)
        if (icmpType == 3 && icmpCode == 4) {
            outResult->NextHopMtu = (uint16_t)((icmpPtr[6] << 8) | icmpPtr[7]);
        }

        struct in_addr srcIp;
        memcpy(&srcIp.s_addr, recvBuf + 12, sizeof(uint32_t));
        inet_ntop(AF_INET, &srcIp, outResult->ReplyIp, sizeof(outResult->ReplyIp));
        FormatIcmpStatus(icmpType, icmpCode, outResult->NextHopMtu, outResult->StatusMessage, sizeof(outResult->StatusMessage));
        return 1;
    }

    return 0;
}

static volatile LONG g_icmpIdCounter = 0;

// Cap phat ICMP Identifier 16-bit rieng cho tung probe trong cung tien trinh,
// tranh dung chung PID giua cac luong Scan IP / Ping / Tracert chay dong thoi.
static uint16_t AllocateIcmpProbeId(void)
{
    uint32_t base = (GetCurrentProcessId() * 257u) & 0xFFFFu;
    uint32_t step = (uint32_t)InterlockedIncrement(&g_icmpIdCounter);
    return (uint16_t)((base + step) & 0xFFFFu);
}

// Kiem tra dia chi IP cua goi phan hoi ICMP co thuc su thuoc probe dang cho hay khong:
// - Type 0 (Echo Reply): IP nguon (fromAddr va IPv4 header +12) phai trung IP dich destIp.
// - Type 11 / Type 3 (Error tu router trung gian): IP dich trong header goc nhung o payload (+16) phai trung destIp.
static int DoesIcmpReplyMatchTarget(
    const uint8_t* recvBuf,
    int32_t bytesRead,
    uint32_t fromIpNetworkOrder,
    uint32_t expectedDestIpNetworkOrder)
{
    if (!recvBuf || bytesRead < 28) return 0;

    uint8_t ihl = (uint8_t)((recvBuf[0] & 0x0F) * 4);
    if (ihl < 20 || bytesRead < ihl + 8) return 0;

    uint8_t icmpType = recvBuf[ihl];
    if (icmpType == 0) {
        uint32_t hdrSrcIp = 0;
        memcpy(&hdrSrcIp, recvBuf + 12, sizeof(uint32_t));
        return (fromIpNetworkOrder == expectedDestIpNetworkOrder &&
                hdrSrcIp == expectedDestIpNetworkOrder) ? 1 : 0;
    }

    if (icmpType == 11 || icmpType == 3) {
        int icmpLen = bytesRead - ihl;
        if (icmpLen < 8 + 20 + 8) return 0;
        const uint8_t* origIp = recvBuf + ihl + 8;
        uint8_t origIhl = (uint8_t)((origIp[0] & 0x0F) * 4);
        if (origIhl < 20 || origIp[9] != IPPROTO_ICMP) return 0;
        if (icmpLen < 8 + origIhl + 8) return 0;

        uint32_t origDestIp = 0;
        memcpy(&origDestIp, origIp + 16, sizeof(uint32_t));
        return (origDestIp == expectedDestIpNetworkOrder) ? 1 : 0;
    }

    return 0;
}

static int IsRunningAsAdmin(void)
{
    BOOL isAdmin = FALSE;
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    PSID administratorsGroup = NULL;

    if (AllocateAndInitializeSid(
            &ntAuthority,
            2,
            SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS,
            0, 0, 0, 0, 0, 0,
            &administratorsGroup))
    {
        if (!CheckTokenMembership(NULL, administratorsGroup, &isAdmin))
        {
            isAdmin = FALSE;
        }
        FreeSid(administratorsGroup);
    }

    return isAdmin ? 1 : 0;
}

static int32_t SendRawIcmpProbe(
    const char* targetHost,
    int32_t payloadSize,
    int32_t ttl,
    int32_t dontFragment,
    int32_t timeoutMs,
    uint16_t sequence,
    int32_t acceptTimeExceeded,
    int32_t recordRoute,
    CorePingResult* outResult,
    char* outRouteCsv,
    int32_t routeBufSize)
{
    if (outRouteCsv && routeBufSize > 0)//Nếu có truyền vào bộ đệm lộ trình (Record Route)
    {
        outRouteCsv[0] = '\0';//ký tự đầu thành null-terminator để đảm bảo nó là chuỗi rỗng sạch sẽ (tránh chứa rác nếu hàm thoát sớm vì lỗi).
    }
    if (!outResult) return -1;//Kiểm tra con trỏ kết quả; nếu NULL thì thoát ngay, tránh crash.
    memset(outResult, 0, sizeof(*outResult));//Xóa toàn bộ các trường trong CorePingResult về 0
    snprintf(outResult->ReplyIp, sizeof(outResult->ReplyIp), "*");//Đặt mặc định ReplyIp là "*", chỉ ghi đè thành IP thật khi nhận được gói trả lời.

    if (payloadSize < 0) payloadSize = 0;//Tránh kích thước âm hoặc vượt quá giới hạn tối đa của gói IPv4
    if (payloadSize > 65000) payloadSize = 65000;//Tránh kích thước âm hoặc vượt quá giới hạn tối đa của gói IPv4
    if (ttl < 1) ttl = 1;
    if (ttl > 255) ttl = 255;//Đúng chuẩn phạm vi 1 byte của trường TTL trong IPv4 Header
    if (timeoutMs < 100) timeoutMs = 100;//Đảm bảo thời gian chờ không nhỏ hơn 100ms

    if (IsThreadCancelled()) {
        outResult->WsaError = WSA_OPERATION_ABORTED;
        snprintf(outResult->StatusMessage, sizeof(outResult->StatusMessage), "Operation Cancelled");
        return -1;
    }

    // Bat buoc quyen Administrator truoc khi mo Raw Socket (chong hanh vi cho phep khong dong nhat giua cac ban Windows)
    if (!IsRunningAsAdmin()) {
        outResult->WsaError = WSAEACCES; // 10013
        snprintf(outResult->StatusMessage, sizeof(outResult->StatusMessage), "Access Denied: Raw Socket requires Administrator");
        return -1;
    }

    // có nhiệm vụ khởi tạo Winsock 2.2 cục bộ cho lượt gọi probe hiện tại trước khi thực hiện phân giải địa chỉ và mở raw socket.
    WSADATA wsaData;//Khai báo cấu trúc để Winsock ghi thông tin phiên bản và cấu hình của thư viện socket trên Windows.
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {//Yêu cầu khởi tạo Winsock phiên bản 2.2
        outResult->WsaError = WSAGetLastError();
        snprintf(outResult->StatusMessage, sizeof(outResult->StatusMessage), "WSAStartup failed");//WSAStartup trả về trực tiếp mã lỗi khác 0 khi thất bại.
        return -1;
    }
    //phân giải địa chỉ đích trước khi tạo Raw Socket
    struct sockaddr_in destAddr; //Khai báo cấu trúc địa chỉ IPv4 để lưu IP đích dạng nhị phân.
    int resolveErr = ResolveIPv4(targetHost, &destAddr);//Gọi hàm nội bộ ResolveIPv4 để chuyển targetHost
    if (resolveErr != 0) {//Nếu không phân giải được (ví dụ tên miền không tồn tại hoặc mất mạng)
        outResult->WsaError = resolveErr;//Ghi mã lỗi resolveErr vào outResult->WsaError.
        snprintf(outResult->StatusMessage, sizeof(outResult->StatusMessage), "DNS/IP resolve failed (%d)", resolveErr);//Ghi thông báo "DNS/IP resolve failed (%d)" vào StatusMessage.
        WSACleanup();//Giải phóng tài nguyên Winsock đã khởi tạo trước đó để tránh rò rỉ bộ nhớ.
        return -1;
    }
    //tạo một raw socket IPv4 phục vụ gửi/nhận gói ICMP và xử lý lỗi (đặc biệt là lỗi thiếu quyền Administrator trên Windows) nếu việc mở socket thất bại
    SOCKET rawSock = WSASocketA(AF_INET, SOCK_RAW, IPPROTO_ICMP, NULL, 0, WSA_FLAG_OVERLAPPED); //khởi tạo rawSock 
    if (rawSock == INVALID_SOCKET) {//Khi tạo socket thất bại
        int err = WSAGetLastError();//lấy mã lỗi qua WSAGetLastError()
        outResult->WsaError = err;//gán vào outResult->WsaError.
        if (err == WSAEACCES) {//ứng dụng chưa được chạy với quyền Administrator
            snprintf(outResult->StatusMessage, sizeof(outResult->StatusMessage), "Access Denied: Raw Socket requires Administrator");
        } else {//các mã lỗi khác 
            snprintf(outResult->StatusMessage, sizeof(outResult->StatusMessage), "WSASocket failed (%d)", err);
        }
        WSACleanup();//Giải phóng lượt WSAStartup đã gọi ở đầu SendRawIcmpProbe
        return -1;
    }

    // thiết lập giá trị TTL (Time To Live) cho các gói tin IPv4 gửi đi qua raw socket.
    DWORD optTtl = (DWORD)ttl;//Ép kiểu ttl (1..255) sang DWORD (kiểu số nguyên không dấu 32-bit)
    setsockopt(rawSock, IPPROTO_IP, IP_TTL, (const char*)&optTtl, sizeof(optTtl));//cấu hình hành vi và các tham số điều khiển của socket 
    //rawSock: Socket thô, IPPROTO_IP: tùy chọn ở tầng IP, IP_TTL: thiết lập TTL, (const char*)&optTtl: con trỏ tới giá trị TTL, sizeof(optTtl): kích thước của giá trị TTL.
    
    // Ccấu hình tùy chọn IP Record Route (-r) để yêu cầu các router dọc đường ghi lại địa chỉ IP của chúng vào phần mở rộng của IPv4 Header
    if (recordRoute) {
        IpOptionHeader ipopt;
        memset(&ipopt, 0, sizeof(ipopt));
        ipopt.Code = IP_RECORD_ROUTE;
        ipopt.Ptr = 4;
        ipopt.Len = 39;
        setsockopt(rawSock, IPPROTO_IP, IP_OPTIONS, (const char*)&ipopt, sizeof(ipopt));
    }

    // cấu hình bit Don't Fragment (DF) trong IPv4 Header để phục vụ kiểm tra Path MTU Discovery (PMTU-D)
    DWORD optDf = dontFragment ? 1 : 0;
    setsockopt(rawSock, IPPROTO_IP, IP_DONTFRAGMENT, (const char*)&optDf, sizeof(optDf));

    // thiết lập thời gian chờ tối đa (timeout)
    DWORD rcvTimeout = (DWORD)timeoutMs;
    setsockopt(rawSock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&rcvTimeout, sizeof(rcvTimeout));// thiết lập thời gian chờ phản hồi Echo Reply
    setsockopt(rawSock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&rcvTimeout, sizeof(rcvTimeout));// thiết lập thời gian chờ gửi gói tin Echo Request

    // dựng gói ICMP Echo Request, tính checksum, bấm giờ độ phân giải cao và gửi gói đi qua raw socket.
    int packetSize = (int)sizeof(IcmpEchoHeader) + payloadSize;
    uint8_t* sendBuf = (uint8_t*)malloc((size_t)packetSize);//Cấp phát động vùng nhớ chứa gói ICMP gửi đi
    uint8_t* recvBuf = (uint8_t*)malloc(65536);//Cấp phát động vùng nhớ 65536 byte (kích thước tối đa của một gói IPv4)
    if (!sendBuf || !recvBuf) {//Nếu một trong hai con trỏ là NULL
        free(sendBuf);// Giải phóng sendBuf nếu đã cấp phát
        free(recvBuf);// giải phóng recvBuf nếu đã cấp phát
        closesocket(rawSock);
        WSACleanup();
        return -1;
    }
    //Điền header ICMP Echo Request & tạo dữ liệu payload
    // Cap phat Identifier rieng cho tung probe (ket hop PID + bo dem nguyen tu InterlockedIncrement)
    uint16_t probeId = AllocateIcmpProbeId();
    IcmpEchoHeader* hdr = (IcmpEchoHeader*)sendBuf;
    hdr->Type = 8; // Echo Request
    hdr->Code = 0;
    hdr->Checksum = 0;
    hdr->Identifier = htons(probeId);
    hdr->Sequence = htons(sequence);

    for (int i = 0; i < payloadSize; i++) {
        sendBuf[sizeof(IcmpEchoHeader) + i] = (uint8_t)(i & 0xFF);
    }
    //Tính checksum ICMP & bắt đầu bấm giờ RTT
    hdr->Checksum = Core_CalculateChecksum(sendBuf, packetSize);

    LARGE_INTEGER freq, tStart, tNow;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&tStart);
    //Gửi gói tin bằng sendto & xử lý lỗi gửi
    int sent = sendto(rawSock, (const char*)sendBuf, packetSize, 0, (struct sockaddr*)&destAddr, sizeof(destAddr));//Đẩy gói ICMP từ sendBuf ra địa chỉ đích destAddr thông qua rawSock
    if (sent == SOCKET_ERROR) {
        int err = WSAGetLastError();
        outResult->WsaError = err;
        if (err == WSAEMSGSIZE) {
            snprintf(outResult->StatusMessage, sizeof(outResult->StatusMessage), "DF Set: Packet Too Big (10040)");
        } else {
            snprintf(outResult->StatusMessage, sizeof(outResult->StatusMessage), "sendto failed (%d)", err);
        }
        free(sendBuf);
        free(recvBuf);
        closesocket(rawSock);
        WSACleanup();
        return -1;
    }

    // vòng lặp nhận và phân loại gói phản hồi ICMP (chia lát cắt select <=20ms để hỗ trợ hủy từ CancellationToken)
    while (1) {
        if (IsThreadCancelled()) {
            outResult->WsaError = WSA_OPERATION_ABORTED;
            snprintf(outResult->StatusMessage, sizeof(outResult->StatusMessage), "Operation Cancelled");
            break;
        }

        QueryPerformanceCounter(&tNow);
        double elapsed = GetElapsedMs(tStart, tNow, freq);
        if (elapsed >= (double)timeoutMs) {// Nếu đã hết thời gian chờ
            outResult->WsaError = WSAETIMEDOUT;
            snprintf(outResult->StatusMessage, sizeof(outResult->StatusMessage), "Request Timed Out");
            break;
        }

        int remaining = (int)((double)timeoutMs - elapsed);// Tính thời gian còn lại trước khi hết timeout
        if (remaining < 1) remaining = 1;

        int waitRes = WaitSocketWithCancel(rawSock, remaining, 0);
        if (waitRes == -2) {
            outResult->WsaError = WSA_OPERATION_ABORTED;
            snprintf(outResult->StatusMessage, sizeof(outResult->StatusMessage), "Operation Cancelled");
            break;
        }
        if (waitRes == 0) {
            outResult->WsaError = WSAETIMEDOUT;
            snprintf(outResult->StatusMessage, sizeof(outResult->StatusMessage), "Request Timed Out");
            break;
        }
        if (waitRes < 0) {
            int err = WSAGetLastError();
            outResult->WsaError = err;
            snprintf(outResult->StatusMessage, sizeof(outResult->StatusMessage), "select failed (%d)", err);
            break;
        }

        struct sockaddr_in fromAddr;//Khai báo cấu trúc địa chỉ IPv4 để lưu thông tin nguồn của gói tin nhận được
        int fromLen = sizeof(fromAddr);
        int bytesRead = recvfrom(rawSock, (char*)recvBuf, 65536, 0, (struct sockaddr*)&fromAddr, &fromLen);//Nhận gói tin từ rawSock, lưu vào recvBuf, đồng thời ghi thông tin địa chỉ nguồn vào fromAddr
        QueryPerformanceCounter(&tNow);
        //Xử lý lỗi recvfrom & bóc tách header IPv4 / ICMP
        if (bytesRead == SOCKET_ERROR) {
            int err = WSAGetLastError();
            outResult->WsaError = err;
            if (err == WSAETIMEDOUT) {
                snprintf(outResult->StatusMessage, sizeof(outResult->StatusMessage), "Request Timed Out");
            } else {
                snprintf(outResult->StatusMessage, sizeof(outResult->StatusMessage), "recvfrom failed (%d)", err);
            }
            break;
        }

        // Doi chieu dong thoi: (1) Identifier + Sequence, (2) IP nguon/dich cua phan hoi.
        // Giai ma vao bien tam de goi bi loai khong ghi de vao outResult.
        CorePingResult candidate;
        memset(&candidate, 0, sizeof(candidate));
        char candidateRoute[256];
        candidateRoute[0] = '\0';

        if (DoesIcmpReplyMatchTarget(
                recvBuf,
                bytesRead,
                fromAddr.sin_addr.s_addr,
                destAddr.sin_addr.s_addr) == 1 &&
            Core_DecodeIcmpReplyPacket(
                recvBuf,
                bytesRead,
                probeId,
                sequence,
                acceptTimeExceeded,
                recordRoute,
                &candidate,
                candidateRoute,
                (int32_t)sizeof(candidateRoute)) == 1)
        {
            *outResult = candidate;
            outResult->RttMs = GetElapsedMs(tStart, tNow, freq);
            inet_ntop(AF_INET, &fromAddr.sin_addr, outResult->ReplyIp, sizeof(outResult->ReplyIp));
            if (outRouteCsv && routeBufSize > 0 && candidateRoute[0] != '\0') {
                snprintf(outRouteCsv, (size_t)routeBufSize, "%s", candidateRoute);
            }
            break;
        }
    }

    free(sendBuf);
    free(recvBuf);
    closesocket(rawSock);
    WSACleanup();
    return outResult->Success ? 0 : 1;
}

NETCORE_API int32_t NETCORE_CALL Core_IcmpPing(
    const char* targetHost,
    int32_t payloadSize,
    int32_t ttl,
    int32_t dontFragment,
    int32_t timeoutMs,
    uint16_t sequence,
    CorePingResult* outResult)
{
    return SendRawIcmpProbe(targetHost, payloadSize, ttl, dontFragment, timeoutMs, sequence, 0, 0, outResult, NULL, 0);
}

NETCORE_API int32_t NETCORE_CALL Core_IcmpPingRecordRoute(
    const char* targetHost,
    int32_t payloadSize,
    int32_t ttl,
    int32_t dontFragment,
    int32_t timeoutMs,
    uint16_t sequence,
    CorePingResult* outResult,
    char* outRouteCsv,
    int32_t routeBufSize)
{
    return SendRawIcmpProbe(targetHost, payloadSize, ttl, dontFragment, timeoutMs, sequence, 0, 1, outResult, outRouteCsv, routeBufSize);
}

NETCORE_API int32_t NETCORE_CALL Core_TraceHop(
    const char* targetHost,
    int32_t hopTtl,
    int32_t timeoutMs,
    uint16_t sequence,
    CorePingResult* outResult)
{
    return SendRawIcmpProbe(targetHost, 32, hopTtl, 0, timeoutMs, sequence, 1, 0, outResult, NULL, 0);
}

// ============================================================================
// RETRIEVE DNS SERVERS FROM WINDOWS REGISTRY
// ============================================================================

NETCORE_API int32_t NETCORE_CALL Core_GetDnsServersFromRegistry(
    char* outCsvBuffer,
    int32_t bufferSize)
{
    if (!outCsvBuffer || bufferSize <= 0) return 0;
    outCsvBuffer[0] = '\0';

    const char* basePath = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces";
    HKEY hKey = NULL;// Khai báo con trỏ HKEY để mở khóa registry
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, basePath, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        return 0;
    }

    DWORD subKeyCount = 0;
    RegQueryInfoKeyA(hKey, NULL, NULL, NULL, &subKeyCount, NULL, NULL, NULL, NULL, NULL, NULL, NULL);

    int serverCount = 0;
    int pos = 0;
    const char* valueNames[2] = { "NameServer", "DhcpNameServer" };

    for (DWORD i = 0; i < subKeyCount; i++) {
        char subName[256] = {0};
        DWORD subNameLen = sizeof(subName);
        if (RegEnumKeyExA(hKey, i, subName, &subNameLen, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) {
            continue;
        }

        char fullPath[512] = {0};
        snprintf(fullPath, sizeof(fullPath), "%s\\%s", basePath, subName);//Ghép chuỗi basePath với tên card mạng subName (vừa lấy được từ RegEnumKeyExA), ngăn cách nhau bởi 1 dấu \

        HKEY hInter = NULL;// Mở khóa con của card mạng để đọc giá trị NameServer và DhcpNameServer
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, fullPath, 0, KEY_READ, &hInter) != ERROR_SUCCESS) {
            continue;
        }

        for (int v = 0; v < 2; v++) {
            char valBuf[512] = {0};
            DWORD valLen = sizeof(valBuf);
            if (RegQueryValueExA(hInter, valueNames[v], NULL, NULL, (LPBYTE)valBuf, &valLen) == ERROR_SUCCESS && valBuf[0] != '\0') {
                char* context = NULL;
                char* token = strtok_s(valBuf, ", ", &context);
                while (token != NULL) {
                    // Validate IPv4 before adding
                    struct in_addr testAddr;
                    if (inet_pton(AF_INET, token, &testAddr) == 1) {
                        // Exact token boundary check (prevents prefix false-positives like 192.168.1.1 matching 192.168.1.10)
                        bool duplicate = false;
                        size_t tokLen = strlen(token);
                        const char* p = outCsvBuffer;
                        while ((p = strstr(p, token)) != NULL) {
                            bool startOk = (p == outCsvBuffer) || (*(p - 1) == ',');
                            bool endOk = (p[tokLen] == '\0') || (p[tokLen] == ',');
                            if (startOk && endOk) {
                                duplicate = true;
                                break;
                            }
                            p += tokLen;
                        }

                        if (!duplicate) {
                            int written = snprintf(outCsvBuffer + pos, (size_t)(bufferSize - pos), "%s%s", (pos > 0 ? "," : ""), token);
                            if (written > 0 && pos + written < bufferSize) {
                                pos += written;
                                serverCount++;
                            }
                        }
                    }
                    token = strtok_s(NULL, ", ", &context);
                }
            }
        }

        RegCloseKey(hInter);
    }

    RegCloseKey(hKey);
    return serverCount;
}

// ============================================================================
// DNS WIRE-FORMAT QUERY (RFC 1035 + EDNS0 + RFC 7766 TCP FALLBACK)
// ============================================================================

static int WriteDnsLabelName(uint8_t* buf, int maxLen, int offset, const char* domain) {
    if (!domain || domain[0] == '\0') return -1;

    if (strcmp(domain, ".") == 0) {
        if (offset >= maxLen) return -1;
        buf[offset++] = 0;
        return offset;
    }

    const char* p = domain;
    while (*p) {
        const char* dot = strchr(p, '.');
        int labelLen = dot ? (int)(dot - p) : (int)strlen(p);

        if (labelLen == 0) {
            if (dot) { p = dot + 1; continue; }
            break;
        }
        if (labelLen > 63 || offset + 1 + labelLen >= maxLen) return -1;

        buf[offset++] = (uint8_t)labelLen;
        memcpy(buf + offset, p, (size_t)labelLen);
        offset += labelLen;

        if (!dot) break;
        p = dot + 1;
    }

    if (offset >= maxLen) return -1;
    buf[offset++] = 0; // Root terminator
    return offset;
}

static int RecvTcpExactWithCancel(
    SOCKET tcpSock,
    uint8_t* dst,
    int totalBytes,
    int timeoutMs,
    int* outWsaErr)
{
    int received = 0;
    while (received < totalBytes) {
        int waitRes = WaitSocketWithCancel(tcpSock, timeoutMs, 0);
        if (waitRes != 1) {
            *outWsaErr = (waitRes == -2) ? WSA_OPERATION_ABORTED : ((waitRes == 0) ? WSAETIMEDOUT : WSAGetLastError());
            return -1;
        }
        int r = recv(tcpSock, (char*)dst + received, totalBytes - received, 0);
        if (r == 0) {
            *outWsaErr = WSAECONNRESET;
            return -1;
        }
        if (r < 0) {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK) continue;
            *outWsaErr = err;
            return -1;
        }
        received += r;
    }
    return 0;
}

static int SendDnsOverTcp(
    const struct sockaddr_in* dnsAddr,
    const uint8_t* queryBuf,
    int queryLen,
    int timeoutMs,
    uint8_t* respBuf,
    int maxRespLen,
    int* outRespLen,
    int* outWsaErr)
{
    if (IsThreadCancelled()) {
        *outWsaErr = WSA_OPERATION_ABORTED;
        return -1;
    }

    SOCKET tcpSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (tcpSock == INVALID_SOCKET) {
        *outWsaErr = WSAGetLastError();
        return -1;
    }

    // Dùng non-blocking I/O kết hợp WaitSocketWithCancel để ngắt ngay khi người dùng bấm STOP
    u_long nonBlocking = 1;
    ioctlsocket(tcpSock, FIONBIO, &nonBlocking);

    if (connect(tcpSock, (const struct sockaddr*)dnsAddr, sizeof(*dnsAddr)) == SOCKET_ERROR) {
        int err = WSAGetLastError();
        if (err != WSAEWOULDBLOCK) {
            *outWsaErr = err;
            closesocket(tcpSock);
            return -1;
        }
        int waitRes = WaitSocketWithCancel(tcpSock, timeoutMs, 1);
        if (waitRes != 1) {
            *outWsaErr = (waitRes == -2) ? WSA_OPERATION_ABORTED : ((waitRes == 0) ? WSAETIMEDOUT : WSAGetLastError());
            closesocket(tcpSock);
            return -1;
        }
        int soError = 0;
        int optLen = sizeof(soError);
        if (getsockopt(tcpSock, SOL_SOCKET, SO_ERROR, (char*)&soError, &optLen) != 0 || soError != 0) {
            *outWsaErr = (soError != 0) ? soError : WSAGetLastError();
            closesocket(tcpSock);
            return -1;
        }
    }

    // RFC 7766: 2-byte big-endian length prefix before DNS message
    uint8_t prefix[2] = { (uint8_t)((queryLen >> 8) & 0xFF), (uint8_t)(queryLen & 0xFF) };
    if (send(tcpSock, (const char*)prefix, 2, 0) != 2 ||
        send(tcpSock, (const char*)queryBuf, queryLen, 0) != queryLen) {
        *outWsaErr = WSAGetLastError();
        closesocket(tcpSock);
        return -1;
    }

    uint8_t lenBuf[2];
    if (RecvTcpExactWithCancel(tcpSock, lenBuf, 2, timeoutMs, outWsaErr) != 0) {
        closesocket(tcpSock);
        return -1;
    }

    int msgLen = (lenBuf[0] << 8) | lenBuf[1];
    if (msgLen < 12 || msgLen > maxRespLen) {
        *outWsaErr = WSAEMSGSIZE;
        closesocket(tcpSock);
        return -1;
    }

    if (RecvTcpExactWithCancel(tcpSock, respBuf, msgLen, timeoutMs, outWsaErr) != 0) {
        closesocket(tcpSock);
        return -1;
    }

    *outRespLen = msgLen;
    closesocket(tcpSock);
    return 0;
}

NETCORE_API int32_t NETCORE_CALL Core_DnsQuery(
    const char* domain,
    const char* dnsServerIp,
    uint16_t qtype,
    uint16_t port,
    int32_t timeoutMs,
    int32_t forceTcp,
    CoreDnsResult* outResult)
{
    if (!outResult) return -1;
    memset(outResult, 0, sizeof(*outResult));

    if (timeoutMs < 100) timeoutMs = 100;
    if (port == 0) port = 53;

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        outResult->WsaError = WSAGetLastError();
        return -1;
    }

    struct sockaddr_in dnsAddr;
    memset(&dnsAddr, 0, sizeof(dnsAddr));
    dnsAddr.sin_family = AF_INET;
    dnsAddr.sin_port = htons(port);
    if (inet_pton(AF_INET, dnsServerIp, &dnsAddr.sin_addr) != 1) {// 
        outResult->WsaError = WSAEINVAL;
        WSACleanup();
        return -1;
    }

    // Build DNS Query Packet (RFC 1035)
    LARGE_INTEGER freq, tStart, tEnd;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&tStart);

    uint16_t txId = (uint16_t)((tStart.LowPart ^ GetCurrentProcessId()) & 0xFFFF);
    if (txId == 0) txId = 0x1A2B;
    outResult->TransactionId = txId;

    uint8_t* q = outResult->QueryPacket;
    int offset = 0;

    // Header (12 bytes)
    q[offset++] = (uint8_t)(txId >> 8);
    q[offset++] = (uint8_t)(txId & 0xFF);
    q[offset++] = 0x01; // RD = 1 (Recursion Desired)
    q[offset++] = 0x00; 
    q[offset++] = 0x00; q[offset++] = 0x01; // QDCOUNT = 1
    q[offset++] = 0x00; q[offset++] = 0x00; // ANCOUNT = 0
    q[offset++] = 0x00; q[offset++] = 0x00; // NSCOUNT = 0
    q[offset++] = 0x00; q[offset++] = 0x01; // ARCOUNT = 1 (EDNS0 OPT)

    // Question Section
    offset = WriteDnsLabelName(q, sizeof(outResult->QueryPacket), offset, domain);
    if (offset < 0 || offset + 15 > (int)sizeof(outResult->QueryPacket)) {
        outResult->WsaError = WSAEINVAL;
        WSACleanup();
        return -1;
    }

    q[offset++] = (uint8_t)(qtype >> 8);
    q[offset++] = (uint8_t)(qtype & 0xFF);
    q[offset++] = 0x00; q[offset++] = 0x01; // QCLASS = IN

    // EDNS(0) OPT Pseudo-Record (RFC 6891, Type 41, UDP buffer = 4096)
    q[offset++] = 0x00; // Root NAME
    q[offset++] = 0x00; q[offset++] = 41;   // TYPE = OPT (41)
    q[offset++] = 0x10; q[offset++] = 0x00; // CLASS = 4096 bytes
    q[offset++] = 0x00; q[offset++] = 0x00; // Extended RCODE & Version
    q[offset++] = 0x00; q[offset++] = 0x00; // Z flags
    q[offset++] = 0x00; q[offset++] = 0x00; // RDLENGTH = 0

    outResult->QueryLength = offset;

    int respLen = 0;
    int wsaErr = 0;
    int needTcp = forceTcp ? 1 : 0;

    if (!needTcp) {
        if (IsThreadCancelled()) {
            outResult->WsaError = WSA_OPERATION_ABORTED;
            WSACleanup();
            return -1;
        }

        SOCKET udpSock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (udpSock == INVALID_SOCKET) {
            outResult->WsaError = WSAGetLastError();
            WSACleanup();
            return -1;
        }

        if (sendto(udpSock, (const char*)q, offset, 0, (struct sockaddr*)&dnsAddr, sizeof(dnsAddr)) == SOCKET_ERROR) {
            outResult->WsaError = WSAGetLastError();
            closesocket(udpSock);
            WSACleanup();
            return -1;
        }

        int waitRes = WaitSocketWithCancel(udpSock, timeoutMs, 0);// Cho phan hoi tu DNS Sever trong khoang timeoutMs (ms) hoac bi huy boi CancellationToken
        if (waitRes != 1) {
            outResult->WsaError = (waitRes == -2) ? WSA_OPERATION_ABORTED : ((waitRes == 0) ? WSAETIMEDOUT : WSAGetLastError());
            closesocket(udpSock);
            WSACleanup();
            return -1;
        }

        struct sockaddr_in fromAddr;
        int fromLen = sizeof(fromAddr);
        int r = recvfrom(udpSock, (char*)outResult->ResponsePacket, sizeof(outResult->ResponsePacket), 0, (struct sockaddr*)&fromAddr, &fromLen);
        closesocket(udpSock);

        if (r == SOCKET_ERROR || r < 12) {
            outResult->WsaError = (r == SOCKET_ERROR) ? WSAGetLastError() : WSAEMSGSIZE;
            WSACleanup();
            return -1;
        }

        respLen = r;
        uint16_t flags = (uint16_t)((outResult->ResponsePacket[2] << 8) | outResult->ResponsePacket[3]);
        if ((flags & 0x0200) != 0) {
            needTcp = 1; // TC bit set -> RFC 7766 TCP Fallback
            outResult->UsedTcpFallback = 1;
        }
    }

    if (needTcp) {
        if (SendDnsOverTcp(&dnsAddr, q, offset, timeoutMs,
                           outResult->ResponsePacket, sizeof(outResult->ResponsePacket),
                           &respLen, &wsaErr) != 0) {
            outResult->WsaError = wsaErr;
            WSACleanup();
            return -1;
        }
    }

    QueryPerformanceCounter(&tEnd);
    outResult->RttMs = GetElapsedMs(tStart, tEnd, freq);
    outResult->ResponseLength = respLen;

    // Parse 12-byte response header
    uint8_t* rp = outResult->ResponsePacket;
    uint16_t rTxId = (uint16_t)((rp[0] << 8) | rp[1]);
    if (rTxId != txId) {
        outResult->WsaError = WSAEINVAL;
        WSACleanup();
        return -1;
    }

    uint16_t rFlags = (uint16_t)((rp[2] << 8) | rp[3]);
    outResult->Flags = rFlags;
    outResult->Truncated = (uint8_t)((rFlags & 0x0200) ? 1 : 0);
    outResult->RCode = (uint8_t)(rFlags & 0x000F);
    outResult->AnswerCount = (uint16_t)((rp[6] << 8) | rp[7]);
    outResult->AuthorityCount = (uint16_t)((rp[8] << 8) | rp[9]);
    outResult->AdditionalCount = (uint16_t)((rp[10] << 8) | rp[11]);
    outResult->Success = 1;

    WSACleanup();
    return 0;
}


// ============================================================================
// SCAN IP: ARP MAC RESOLUTION, NON-BLOCKING TCP PORT SCAN, REVERSE DNS
// ============================================================================

NETCORE_API int32_t NETCORE_CALL Core_SendArp(
    const char* targetIp,
    char* outMacBuffer,
    int32_t bufferSize)
{
    if (!targetIp || !outMacBuffer || bufferSize < 18) return 0;
    outMacBuffer[0] = '\0';

    struct in_addr destIp;
    if (inet_pton(AF_INET, targetIp, &destIp) != 1) {
        return 0;
    }

    BYTE macAddr[6] = {0};
    ULONG macLen = sizeof(macAddr);
    DWORD res = SendARP((IPAddr)destIp.s_addr, 0, macAddr, &macLen);
    if (res != NO_ERROR || macLen < 6) {
        return 0;
    }

    snprintf(outMacBuffer, (size_t)bufferSize,
        "%02X-%02X-%02X-%02X-%02X-%02X",
        macAddr[0], macAddr[1], macAddr[2], macAddr[3], macAddr[4], macAddr[5]);
    return 1;
}

NETCORE_API int32_t NETCORE_CALL Core_TcpPortCheck(
    const char* targetIp,
    uint16_t port,
    int32_t timeoutMs)
{
    if (!targetIp || port == 0) return 0;
    if (timeoutMs < 100) timeoutMs = 100;

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        return 0;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, targetIp, &addr.sin_addr) != 1) {
        WSACleanup();
        return 0;
    }

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) {
        WSACleanup();
        return 0;
    }

    // Enable non-blocking mode for precise timeout via select()
    u_long nonBlocking = 1;
    ioctlsocket(sock, FIONBIO, &nonBlocking);

    int connRes = connect(sock, (struct sockaddr*)&addr, sizeof(addr));
    int isOpen = 0;

    if (connRes == 0) {
        isOpen = 1;
    } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
        int sel = WaitSocketWithCancel(sock, timeoutMs, 1);
        if (sel == 1) {
            int soError = 0;
            int optLen = sizeof(soError);
            if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (char*)&soError, &optLen) == 0 && soError == 0) {
                isOpen = 1;
            }
        }
    }

    closesocket(sock);
    WSACleanup();
    return isOpen;
}

NETCORE_API int32_t NETCORE_CALL Core_ReverseDns(
    const char* targetIp,
    char* outHostname,
    int32_t bufferSize)
{
    if (!targetIp || !outHostname || bufferSize <= 0) return 0;
    outHostname[0] = '\0';
    if (IsThreadCancelled()) return 0;

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        return 0;
    }

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    if (inet_pton(AF_INET, targetIp, &sa.sin_addr) != 1) {
        WSACleanup();
        return 0;
    }

    char hostBuf[NI_MAXHOST] = {0};
    int res = getnameinfo((struct sockaddr*)&sa, sizeof(sa), hostBuf, sizeof(hostBuf), NULL, 0, NI_NAMEREQD);
    WSACleanup();

    if (res == 0 && strlen(hostBuf) > 0) {
        snprintf(outHostname, (size_t)bufferSize, "%s", hostBuf);
        return 1;
    }

    return 0;
}


// ============================================================================
// DNS RESPONSE RECORD PARSER (0xC0 POINTER COMPRESSION + ANSWERS/AUTH/ADDIT)
// ============================================================================

static uint16_t ReadBe16(const uint8_t* p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t ReadBe32(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static const char* GetDnsTypeName(uint16_t type) {
    switch (type) {
        case 1:   return "A";
        case 2:   return "NS";
        case 5:   return "CNAME";
        case 6:   return "SOA";
        case 12:  return "PTR";
        case 15:  return "MX";
        case 16:  return "TXT";
        case 28:  return "AAAA";
        case 33:  return "SRV";
        case 41:  return "OPT";
        case 255: return "ANY";
        default:  return "OTHER";
    }
}

/// Decode a DNS domain name with 0xC0 pointer compression (RFC 1035 Section 4.1.4).
/// Advances *ioOffset only up to the first pointer (or terminating 0x00).
/// Returns 0 on success, -1 on malformed packet / pointer loop.
static int Core_ReadDnsName(
    const uint8_t* packet,
    int32_t packetLen,
    int32_t* ioOffset,
    char* outName,
    int32_t outNameSize)
{
    if (!packet || !ioOffset || !outName || outNameSize <= 1) return -1;
    outName[0] = '\0';

    int32_t cur = *ioOffset;
    int32_t outPos = 0;
    int jumped = 0;
    int steps = 0;
    const int MAX_STEPS = 128;

    while (1) {
        if (cur < 0 || cur >= packetLen) return -1;
        if (++steps > MAX_STEPS) return -1; // Guard against compression pointer loops

        uint8_t len = packet[cur];

        if (len == 0) {
            if (!jumped) {
                *ioOffset = cur + 1;
            }
            break;
        }

        // Compression pointer: top 2 bits == 11 (0xC0)
        if ((len & 0xC0) == 0xC0) {
            if (cur + 1 >= packetLen) return -1;
            uint16_t ptrOffset = (uint16_t)(((len & 0x3F) << 8) | packet[cur + 1]);
            if ((int32_t)ptrOffset >= packetLen) return -1;

            if (!jumped) {
                *ioOffset = cur + 2;
                jumped = 1;
            }
            cur = (int32_t)ptrOffset;
            continue;
        }

        // Standard length-prefixed label
        if ((len & 0xC0) != 0) return -1; // Invalid label bits
        if (cur + 1 + len > packetLen) return -1;

        if (outPos > 0 && outPos < outNameSize - 1) {
            outName[outPos++] = '.';
        }

        int copyLen = len;
        if (outPos + copyLen >= outNameSize) {
            copyLen = outNameSize - 1 - outPos;
        }
        if (copyLen > 0) {
            memcpy(outName + outPos, packet + cur + 1, (size_t)copyLen);
            outPos += copyLen;
        }

        cur += 1 + len;
    }

    outName[outPos] = '\0';
    if (outPos == 0) {
        snprintf(outName, (size_t)outNameSize, ".");
    }
    return 0;
}

static void DecodeDnsRdata(
    const uint8_t* packet,
    int32_t packetLen,
    int32_t rdataOffset,
    uint16_t rdLength,
    uint16_t type,
    uint16_t dnsClass,
    uint32_t ttl,
    char* outValue,
    int32_t outValueSize)
{
    outValue[0] = '\0';
    if (rdataOffset + rdLength > packetLen) {
        snprintf(outValue, (size_t)outValueSize, "<truncated RDATA>");
        return;
    }

    const uint8_t* rdata = packet + rdataOffset;

    if (type == 1 && rdLength == 4) {
        // A (IPv4)
        inet_ntop(AF_INET, rdata, outValue, (socklen_t)outValueSize);
    } else if (type == 28 && rdLength == 16) {
        // AAAA (IPv6)
        inet_ntop(AF_INET6, rdata, outValue, (socklen_t)outValueSize);
    } else if (type == 2 || type == 5 || type == 12) {
        // NS, CNAME, PTR (compressed DNS name)
        int32_t tmpOff = rdataOffset;
        if (Core_ReadDnsName(packet, packetLen, &tmpOff, outValue, outValueSize) != 0) {
            snprintf(outValue, (size_t)outValueSize, "<invalid DNS name>");
        }
    } else if (type == 15 && rdLength >= 3) {
        // MX: 2B preference + exchange domain
        uint16_t pref = ReadBe16(rdata);
        int32_t tmpOff = rdataOffset + 2;
        char exch[256] = {0};
        if (Core_ReadDnsName(packet, packetLen, &tmpOff, exch, sizeof(exch)) == 0) {
            snprintf(outValue, (size_t)outValueSize, "%u %s", pref, exch);
        } else {
            snprintf(outValue, (size_t)outValueSize, "%u <invalid>", pref);
        }
    } else if (type == 16) {
        // TXT: one or more <len><bytes> strings
        int32_t pos = 0;
        int32_t cur = 0;
        while (cur < rdLength) {
            uint8_t segLen = rdata[cur++];
            if (cur + segLen > rdLength) break;
            if (pos > 0 && pos < outValueSize - 2) {
                outValue[pos++] = ' ';
            }
            int copyLen = segLen;
            if (pos + copyLen >= outValueSize) copyLen = outValueSize - 1 - pos;
            if (copyLen > 0) {
                memcpy(outValue + pos, rdata + cur, (size_t)copyLen);
                pos += copyLen;
            }
            cur += segLen;
        }
        outValue[pos] = '\0';
    } else if (type == 6 && rdLength >= 22) {
        // SOA: MNAME, RNAME, Serial, Refresh, Retry, Expire, Minimum
        int32_t tmpOff = rdataOffset;
        char mname[128] = {0}, rname[128] = {0};
        if (Core_ReadDnsName(packet, packetLen, &tmpOff, mname, sizeof(mname)) == 0 &&
            Core_ReadDnsName(packet, packetLen, &tmpOff, rname, sizeof(rname)) == 0 &&
            tmpOff + 20 <= rdataOffset + rdLength)
        {
            uint32_t serial  = ReadBe32(packet + tmpOff);
            uint32_t refresh = ReadBe32(packet + tmpOff + 4);
            uint32_t retry   = ReadBe32(packet + tmpOff + 8);
            uint32_t expire  = ReadBe32(packet + tmpOff + 12);
            uint32_t minTtl  = ReadBe32(packet + tmpOff + 16);
            snprintf(outValue, (size_t)outValueSize,
                "%s %s (Serial=%u, Refresh=%u, Retry=%u, Expire=%u, MinTTL=%u)",
                mname, rname, serial, refresh, retry, expire, minTtl);
        } else {
            snprintf(outValue, (size_t)outValueSize, "<invalid SOA>");
        }
    } else if (type == 33 && rdLength >= 7) {
        // SRV: Priority(2), Weight(2), Port(2), Target
        uint16_t prio = ReadBe16(rdata);
        uint16_t weight = ReadBe16(rdata + 2);
        uint16_t port = ReadBe16(rdata + 4);
        int32_t tmpOff = rdataOffset + 6;
        char target[256] = {0};
        if (Core_ReadDnsName(packet, packetLen, &tmpOff, target, sizeof(target)) == 0) {
            snprintf(outValue, (size_t)outValueSize, "%u %u %u %s", prio, weight, port, target);
        } else {
            snprintf(outValue, (size_t)outValueSize, "%u %u %u <invalid>", prio, weight, port);
        }
    } else if (type == 41) {
        // EDNS(0) OPT pseudo-record
        uint8_t extRcode = (uint8_t)((ttl >> 24) & 0xFF);
        uint8_t ednsVer  = (uint8_t)((ttl >> 16) & 0xFF);
        uint16_t ednsFlags = (uint16_t)(ttl & 0xFFFF);
        snprintf(outValue, (size_t)outValueSize,
            "UDP Payload=%u, ExtRCODE=%u, Version=%u, Flags=0x%04X",
            dnsClass, extRcode, ednsVer, ednsFlags);
    } else {
        // Fallback hex summary
        int pos = 0;
        int limit = rdLength > 32 ? 32 : rdLength;
        for (int i = 0; i < limit && pos + 3 < outValueSize; i++) {
            pos += snprintf(outValue + pos, (size_t)(outValueSize - pos), "%s%02X", (i > 0 ? " " : ""), rdata[i]);
        }
        if (rdLength > 32 && pos + 4 < outValueSize) {
            snprintf(outValue + pos, (size_t)(outValueSize - pos), "...");
        }
    }
}

NETCORE_API int32_t NETCORE_CALL Core_ParseDnsRecords(
    const uint8_t* responsePacket,
    int32_t responseLength,
    CoreDnsRecord* outRecords,
    int32_t maxRecords)
{
    if (!responsePacket || responseLength < 12 || !outRecords || maxRecords <= 0) {
        return -1;
    }

    uint16_t qdCount = ReadBe16(responsePacket + 4);
    uint16_t anCount = ReadBe16(responsePacket + 6);
    uint16_t nsCount = ReadBe16(responsePacket + 8);
    uint16_t arCount = ReadBe16(responsePacket + 10);

    int32_t offset = 12;

    // 1. Skip Question Section
    for (uint16_t i = 0; i < qdCount; i++) {
        char qname[256];
        if (Core_ReadDnsName(responsePacket, responseLength, &offset, qname, sizeof(qname)) != 0) {
            return -1;
        }
        if (offset + 4 > responseLength) return -1;
        offset += 4; // QTYPE (2) + QCLASS (2)
    }

    // 2. Parse Answer, Authority, Additional Sections
    const struct { const char* name; uint16_t count; } sections[3] = {
        { "Answer",     anCount },
        { "Authority",  nsCount },
        { "Additional", arCount }
    };

    int32_t totalParsed = 0;

    for (int s = 0; s < 3; s++) {
        for (uint16_t i = 0; i < sections[s].count; i++) {
            if (offset >= responseLength) break;

            char recName[256] = {0};
            if (Core_ReadDnsName(responsePacket, responseLength, &offset, recName, sizeof(recName)) != 0) {
                return totalParsed;
            }

            if (offset + 10 > responseLength) {
                return totalParsed;
            }

            uint16_t type     = ReadBe16(responsePacket + offset);
            uint16_t dnsClass = ReadBe16(responsePacket + offset + 2);
            uint32_t ttl      = ReadBe32(responsePacket + offset + 4);
            uint16_t rdLength = ReadBe16(responsePacket + offset + 8);
            offset += 10;

            if (offset + rdLength > responseLength) {
                return totalParsed;
            }

            if (totalParsed < maxRecords) {
                CoreDnsRecord* rec = &outRecords[totalParsed];
                memset(rec, 0, sizeof(*rec));
                rec->Type = type;
                rec->Class = dnsClass;
                rec->Ttl = ttl;
                snprintf(rec->Section, sizeof(rec->Section), "%s", sections[s].name);
                snprintf(rec->TypeName, sizeof(rec->TypeName), "%s", GetDnsTypeName(type));
                snprintf(rec->Name, sizeof(rec->Name), "%s", recName);

                DecodeDnsRdata(
                    responsePacket,
                    responseLength,
                    offset,
                    rdLength,
                    type,
                    dnsClass,
                    ttl,
                    rec->Value,
                    sizeof(rec->Value));

                totalParsed++;
            }

            offset += rdLength;
        }
    }

    return totalParsed;
}
