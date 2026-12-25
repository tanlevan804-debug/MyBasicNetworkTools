#pragma once

#ifdef _WIN32
    #ifdef NETWORKCORE_EXPORTS
        #define NETCORE_API __declspec(dllexport)
    #else
        #define NETCORE_API __declspec(dllimport)
    #endif
    #define NETCORE_CALL __cdecl
#else
    #define NETCORE_API
    #define NETCORE_CALL
#endif

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ============================================================================
// DATA STRUCTURES (POD - Plain Old Data for C# P/Invoke Interop)
// ============================================================================

#pragma pack(push, 1)

typedef struct _CorePingResult {
    int32_t  Success;           // 1 = Echo Reply received, 0 = Error/Timeout
    int32_t  WsaError;          // Win32 / WSA error code (0 if none)
    uint8_t  IcmpType;          // 0=EchoReply, 3=DestUnreachable, 11=TimeExceeded
    uint8_t  IcmpCode;          // Sub-code (e.g., Type 3 Code 4 = Frag Needed & DF Set)
    uint16_t Sequence;          // Matched ICMP sequence number
    uint8_t  ReplyTtl;          // IPv4 TTL from incoming IP header
    uint16_t PayloadBytes;      // Echoed payload length
    uint16_t NextHopMtu;        // Next-hop MTU if Type 3 Code 4 (PMTU-D)
    double   RttMs;             // Sub-millisecond RTT via QueryPerformanceCounter
    char     ReplyIp[64];       // Source IP of the responding host/router
    char     StatusMessage[128];// Human-readable ICMP status
    int32_t  RawPacketLength;   // Captured raw IP+ICMP reply bytes (up to 256)
    uint8_t  RawPacket[256];    // Raw IPv4 + ICMP bytes for Hex Dump / Wireshark
} CorePingResult;

typedef struct _CoreDnsResult {
    int32_t  Success;           // 1 = Response received, 0 = Error/Timeout
    int32_t  WsaError;          // WSA error code
    int32_t  UsedTcpFallback;   // 1 = Fallback to TCP port 53 (TC=1), 0 = UDP
    uint16_t TransactionId;     // Matched 16-bit Transaction ID
    uint16_t Flags;             // Raw 16-bit DNS flags
    uint8_t  RCode;             // 0=NoError, 3=NXDomain, etc.
    uint8_t  Truncated;         // TC bit (1 if truncated)
    uint16_t AnswerCount;       // ANCOUNT
    uint16_t AuthorityCount;    // NSCOUNT
    uint16_t AdditionalCount;   // ARCOUNT
    double   RttMs;             // Sub-millisecond RTT via QueryPerformanceCounter
    int32_t  QueryLength;       // Byte length of raw DNS query packet
    int32_t  ResponseLength;    // Byte length of raw DNS response packet
    uint8_t  QueryPacket[512];  // Raw DNS query bytes
    uint8_t  ResponsePacket[4096]; // Raw DNS response bytes
} CoreDnsResult;

typedef struct _CoreDnsRecord {
    uint16_t Type;              // 1=A, 2=NS, 5=CNAME, 6=SOA, 12=PTR, 15=MX, 16=TXT, 28=AAAA, 33=SRV, 41=OPT
    uint16_t Class;             // 1=IN
    uint32_t Ttl;               // Time To Live (seconds)
    char     Section[16];       // "Answer", "Authority", "Additional"
    char     TypeName[16];      // "A", "AAAA", "CNAME", "NS", "PTR", "MX", "TXT", "SOA", "SRV", "OPT"
    char     Name[256];         // Decoded domain name (with 0xC0 pointer decompression)
    char     Value[512];        // Decoded RDATA value
} CoreDnsRecord;

#pragma pack(pop)

// ============================================================================
// EXPORTED FUNCTIONS
// ============================================================================

/// Initialize Winsock 2.2 subsystem. Returns 0 on success, WSA error otherwise.
NETCORE_API int32_t NETCORE_CALL Core_Init(void);

/// Clean up Winsock 2.2 subsystem.
NETCORE_API void NETCORE_CALL Core_Cleanup(void);

/// Bind/unbind a caller-owned cooperative cancel flag (0 = active, non-zero = cancelled)
/// to the calling OS thread for blocking Winsock wait loops (ICMP/DNS/TCP).
NETCORE_API void NETCORE_CALL Core_SetThreadCancelFlag(const volatile int32_t* cancelFlag);

/// Compute 16-bit One's Complement Internet Checksum (RFC 792).
NETCORE_API uint16_t NETCORE_CALL Core_CalculateChecksum(const uint8_t* buffer, int32_t length);

/// Send a single ICMPv4 Echo Request over a Raw Socket and decode the reply.
/// Requires Administrator privileges on Windows.
NETCORE_API int32_t NETCORE_CALL Core_IcmpPing(
    const char* targetHost,
    int32_t payloadSize,
    int32_t ttl,
    int32_t dontFragment,
    int32_t timeoutMs,
    uint16_t sequence,
    CorePingResult* outResult);

/// Send ICMPv4 Echo Request with IP Record Route (-r / IP_OPTIONS code=7).
/// outRouteCsv receives comma/arrow-separated router IPs recorded in IP Options.
/// Requires Administrator privileges on Windows.
NETCORE_API int32_t NETCORE_CALL Core_IcmpPingRecordRoute(
    const char* targetHost,
    int32_t payloadSize,
    int32_t ttl,
    int32_t dontFragment,
    int32_t timeoutMs,
    uint16_t sequence,
    CorePingResult* outResult,
    char* outRouteCsv,
    int32_t routeBufSize);

/// Retrieve configured IPv4 DNS Servers from Windows Registry
/// (HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces).
/// Returns number of DNS servers written as CSV into outCsvBuffer.
NETCORE_API int32_t NETCORE_CALL Core_GetDnsServersFromRegistry(
    char* outCsvBuffer,
    int32_t bufferSize);

/// Resolve Layer-2 MAC address for a local IPv4 host via Windows SendARP.
/// Returns 1 on success (outMacBuffer filled as XX-XX-XX-XX-XX-XX), 0 otherwise.
NETCORE_API int32_t NETCORE_CALL Core_SendArp(
    const char* targetIp,
    char* outMacBuffer,
    int32_t bufferSize);

/// Perform non-blocking TCP Connect Scan on a single IPv4:port with timeout.
/// Returns 1 if port is OPEN, 0 if closed/filtered/timed out.
NETCORE_API int32_t NETCORE_CALL Core_TcpPortCheck(
    const char* targetIp,
    uint16_t port,
    int32_t timeoutMs);

/// Resolve IPv4 address to hostname via Winsock getnameinfo (Reverse DNS).
/// Returns 1 on success, 0 otherwise.
NETCORE_API int32_t NETCORE_CALL Core_ReverseDns(
    const char* targetIp,
    char* outHostname,
    int32_t bufferSize);

/// Send a single Traceroute ICMPv4 probe with explicit TTL.
/// Captures Type 11 (Time Exceeded), Type 0 (Echo Reply), or Type 3 (Unreachable).
/// Requires Administrator privileges on Windows.
NETCORE_API int32_t NETCORE_CALL Core_TraceHop(
    const char* targetHost,
    int32_t hopTtl,
    int32_t timeoutMs,
    uint16_t sequence,
    CorePingResult* outResult);

/// Decode a raw IPv4 + ICMPv4 packet buffer (for live Raw Socket filtering and offline sample verification).
/// Returns 1 if packet matches expectedId/expectedSequence and populates outResult, 0 otherwise.
NETCORE_API int32_t NETCORE_CALL Core_DecodeIcmpReplyPacket(
    const uint8_t* recvBuf,
    int32_t bytesRead,
    uint16_t expectedId,
    uint16_t expectedSequence,
    int32_t acceptTimeExceeded,
    int32_t recordRoute,
    CorePingResult* outResult,
    char* outRouteCsv,
    int32_t routeBufSize);

/// Build and send a raw DNS Query (RFC 1035 + EDNS0 + RFC 7766 TCP fallback).
/// Does NOT require Administrator privileges.
NETCORE_API int32_t NETCORE_CALL Core_DnsQuery(
    const char* domain,
    const char* dnsServerIp,
    uint16_t qtype,
    uint16_t port,
    int32_t timeoutMs,
    int32_t forceTcp,
    CoreDnsResult* outResult);

/// Parse Answer, Authority, and Additional Resource Records from a raw DNS response packet.
/// Supports 0xC0 pointer compression and decodes A, AAAA, CNAME, NS, PTR, MX, TXT, SOA, SRV, OPT.
/// Returns number of decoded records written into outRecords (up to maxRecords), or -1 on error.
NETCORE_API int32_t NETCORE_CALL Core_ParseDnsRecords(
    const uint8_t* responsePacket,
    int32_t responseLength,
    CoreDnsRecord* outRecords,
    int32_t maxRecords);

#ifdef __cplusplus
}
#endif

