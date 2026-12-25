# BÁO CÁO NGHIÊN CỨU LÝ THUYẾT & KIẾN TRÚC WINDOWS NETWORKING STACK
**Dự án:** MyBasicNetworkTools  
**Nền tảng:** Windows 10/11, .NET 10.0 (WPF C#)  
**Tác giả:** Đội ngũ phát triển MyBasicNetworkTools  

---

## MỤC LỤC
1. [Tổng quan kiến trúc Windows Networking Stack](#1-tổng-quan-kiến-trúc-windows-networking-stack)
   - [1.1. Phạm vi nghiên cứu Windows TCP/IP Stack](#11-phạm-vi-nghiên-cứu-windows-tcpip-stack)
   - [1.2. Mô hình phân tầng: User Mode và Kernel Mode](#12-mô-hình-phân-tầng-user-mode-và-kernel-mode)
   - [1.3. Kiến trúc Next-Generation TCP/IP Stack (tcpip.sys & netio.sys)](#13-kiến-trúc-next-generation-tcpip-stack-tcpipsys--netiosys)
   - [1.4. Vai trò của NDIS (Network Driver Interface Specification)](#14-vai-trò-của-ndis-network-driver-interface-specification)
   - [1.5. Vai trò của WFP (Windows Filtering Platform)](#15-vai-trò-của-wfp-windows-filtering-platform)
   - [1.6. Phân biệt: Raw Socket vs Winsock2 vs IP Helper API](#16-phân-biệt-raw-socket-vs-winsock2-vs-ip-helper-api)
   - [1.7. Chính sách bảo mật Windows và Quyền Administrator](#17-chính-sách-bảo-mật-windows-và-quyền-administrator)
2. [Cấu trúc Header ở mức Byte (Bit-level Specification)](#2-cấu-trúc-header-ở-mức-byte-bit-level-specification)
   - [2.1. Cấu trúc IPv4 Header](#21-cấu-trúc-ipv4-header)
   - [2.2. Cấu trúc ICMPv4 Header](#22-cấu-trúc-icmpv4-header)
   - [2.3. Cấu trúc UDP Header](#23-cấu-trúc-udp-header)
   - [2.4. Cấu trúc DNS Packet (Header, Question, Resource Record, EDNS0 OPT)](#24-cấu-trúc-dns-packet-header-question-resource-record-edns0-opt)
3. [Cơ chế hoạt động ở mức giao thức của các công cụ](#3-cơ-chế-hoạt-động-ở-mức-giao-thức-của-các-công-cụ)
   - [3.1. My Ping (ICMP Echo Request / Reply)](#31-my-ping-icmp-echo-request--reply)
   - [3.2. My Tracert (ICMP Echo Probe vs UDP Probe)](#32-my-tracert-icmp-echo-probe-vs-udp-probe)
   - [3.3. DNS Query (Build/Parse byte, Pointer Compression, EDNS0, TCP Fallback)](#33-dns-query-buildparse-byte-pointer-compression-edns0-tcp-fallback)
   - [3.4. Scan IP (Host Discovery ICMP+ARP và TCP Port Scan)](#34-scan-ip-host-discovery-icmparp-và-tcp-port-scan)
4. [Bảng tra cứu mã lỗi Win32 IP Helper & ICMP Status](#4-bảng-tra-cứu-mã-lỗi-win32-ip-helper--icmp-status)
5. [Thiết kế phần mềm: Đa luồng, An toàn bộ nhớ & P/Invoke](#5-thiết-kế-phần-mềm-đa-luồng-an-toàn-bộ-nhớ--pinvoke)

---

## 1. TỔNG QUAN KIẾN TRÚC WINDOWS NETWORKING STACK

### 1.1. Phạm vi nghiên cứu Windows TCP/IP Stack

Đề tài **MyBasicNetworkTools** tập trung nghiên cứu kiến trúc **TCP/IP Stack của hệ điều hành Windows** (từ Windows Vista đến Windows 10/11 - kiến trúc *Next-Generation TCP/IP Stack*). Phạm vi kỹ thuật được xác định rõ ràng với các ranh giới:

1. **Ranh giới không gian thực thi (Execution Boundary):**
   - Đồ án hoạt động ở **User Mode**, không phát triển Kernel Driver hoặc NDIS Filter Driver (nhằm đảm bảo tính an toàn hệ thống, tránh nguy cơ gây màn hình xanh BSOD, không yêu cầu chứng chỉ số WHQL và có thể chạy được trong môi trường người dùng tiêu chuẩn *Standard User*).
   - Nghiên cứu cơ chế chuyển tiếp cuộc gọi hệ thống (*System Call / IOCTL transition*) từ User Mode xuống Kernel Mode (`tcpip.sys`) thông qua hai con đường chính thống: **Winsock 2 Subsystem** (`ws2_32.dll`) và **IP Helper Subsystem** (`iphlpapi.dll`).

2. **Ranh giới giao thức (Protocol Scope):**
   - **Tầng Network (Layer 3):** Nghiên cứu sâu cơ chế đóng/mở gói và xử lý mã lỗi của **ICMPv4 (RFC 792)** phục vụ kiểm tra thông tuyến (*Echo Request/Reply*) và lần vết đường đi (*Time Exceeded*); cơ chế phân giải địa chỉ phần cứng **ARP (RFC 826)** trong mạng cục bộ.
   - **Tầng Transport (Layer 4):** Phân tích cơ chế bắt tay 3 bước của **TCP (RFC 793)** ứng dụng trong kỹ thuật quét cổng *TCP Connect Scan* và cơ chế dự phòng *DNS TCP Fallback (RFC 7766)*; cơ chế truyền nhận dữ liệu phi kết nối của **UDP (RFC 768)** dùng trong truy vấn DNS và kỹ thuật *UDP Traceroute Probing*.
   - **Tầng Application (Layer 7):** Hiện thực hóa toàn bộ quá trình tự sinh (*Crafting*) và phân tích cú pháp (*Parsing*) ở mức byte nhị phân của giao thức **DNS (RFC 1035, RFC 2671/EDNS0)** mà không sử dụng các thư viện phân giải cấp cao của .NET.

3. **Ranh giới kiểm soát gói tin (Packet Control vs. OS Delegation):**
   - **Thành phần do ứng dụng trực tiếp kiểm soát:** Toàn bộ payload dữ liệu (ICMP Echo Data, DNS Wire Format byte stream, Header Flags, EDNS0 OPT RR, tính toán thời gian Round-Trip Time ở độ phân giải sub-millisecond).
   - **Thành phần ủy thác cho Windows TCP/IP Stack:** Tính toán Routing Table, quản lý ARP Cache tự động, đóng Header IP/TCP/UDP chuẩn (trừ trường hợp Raw Socket), và cơ chế quản lý trạng thái luồng (*Stateful Connection Tracking*).

---

### 1.2. Mô hình phân tầng: User Mode và Kernel Mode

Kiến trúc mạng trên hệ điều hành Windows được phân chia ranh giới rõ rệt giữa hai không gian: **User Mode (Không gian người dùng)** và **Kernel Mode (Không gian nhân hệ điều hành)**.

```
+-------------------------------------------------------------------+
|                            USER MODE                              |
|  +-------------------------+     +-----------------------------+  |
|  |     MyBasicNetworkTools |     |     Standard System Tools   |  |
|  |  (WPF UI / Services)    |     | (ping.exe, tracert, nslookup|  |
|  +------------+------------+     +--------------+--------------+  |
|               |                                 |                 |
|       +-------v--------+               +--------v-------+         |
|       |  ws2_32.dll    |               |  iphlpapi.dll  |         |
|       |  (Winsock2)    |               |  (IP Helper)   |         |
|       +-------+--------+---------------+--------+-------+---------+
|               |  System Call Interface (IOCTL)  |                 |
+---------------+---------------------------------+-----------------+
|                           KERNEL MODE                             |
|       +-------------------------------------------------+         |
|       |    tcpip.sys (Next-Gen Dual-IP Layer Driver)    |         |
|       |    - Transport Layer (TCP, UDP, Raw)            |         |
|       |    - Network Layer (IPv4, IPv6, ICMP, ARP)      |         |
|       |    - Framing Layer (Packet framing & NetBuffer) |         |
|       +------------------------+------------------------+         |
|                                |                                  |
|       +------------------------v------------------------+         |
|       |      WFP - Windows Filtering Platform (Firewall)|         |
|       +------------------------+------------------------+         |
|                                |                                  |
|       +------------------------v------------------------+         |
|       |      NDIS 6.x (Network Driver Interface Spec)   |         |
|       +------------------------+------------------------+         |
|                                |                                  |
|       +------------------------v------------------------+         |
|       |           NIC Miniport Driver (Phần cứng)       |         |
+-------------------------------------------------------------------+
```

---

### 1.3. Kiến trúc Next-Generation TCP/IP Stack (tcpip.sys & netio.sys)
Kể từ Windows Vista và Windows Server 2008, Microsoft đã viết lại hoàn toàn TCP/IP stack với tên gọi **Next Generation TCP/IP Stack**:
- **Dual-IP Layer Architecture:** Cả IPv4 và IPv6 chia sẻ chung một tầng giao vận (Transport Layer) và tầng khung (Framing Layer), giúp tối ưu hóa hiệu năng, giảm độ trễ sao chép bộ nhớ và đồng nhất hóa cấu trúc dữ liệu `NET_BUFFER` / `NET_BUFFER_LIST` (thay thế cho cấu trúc `NDIS_PACKET` cũ).
- **Loại bỏ TDI (Transport Driver Interface):** Windows hiện đại loại bỏ hoàn toàn TDI và thay bằng **WSK (Winsock Kernel)** và **WFP (Windows Filtering Platform)**, cung cấp cơ chế I/O bất đồng bộ hiệu năng cao và bảo mật nghiêm ngặt.
- **Tự động tinh chỉnh TCP (Receive Window Auto-Tuning):** `tcpip.sys` tự động điều chỉnh kích thước bộ đệm nhận (TCP Window Size) dựa trên BDP (Bandwidth-Delay Product) của đường truyền, cho phép khai thác tối đa băng thông mạng gigabit mà không cần can thiệp thủ công từ ứng dụng.

---

### 1.4. Vai trò của NDIS (Network Driver Interface Specification)
- **Định nghĩa:** NDIS là chuẩn giao tiếp giữa các trình điều khiển giao thức mạng (Transport Protocol Drivers như `tcpip.sys`) và các trình điều khiển phần cứng card mạng (Network Interface Card - NIC Miniport Drivers).
- **Chức năng chính:**
  1. Đóng vai trò lớp trừu tượng phần cứng (HAL mạng), giúp hệ điều hành không cần quan tâm card mạng là Ethernet (802.3), Wi-Fi (802.11) hay Virtual VPN Adapter.
  2. Quản lý việc truyền và nhận khung dữ liệu tầng liên kết (Layer 2 - Ethernet Frames), quản lý hàng đợi gửi/nhận, DMA (Direct Memory Access).
  3. Cung cấp kiến trúc lọc trung gian (NDIS Filter Drivers) cho phép giám sát hoặc chỉnh sửa gói tin ở mức Layer 2.

---

### 1.5. Vai trò của WFP (Windows Filtering Platform)
- **Định nghĩa:** WFP là tập hợp các API và dịch vụ hệ thống trong Windows Kernel (xuất hiện từ Windows Vista / Windows Server 2008) thay thế cho các cơ chế lọc cũ (TDI Filter, NDIS Intermediate).
- **Chức năng chính:**
  1. Là nền tảng lõi mà Windows Defender Firewall và các phần mềm diệt virus (Antivirus/EDR) hoạt động.
  2. Lọc gói tin ở nhiều tầng khác nhau: Tầng kết nối (ALE - Application Layer Enforcement), tầng Transport (TCP/UDP ports), tầng Network (IP header, ICMP).
  3. Kiểm tra xem ứng dụng gửi/nhận gói tin có quyền hay không, có bị chặn bởi Rules tường lửa hay không. Nếu Firewall chặn ICMP Echo Request hoặc Echo Reply, WFP sẽ hủy gói tin trước khi ứng dụng kịp nhận.

---

### 1.6. Phân biệt: Raw Socket vs Winsock2 vs IP Helper API

| Tiêu chí | Raw Socket (`SOCK_RAW`) | Windows Sockets 2 (`ws2_32.dll`) | IP Helper API (`iphlpapi.dll`) |
| :--- | :--- | :--- | :--- |
| **Bản chất** | Socket tầng thấp, cho phép tự xây dựng IP/ICMP header | API tiêu chuẩn mạng của Windows cho TCP/UDP | API mức cao của Windows chuyên quản lý cấu hình IP & ICMP |
| **Yêu cầu quyền Administrator** | **BẮT BUỘC** (từ Windows XP SP2/Vista trở đi) | **KHÔNG** cần quyền Admin | **KHÔNG** cần quyền Admin |
| **Ứng dụng trong đồ án** | Dùng trong **Traceroute UDP Probe** để lắng nghe gói ICMP Time Exceeded | Dùng trong **DNS Query** (gửi/nhận UDP port 53 & TCP port 53) và **Port Scan** | Dùng trong **My Ping** (`IcmpSendEcho`), **My Tracert** (`IcmpSendEcho`), **Scan MAC** (`SendARP`) |
| **Khả năng kiểm soát byte** | Kiểm soát toàn bộ 100% byte từ IP Header | Kiểm soát payload UDP/TCP; OS tự lo IP/TCP/UDP header | OS tự sinh toàn bộ IP + ICMP Header; người dùng chỉ truyền payload |

---

### 1.7. Chính sách bảo mật Windows và Quyền Administrator
- Kể từ **Windows XP SP2** và hoàn thiện trên **Windows Vista, 7, 10, 11**, Microsoft đã áp dụng chính sách thắt chặt an ninh mạng:
  1. **Cấm hoàn toàn việc gửi gói tin TCP qua Raw Socket** nhằm ngăn chặn các kỹ thuật tấn công giả mạo địa chỉ IP (IP Spoofing) và tấn công từ chối dịch vụ SYN Flood.
  2. **Yêu cầu quyền Administrator khi mở Raw Socket (`AF_INET, SOCK_RAW`)**: Nếu một ứng dụng thông thường không có quyền Admin cố gắng gọi `socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)`, Winsock sẽ lập tức từ chối với mã lỗi `10013 (WSAEACCES - Access Denied)`.
  3. **Giải pháp thay thế an toàn:** Microsoft cung cấp thư viện `iphlpapi.dll` với các hàm `IcmpCreateFile`, `IcmpSendEcho`, `IcmpCloseHandle`. Cơ chế này cho phép các ứng dụng chạy dưới quyền người dùng thông thường (Standard User) gửi nhận gói tin ICMP Ping mà không cần nâng quyền Admin, đồng thời vẫn bảo đảm tính toàn vẹn của hệ thống.

---

## 2. CẤU TRÚC HEADER Ở MỨC BYTE (BIT-LEVEL SPECIFICATION)

### 2.1. Cấu trúc IPv4 Header (RFC 791)
Một IPv4 Header tiêu chuẩn có độ dài tối thiểu **20 bytes** (khi trường IHL = 5) và tối đa **60 bytes** (khi có Options).

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version|  IHL  |Type of Service|          Total Length         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Identification        |Flags|      Fragment Offset    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Time to Live |    Protocol   |        Header Checksum        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Source Address                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Destination Address                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Options                    |    Padding    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```
Mỗi hàng 4 bytes. 5 hàng -> 5*4=20 bytes.
5 hàng này chứa toàn bộ các thông tin sống còn để gói tin có thể đi được trên Internet (IP nguồn, IP đích, giao thức bên trong, TTL chống lặp vòng, Checksum kiểm tra lỗi...).
Một gói tin IPv4 bắt buộc phải có đủ 5 hàng này, không được phép thiếu trường nào.
Vì có đúng 5 khối 4-byte (32-bit words), nên trường IHL bắt buộc phải có giá trị nhỏ nhất là 5:

- **Version (4 bits || bit 0 - 3):** Phiên bản IP, đối với IPv4 giá trị luôn là `4` (`0100`).
- **IHL - Internet Header Length (4 bits):** Độ dài header tính theo đơn vị từ 32-bit (4 bytes). Giá trị chuẩn là `5` (tương đương $5 \times 4 = 20$ bytes).
- **Type of Service / DSCP + ECN (8 bits):** Mức độ ưu tiên và kiểm soát tắc nghẽn chất lượng dịch vụ (QoS).
- **Total Length (16 bits):** Tổng độ dài của toàn bộ gói tin IP (bao gồm Header + Data), tối đa 65,535 bytes.
- **Identification (16 bits):** Định danh gói tin, dùng để ghép lại các mảnh (fragments) khi bị phân mảnh.
Khi một gói tin có kích thước lớn hơn MTU của đường truyền và bị router chia nhỏ thành nhiều mảnh (fragments), tất cả các mảnh vỡ đó đều mang chung một mã Identification này.
Ý nghĩa: Khi một gói tin bị xé làm 3 mảnh (cùng mang 1 ID), máy đích đã nhận được mảnh 1 và mảnh 2, nhưng mảnh 3 bị rớt trên đường truyền.
Máy đích đợi một lúc (Reassembly Timeout) mà không thấy mảnh 3 đâu 
→ Nó buộc phải hủy 2 mảnh kia và gửi gói tin báo lỗi ICMP: Type 11, Code 1: Fragment Reassembly Time Exceeded (Ứng dụng của bạn bắt được mã Win32 11014).
- **Flags (3 bits):**
  - Bit 0: Reserved (phải bằng 0).
  - Bit 1: **DF (Don't Fragment)**: Nếu bằng 1, cấm router phân mảnh gói tin. Nếu gói vượt quá MTU, router sẽ hủy gói và trả về ICMP `Packet Too Big`.
  - Bit 2: **MF (More Fragments)**: Bằng 1 nếu gói còn các mảnh theo sau; bằng 0 nếu là mảnh cuối cùng.
- **Fragment Offset (13 bits):** Vị trí của mảnh hiện tại so với dữ liệu gốc (tính theo block 8 bytes).
- **Time To Live - TTL (8 bits):** Số lượng hop tối đa gói tin được phép đi qua. Mỗi router đi qua sẽ giảm trường này đi 1. Khi TTL = 0, router hủy gói tin và gửi về ICMP `Time Exceeded` (nền tảng của Traceroute).
- Lần 1: Bạn cố tình gửi gói tin với TTL = 1
Gói tin vừa chạm tới Router 1: Router 1 trừ đi 1 
→ TTL=0
Router 1 hủy gói tin và gửi lại cho bạn: "Gói tin của bạn đã chết tại IP của tôi: 192.168.1.1".
👉 Bạn tìm ra danh tính của Hop 1!
Lần 2: Bạn tăng lên gửi TTL = 2
Router 1 trừ đi 1 → còn TTL=1 TTL=1, chuyển tiếp tiếp.
Tới Router 2: Router 2 trừ đi 1 
→ TTL=0
TTL=0.
Router 2 hủy gói và gửi báo tử: "Gói tin chết tại IP của tôi: 123.29.8.112".
👉 Bạn tìm ra danh tính của Hop 2!

Lần lượt như vậy với TTL = 3, 4, 5...:
Cho đến khi gói tin chạm tới Máy chủ đích:

Máy chủ đích không trừ TTL để hủy nữa mà gửi lại gói tin ICMP Echo Reply (Type 0).
👉 Chương trình ghi nhận Destination Reached và kết thúc!
- **Protocol (8 bits):** Định danh giao thức tầng trên:
  - `1`: ICMP (Internet Control Message Protocol)
  - `6`: TCP (Transmission Control Protocol)
  - `17`: UDP (User Datagram Protocol)
- **Header Checksum (16 bits):** Mã kiểm tra lỗi chỉ dành riêng cho IPv4 Header (tính toán bằng thuật toán 16-bit One's Complement Sum).
- **Source IP Address (32 bits / 4 bytes):** Địa chỉ IP của máy gửi.
- **Destination IP Address (32 bits / 4 bytes):** Địa chỉ IP của máy nhận.

---

### 2.2. Cấu trúc ICMPv4 Header (RFC 792)
ICMP Header có độ dài cố định **8 bytes** ban đầu:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     Type      |     Code      |          Checksum             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           Identifier          |        Sequence Number        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     Data ... (Echo Payload hoặc Original IP Header + 8 bytes)  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **Type (8 bits):** Phân loại thông điệp ICMP:
  - `0`: Echo Reply (Phản hồi Ping thành công)
  - `3`: Destination Unreachable (Đích không thể tới)
  - `5`: Redirect (Chuyển hướng đường đi)
  - `8`: Echo Request (Yêu cầu Ping)
  - `11`: Time Exceeded (Hết hạn thời gian sống TTL)
- **Code (8 bits):** Mã chi tiết bổ trợ cho Type:
  - Khi Type = 3: Code 0 = Net Unreachable, Code 1 = Host Unreachable, Code 3 = Port Unreachable.
  - Khi Type = 11: Code 0 = TTL expired in transit (hết hạn trên router), Code 1 = Fragment reassembly time exceeded.
- **Checksum (16 bits):** Checksum kiểm tra toàn vẹn bao gồm cả ICMP Header và ICMP Data.
- **Identifier (16 bits) & Sequence Number (16 bits):** Dùng cho Echo Request/Reply để ghép cặp yêu cầu gửi đi và phản hồi nhận về.
- **Dữ liệu trong gói ICMP lỗi (Type 3, Type 11):** Chứa toàn bộ **IPv4 Header ban đầu + 8 bytes đầu tiên của payload ban đầu** (chứa Source Port và Destination Port). Nhờ 8 bytes này mà máy gửi biết được gói tin nào của mình đã kích hoạt thông báo lỗi.

---

### 2.3. Cấu trúc UDP Header (RFC 768)
UDP Header có cấu trúc cực kỳ tinh gọn, cố định **8 bytes**:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Source Port          |       Destination Port        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|            Length             |           Checksum            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                            Data ...                           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **Source Port (16 bits):** Cổng gửi ngẫu nhiên phía client.
- **Destination Port (16 bits):** Cổng đích của dịch vụ (ví dụ: port 53 cho DNS, port 33434 cho UDP Traceroute).
- **Length (16 bits):** Tổng độ dài của UDP datagram tính bằng byte (Header 8 bytes + Data payload).
- **Checksum (16 bits):** Checksum tính trên UDP pseudo-header (chứa IP nguồn, IP đích, Protocol 17) + UDP Header + Data.

---

### 2.4. Cấu trúc DNS Packet (RFC 1035, RFC 6891)

Gói tin DNS bao gồm 5 phần chính:
1. **Header** (cố định 12 bytes)
2. **Question Section** (câu hỏi truy vấn)
3. **Answer Section** (các bản ghi trả lời)
4. **Authority Section** (thông tin máy chủ có thẩm quyền quản lý zone)
5. **Additional Section** (thông tin bổ sung, chứa EDNS(0) OPT)

#### A. DNS Header (12 bytes)
```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Transaction ID        |QR| Opcode |AA|TC|RD|RA| Z |RCODE|
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          QDCOUNT              |             ANCOUNT           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          NSCOUNT              |             ARCOUNT           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **Transaction ID (16 bits):** Mã định danh ngẫu nhiên do client sinh ra để đối khớp phản hồi từ server, phòng chống tấn công DNS Cache Poisoning / Spoofing.
- **Flags (16 bits):**
  - **QR (1 bit):** `0` = Query (yêu cầu), `1` = Response (phản hồi).
  - **Opcode (4 bits):** `0` = Standard Query (truy vấn chuẩn), `1` = Inverse Query, `2` = Server Status.
  - **AA (1 bit) - Authoritative Answer:** `1` nếu máy chủ phản hồi là Name Server có thẩm quyền của tên miền.
  - **TC (1 bit) - Truncated:** `1` nếu gói phản hồi vượt quá dung lượng tối đa và bị cắt cụt. Bắt buộc client chuyển sang DNS over TCP.
  - **RD (1 bit) - Recursion Desired:** `1` nếu client yêu cầu máy chủ phân giải đệ quy.
  - **RA (1 bit) - Recursion Available:** `1` nếu máy chủ hỗ trợ phân giải đệ quy.
  - **Z (3 bits):** Dành riêng, phải bằng 0.
  - **RCODE (4 bits) - Response Code:** `0` = No Error (NoError), `1` = Format Error (FormErr), `2` = Server Failure (ServFail), `3` = Non-Existent Domain (NXDomain), `5` = Refused.
- **QDCOUNT (16 bits):** Số lượng câu hỏi trong Question section (thường là 1).
- **ANCOUNT (16 bits):** Số lượng bản ghi trong Answer section.
- **NSCOUNT (16 bits):** Số lượng bản ghi trong Authority section.
- **ARCOUNT (16 bits):** Số lượng bản ghi trong Additional section (bằng 1 nếu có EDNS OPT).

#### B. Định dạng Question Section
- **QNAME:** Chuỗi nhãn (labels). Ví dụ `www.google.com` được mã hóa byte:
  `[0x03] 'w' 'w' 'w' [0x06] 'g' 'o' 'o' 'g' 'l' 'e' [0x03] 'c' 'o' 'm' [0x00]`
- **QTYPE (16 bits):** Loại bản ghi cần hỏi (A = 1, NS = 2, CNAME = 5, SOA = 6, PTR = 12, MX = 15, TXT = 16, AAAA = 28, ANY = 255).
- **QCLASS (16 bits):** Lớp mạng, luôn là `1` (IN - Internet).

#### C. Định dạng Resource Record (RR) & Cơ chế Nén Con Trỏ (Pointer Compression)
- **NAME:** Tên miền của bản ghi. Để tiết kiệm băng thông, DNS hỗ trợ **Pointer Compression**: nếu 2 bit đầu tiên là `11` (`0xC0`), 14 bit tiếp theo là offset trỏ đến vị trí tên miền đã xuất hiện trước đó trong gói tin.
- **TYPE (16 bits)**, **CLASS (16 bits)**, **TTL (32 bits)**, **RDLENGTH (16 bits)**, **RDATA (N bytes)** chứa giá trị bản ghi:
  - Bản ghi `A`: 4 bytes IPv4.
  - Bản ghi `AAAA`: 16 bytes IPv6.
  - Bản ghi `MX`: 2 bytes Preference + Domain name (Exchange).
  - Bản ghi `SOA`: MNAME, RNAME, Serial (4B), Refresh (4B), Retry (4B), Expire (4B), Minimum TTL (4B).

#### D. EDNS(0) OPT Pseudo-Record (RFC 6891)
EDNS(0) mở rộng giao thức DNS nguyên thủy (giới hạn 512 bytes qua UDP):
- **NAME:** `0x00` (gốc root).
- **TYPE:** `41` (OPT).
- **CLASS:** Quảng bá kích thước gói UDP tối đa mà client chấp nhận (trong dự án đặt `4096` bytes).
- **TTL (32 bits):** Chứa Extended RCODE (8 bit cao), EDNS Version (8 bit tiếp), và cờ DO (DNSSEC OK, bit 15).

---

## 3. CƠ CHẾ HOẠT ĐỘNG Ở MỨC GIAO THỨC CỦA CÁC CÔNG CỤ

### 3.1. My Ping (ICMP Echo Request / Reply)
1. **Khởi tạo:** Mở handle với `IcmpCreateFile()`.
2. **Đóng gói Payload:** Cấp phát bộ nhớ đệm `payload` (kích thước tùy chọn 1 - 65,000 bytes, mặc định 32 bytes) và thiết lập cờ `IP_OPTION_INFORMATION`:
   - `Ttl`: Time to live (mặc định 128).
   - `Flags`: Đặt cờ `IP_FLAG_DF` (0x02) nếu chọn Don't Fragment.
3. **Gửi và đo RTT:** Gọi hàm đồng bộ `IcmpSendEcho()`. Hàm này chuyển quyền điều khiển cho `tcpip.sys` trong kernel, đóng gói IP Header và ICMP Echo Request, truyền qua NDIS xuống card mạng vật lý.
4. **Phản hồi:** Khi nhận Echo Reply, hàm trả về cấu trúc `ICMP_ECHO_REPLY` gồm: IP nguồn phản hồi, RTT (mili-giây), TTL nhận được, trạng thái Win32.
5. **Học Header:** Payload được echo lại nguyên vẹn được trích xuất dưới dạng Hex string (`RawDataHex`) để sinh viên đối chiếu dữ liệu truyền đi và nhận về.
6. **Khoảng cách gửi (`Interval`):** Áp dụng `Task.Delay(interval, cancellationToken)` giữa các gói để tránh flood băng thông.

### 3.2. My Tracert (ICMP Echo Probe vs UDP Probe)

#### Phương pháp 1: ICMP Echo Probe (Chuẩn Windows `tracert.exe`)
- Gửi gói tin ICMP Echo Request với TTL ban đầu bằng 1, sau đó tăng dần lên 2, 3, 4... cho đến khi chạm đích hoặc đạt Max Hops.
- Router tại hop $N$ nhận gói tin với TTL = 1, giảm TTL xuống 0 $\rightarrow$ hủy gói và gửi trả thông điệp **ICMP Type 11 Code 0 (TTL expired in transit)**.
- Ứng dụng đọc địa chỉ IP của router từ gói lỗi, tính thời gian RTT giữa lúc gửi và lúc nhận.
- Khi gói tin tới đích, đích trả về **ICMP Type 0 Code 0 (Echo Reply)** $\rightarrow$ Kết thúc quá trình Trace.
- **Ưu điểm:** Hoạt động an toàn qua `IcmpSendEcho`, không yêu cầu quyền Administrator.

#### Phương pháp 2: UDP Probe (Chuẩn Unix `traceroute`)
- Gửi gói tin UDP datagram với TTL tăng dần đến dải cổng cao không sử dụng: $\text{destPort} = 33434 + (\text{ttl} \times 3) + \text{probe}$.
- Các router trung gian khi TTL = 0 cũng sẽ gửi trả về **ICMP Type 11 Code 0**.
- Khi chạm tới máy đích, vì cổng UDP $33434+$ không có tiến trình nào lắng nghe, máy đích sẽ gửi trả thông điệp **ICMP Type 3 Code 3 (Port Unreachable)**.
- **Triển khai kỹ thuật:**
  1. Tạo `Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)` để gửi gói.
  2. Tạo `Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.Icmp)` để lắng nghe gói ICMP trả về.
  3. Bóc tách 20 bytes IP Header, 8 bytes ICMP Header, và trích xuất trường `Destination Port` trong phần dữ liệu gốc của gói ICMP để đảm bảo gói tin nhận được thuộc về đúng probe đang chờ.
- **Yêu cầu:** Bắt buộc ứng dụng chạy với quyền **Administrator** do hạn chế của Raw Socket trên Windows.

### 3.3. DNS Query (Build/Parse byte, Pointer Compression, EDNS0, TCP Fallback)

1. **Chuẩn hóa Domain & IDN Punycode:** Hỗ trợ tên miền quốc tế và tự động chuyển đổi IP sang định dạng PTR `in-addr.arpa` nếu chọn record PTR.
2. **Xây dựng byte packet:** Tự cấp phát mảng byte và ghi lần lượt: Transaction ID, Flags (0x0100 - RD=1), QDCOUNT=1, chuỗi nhãn QNAME, QTYPE, QCLASS=1 (IN), cùng bản ghi EDNS(0) OPT (Type 41, Payload size 4096).
3. **Chế độ truyền tải (Protocol):**
   - **Auto (Mặc định):** Gửi qua UDP port 53. Nếu phản hồi trả về có cờ `TC = 1` (Truncated), tự động fallback chuyển sang mở kết nối `TcpClient` đến port 53, thêm 2-byte độ dài gói tin ở đầu và gửi lại theo chuẩn RFC 7766.
   - **Force UDP:** Luôn gửi UDP, không fallback dù có cờ `TC = 1` (phục vụ học tập quan sát cờ TC).
   - **Force TCP:** Thiết lập kết nối TCP ngay từ đầu mà không thử UDP.
4. **Bóc tách gói phản hồi:**
   - Đọc và kiểm tra Transaction ID trùng khớp.
   - Bóc tách cờ trạng thái: `AA`, `TC`, `RD`, `RA`, `RCODE`.
   - Bóc tách danh sách các bản ghi trong `Answer`, `Authority`, `Additional`.
   - Giải mã triệt để các loại bản ghi: `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `PTR`, `SOA`, `SRV`.
5. **Hiển thị Raw Hex:** Xuất toàn bộ mảng byte của cả gói Query gửi đi và Response nhận về dưới dạng Hex Dump để sinh viên đối chiếu từng byte với phần mềm Wireshark.

### 3.4. Scan IP (Host Discovery ICMP+ARP và TCP Port Scan)

1. **Phân tích mục tiêu:** Hỗ trợ tính toán danh sách IP từ dải mạng CIDR (`192.168.1.0/24`) hoặc khoảng IP (`192.168.1.1` - `192.168.1.100`). Giới hạn tối đa 65,536 IP (Subnet /16) để bảo đảm an toàn.
2. **Kỹ thuật phát hiện máy sống (Host Discovery):**
   - **Bước 1 (ICMP Ping):** Gửi Echo Request nhanh qua `IcmpHelper`.
   - **Bước 2 (ARP Resolution Layer 2):** Nếu ICMP thất bại (do tường lửa Windows của host đích chặn ping), gọi `NativeMethods.SendARP()` qua `iphlpapi.dll`. Gói ARP hoạt động tại Layer 2; nếu máy đích có mở máy trong mạng LAN, card mạng máy đích bắt buộc phải phản hồi ARP Reply $\rightarrow$ Lấy được địa chỉ MAC và xác định máy vẫn **Alive**.
3. **Quét cổng TCP (Full Scan):**
   - Thực hiện bắt tay 3 bước TCP (`TcpClient.ConnectAsync`) tới các cổng định trước (21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 3389...).
   - Nếu `client.Connected == true`, ghi nhận cổng mở (Open).
4. **Điều phối đa luồng:**
   - Dùng `SemaphoreSlim(concurrency)` giới hạn từ 1 đến 200 tác vụ đồng thời, ngăn chặn việc làm kiệt quệ tài nguyên socket (Socket Exhaustion) của hệ điều hành.

---

## 4. BẢNG TRA CỨU MÃ LỖI WIN32 IP HELPER & ICMP STATUS

Khi gọi các hàm của `iphlpapi.dll` (như `IcmpSendEcho`), Windows định nghĩa các mã lỗi IP trong tệp tiêu đề `ipexport.h`. Dưới đây là bảng giải nghĩa chi tiết:

| Mã Win32 | Tên hằng số (ipexport.h) | Ý nghĩa kỹ thuật | Hiện tượng thực tế |
| :---: | :--- | :--- | :--- |
| **0** | `IP_SUCCESS` | Thành công | Gói tin Echo Reply đã nhận về toàn vẹn. |
| **11002** | `IP_DEST_NET_UNREACHABLE` | Mạng đích không thể tới | Router không có bảng định tuyến (routing table) tới mạng đó. |
| **11003** | `IP_DEST_HOST_UNREACHABLE` | Máy đích không thể tới | Router đã tới mạng cục bộ nhưng không tìm thấy máy đích qua ARP. |
| **11004** | `IP_DEST_PROT_UNREACHABLE` | Giao thức không hỗ trợ / Redirect | Máy đích từ chối giao thức hoặc router yêu cầu chuyển hướng. |
| **11005** | `IP_DEST_PORT_UNREACHABLE` | Cổng đích không mở | Thường gặp khi UDP Traceroute chạm tới cổng đích của máy chủ. |
| **11009** | `IP_PACKET_TOO_BIG` | Gói tin vượt quá MTU | Gói tin bật cờ DF (Don't Fragment) nhưng kích thước lớn hơn MTU của đường truyền. |
| **11010** | `IP_REQ_TIMED_OUT` | Hết thời gian chờ (Timeout) | Không nhận được phản hồi trước thời gian Timeout (do firewall chặn hoặc mất gói). |
| **11013** | `IP_TTL_EXPIRED_TRANSIT` | Hết hạn TTL trên đường truyền | TTL giảm về 0 tại router trung gian. Đây là **mã phản hồi cốt lõi của Traceroute**. |
| **11014** | `IP_TTL_EXPIRED_REASSEM` | Hết hạn TTL khi ghép mảnh | Router không nhận đủ các mảnh phân đoạn trong thời gian cho phép. |
| **11015** | `IP_PARAM_PROBLEM` | Lỗi tham số IP Header | Có trường dữ liệu bất thường hoặc hỏng trong IP Header. |
| **11016** | `IP_SOURCE_QUENCH` | Yêu cầu giảm tốc độ | Router bị nghẽn mạng nghiêm trọng, gửi cảnh báo yêu cầu máy nguồn giảm tốc độ gửi. |
| **11018** | `IP_BAD_DESTINATION` | Địa chỉ đích không hợp lệ | Địa chỉ IP truyền vào sai cú pháp hoặc thuộc dải cấm. |
| **11050** | `IP_GENERAL_FAILURE` | Lỗi chung của ngăn xếp mạng | Rút cáp mạng, ngắt kết nối Wi-Fi, hoặc adapter mạng bị vô hiệu hóa (Disabled). |

---

## 5. THIẾT KẾ PHẦN MỀM: ĐA LUỒNG, AN TOÀN BỘ NHỚ & P/INVOKE

### 5.1. Kỹ thuật P/Invoke an toàn (Safe Interop)
- Sử dụng thuộc tính `[DllImport("iphlpapi.dll", SetLastError = true)]` chuẩn xác.
- **Quản lý bộ nhớ không quản trị (Unmanaged Memory):**
  Mọi vùng nhớ cấp phát qua `Marshal.AllocHGlobal()` cho `RequestData` và `ReplyBuffer` đều được đặt trong khối `try ... finally` với `Marshal.FreeHGlobal()` và `IcmpCloseHandle(icmpHandle)` để đảm bảo tuyệt đối không rò rỉ tài nguyên (Memory Leak / Handle Leak).
- **Cấu trúc dữ liệu liên kết động:**
  Trong [`IpHelper.cs`](file:///C:/Users/levan/source/repos/MyBasicNetworkTools/Native/IpHelper.cs), hàm `GetAdaptersAddresses()` duyệt danh sách liên kết đơn qua con trỏ `current = adapter.Next`, đồng thời xử lý mã lỗi `ERROR_BUFFER_OVERFLOW (111)` bằng cách cấp phát lại bộ nhớ đệm theo kích thước hệ thống yêu cầu.

### 5.2. Mô hình Đa luồng & Hiệu năng cao
- **Bất đồng bộ hoàn toàn (`async/await`):** Toàn bộ các thao tác mạng nặng đều chạy ngầm bằng `Task.Run` hoặc socket async API (`SendAsync`, `ReceiveAsync`, `ConnectAsync`), bảo đảm giao diện WPF luôn đạt tốc độ phản hồi 60 FPS mà không bao giờ bị đơ (UI Freeze).
- **Báo cáo tiến độ thời gian thực (`IProgress<T>`):** Sử dụng `Progress<T>` của .NET để đồng bộ hóa việc cập nhật dữ liệu từ background thread lên UI thread (Dispatcher) một cách an toàn (Thread-safe).
- **Hủy tác vụ mềm dẻo (`CancellationToken`):** Mọi vòng lặp Ping, Hop Traceroute, Scan IP, và DNS Query đều liên tục kiểm tra `cancellationToken.ThrowIfCancellationRequested()`, cho phép người dùng dừng khẩn cấp (STOP) bất kỳ lúc nào mà không gây treo ứng dụng.

---
*Báo cáo được biên soạn để phục vụ nghiên cứu học thuật, đối chiếu thực nghiệm với Wireshark, và thuyết minh đồ án mạng máy tính.*

