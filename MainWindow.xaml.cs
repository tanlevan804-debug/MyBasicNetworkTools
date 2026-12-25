using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading.Tasks;
using System.Windows;
using MyBasicNetworkTools.Views;

namespace MyBasicNetworkTools
{
    public partial class MainWindow : Window
    {
        public MainWindow()
        {
            InitializeComponent();
        }


        // ==============================
        // WINDOW LOADED — Tải thông tin mạng
        // ==============================

        private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
        {
            // Chạy trên thread pool để không block UI
            await Task.Run(() =>
            {
                string localIp = "N/A";
                string gateway = "N/A";
                bool isOnline = false;

                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    // Bỏ qua loopback và adapter không hoạt động
                    if (ni.OperationalStatus != OperationalStatus.Up)
                        continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                        continue;

                    var props = ni.GetIPProperties();

                    // Chỉ lấy adapter có Default Gateway IPv4 hợp lệ
                    var gw = props.GatewayAddresses
                        .FirstOrDefault(g =>
                            g.Address.AddressFamily == AddressFamily.InterNetwork
                            && !g.Address.Equals(IPAddress.Any));

                    if (gw == null)
                        continue;

                    gateway = gw.Address.ToString();

                    // Lấy địa chỉ IPv4 đầu tiên (không phải loopback)
                    foreach (var ua in props.UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily == AddressFamily.InterNetwork
                            && !IPAddress.IsLoopback(ua.Address))
                        {
                            localIp = ua.Address.ToString();
                            break;
                        }
                    }

                    // Kiểm tra kết nối Internet đơn giản qua NetworkInterface
                    isOnline = true;
                    break;
                }

                // Cập nhật UI trên Dispatcher thread
                Dispatcher.Invoke(() =>
                {
                    LocalIpText.Text = localIp;
                    GatewayText.Text = gateway;

                    // Cập nhật màu Internet Status
                    if (isOnline)
                    {
                        InternetStatus.Text = "Online";
                        InternetStatus.Foreground =
                            new System.Windows.Media.SolidColorBrush(
                                System.Windows.Media.Color.FromRgb(34, 197, 94)); // xanh lá
                    }
                    else
                    {
                        InternetStatus.Text = "Offline";
                        InternetStatus.Foreground =
                            new System.Windows.Media.SolidColorBrush(
                                System.Windows.Media.Color.FromRgb(239, 68, 68)); // đỏ
                    }
                });
            });
        }

        // ==============================
        // DASHBOARD
        // ==============================

        private void Dashboard_Click(
            object sender,
            RoutedEventArgs e)
        {
            // Dashboard là màn hình chính này.
            // Đưa cửa sổ lên trước.
            this.Activate();
            this.Focus();
        }


        // ==============================
        // MY PING
        // ==============================

        private void Ping_Click(
            object sender,
            RoutedEventArgs e)
        {
            PingWindow pingWindow = new PingWindow();

            pingWindow.Show();
        }


        // ==============================
        // MY TRACERT
        // ==============================

        private void Tracert_Click(
            object sender,
            RoutedEventArgs e)
        {
            TracerouteWindow tracertWindow =
                new TracerouteWindow();

            tracertWindow.Show();
        }


        // ==============================
        // DNS QUERY
        // ==============================

        private void Dns_Click(
            object sender,
            RoutedEventArgs e)
        {
            DnsWindow dnsWindow =
                new DnsWindow();

            dnsWindow.Show();
        }


        // ==============================
        // SCAN IP
        // ==============================

        private void Scan_Click(
     object sender,
     RoutedEventArgs e)
        {
            ScanWindow scanWindow =
                new ScanWindow();

            scanWindow.Show();
        }


        // ==============================
        // NETWORK INFORMATION
        // ==============================

        private void Network_Click(object sender, RoutedEventArgs e)
        {
            NetworkWindow networkWindow = new NetworkWindow();
            networkWindow.Show();
        }
    }
}