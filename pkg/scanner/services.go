package scanner

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"camfinder/pkg/models"
)

// CommonPorts 需要探测的通用及安防核心端口列表
var CommonPorts = []int{
	80,    // HTTP
	443,   // HTTPS
	445,   // SMB 共享
	3389,  // RDP 远程桌面
	22,    // SSH
	21,    // FTP
	554,   // RTSP
	139,   // NetBIOS-SSN
	8000,  // 海康私有控制 / HTTP
	8080,  // 备用 HTTP
	37777, // 大华私有控制
	34567, // 雄迈私有控制
}

// DetectServices 对开放的端口进行服务类型识别与生成操作链接
func DetectServices(ip string, openPorts []int, timeout time.Duration) []models.ServiceInfo {
	services := make([]models.ServiceInfo, 0, len(openPorts))

	for _, port := range openPorts {
		switch port {
		case 80:
			title := fetchWebTitle(ip, port, false, timeout)
			services = append(services, models.ServiceInfo{
				Type:        "HTTP",
				Port:        port,
				Description: "Web 管理页面",
				ActionURL:   fmt.Sprintf("http://%s/", ip),
				Banner:      title,
			})
		case 443:
			title := fetchWebTitle(ip, port, true, timeout)
			services = append(services, models.ServiceInfo{
				Type:        "HTTPS",
				Port:        port,
				Description: "HTTPS 安全管理页面",
				ActionURL:   fmt.Sprintf("https://%s/", ip),
				Banner:      title,
			})
		case 8080:
			title := fetchWebTitle(ip, port, false, timeout)
			services = append(services, models.ServiceInfo{
				Type:        "HTTP (备用)",
				Port:        port,
				Description: "Web 备用管理页面",
				ActionURL:   fmt.Sprintf("http://%s:8080/", ip),
				Banner:      title,
			})
		case 445:
			services = append(services, models.ServiceInfo{
				Type:        "SMB",
				Port:        port,
				Description: "Windows 文件共享",
				ActionURL:   fmt.Sprintf("\\\\%s", ip),
			})
		case 139:
			services = append(services, models.ServiceInfo{
				Type:        "NetBIOS",
				Port:        port,
				Description: "NetBIOS 会话服务",
				ActionURL:   fmt.Sprintf("\\\\%s", ip),
			})
		case 3389:
			services = append(services, models.ServiceInfo{
				Type:        "RDP",
				Port:        port,
				Description: "Windows 远程桌面",
				ActionURL:   fmt.Sprintf("rdp://%s", ip),
			})
		case 22:
			services = append(services, models.ServiceInfo{
				Type:        "SSH",
				Port:        port,
				Description: "SSH 远程控制台",
				ActionURL:   fmt.Sprintf("ssh://%s", ip),
			})
		case 21:
			services = append(services, models.ServiceInfo{
				Type:        "FTP",
				Port:        port,
				Description: "FTP 文件传输",
				ActionURL:   fmt.Sprintf("ftp://%s/", ip),
			})
		case 554:
			rtspRes := ProbeRTSP(ip, 554, timeout)
			services = append(services, models.ServiceInfo{
				Type:        "RTSP",
				Port:        port,
				Description: "RTSP 实时视频流",
				ActionURL:   fmt.Sprintf("rtsp://%s:554/live/ch0", ip),
				Banner:      rtspRes.Server,
			})
		case 8000:
			title := fetchWebTitle(ip, port, false, timeout)
			desc := "海康私有控制/管理端口"
			if title != "" {
				desc = "Web 管理端 / 海康控制"
			}
			services = append(services, models.ServiceInfo{
				Type:        "Hikvision-SDK / Web",
				Port:        port,
				Description: desc,
				ActionURL:   fmt.Sprintf("http://%s:8000/", ip),
				Banner:      title,
			})
		case 37777:
			services = append(services, models.ServiceInfo{
				Type:        "Dahua-SDK",
				Port:        port,
				Description: "大华私有控制管理",
				ActionURL:   fmt.Sprintf("dahua://%s:37777", ip),
			})
		case 34567:
			services = append(services, models.ServiceInfo{
				Type:        "Xiongmai-SDK",
				Port:        port,
				Description: "雄迈私有控制管理",
				ActionURL:   fmt.Sprintf("xm://%s:34567", ip),
			})
		}
	}

	return services
}

// fetchWebTitle 尝试抓取网页标题
func fetchWebTitle(ip string, port int, isHTTPS bool, timeout time.Duration) string {
	scheme := "http"
	if isHTTPS {
		scheme = "https"
	}
	url := fmt.Sprintf("%s://%s:%d/", scheme, ip, port)

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: (&net.Dialer{
				Timeout: timeout,
			}).DialContext,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 2 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CamFinder")

	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	match := reHTMLTitle.FindStringSubmatch(string(bodyBytes))
	if len(match) > 1 {
		return strings.TrimSpace(match[1])
	}

	server := resp.Header.Get("Server")
	return server
}

// InferDeviceTypeAndOS 综合端口与服务信息推断设备类型与操作系统
func InferDeviceTypeAndOS(openPorts []int, services []models.ServiceInfo, vendor, onvifUUID string) (deviceType string, os string) {
	portSet := make(map[int]bool)
	for _, p := range openPorts {
		portSet[p] = true
	}

	// 摄像头特征
	if portSet[554] || onvifUUID != "" || portSet[37777] || (portSet[8000] && strings.Contains(vendor, "海康")) {
		return "网络摄像头", "Embedded Linux (IPC)"
	}

	// Windows 特征
	if portSet[3389] || portSet[445] || portSet[139] {
		if portSet[3389] {
			return "Windows 主机/服务器", "Windows"
		}
		return "Windows 电脑 / NAS", "Windows / Samba"
	}

	// Linux / 服务器特征
	if portSet[22] {
		return "Linux 主机/服务器", "Linux"
	}

	// 路由器 / 网关 / 交换机
	if (portSet[80] || portSet[443]) && (strings.Contains(vendor, "Cisco") || strings.Contains(vendor, "Huawei") || strings.Contains(vendor, "H3C") || strings.Contains(vendor, "TP-LINK") || strings.Contains(vendor, "Ruijie") || strings.Contains(vendor, "ZTE")) {
		return "路由器/交换机", "Network OS"
	}

	if portSet[80] || portSet[443] {
		return "Web 设备/终端", "Embedded"
	}

	return "网络设备", "未知"
}
