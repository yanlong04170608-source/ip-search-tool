package scanner

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// RTSPProbeResult RTSP 嗅探结果
type RTSPProbeResult struct {
	IsOpen bool
	Server string // RTSP Server 标识，如 Hikvision RTSPServer, Dahua RTSP Server
	Realm  string
}

// ProbeRTSP 对目标 IP:554 发送 OPTIONS 命令，提取 Server Banner
func ProbeRTSP(ip string, port int, timeout time.Duration) *RTSPProbeResult {
	target := net.JoinHostPort(ip, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		return &RTSPProbeResult{IsOpen: false}
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	req := fmt.Sprintf("OPTIONS rtsp://%s:%d/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: CamFinder/1.0\r\n\r\n", ip, port)
	_, err = conn.Write([]byte(req))
	if err != nil {
		return &RTSPProbeResult{IsOpen: true} // 端口开放但写失败
	}

	reader := bufio.NewReader(conn)
	res := &RTSPProbeResult{IsOpen: true}

	// 读取前 20 行 RTSP 响应头
	for i := 0; i < 20; i++ {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		line = strings.TrimSpace(line)
		if line == "" {
			break
		}

		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "server:") {
			res.Server = strings.TrimSpace(line[7:])
		} else if strings.HasPrefix(lower, "www-authenticate:") {
			res.Realm = strings.TrimSpace(line[17:])
		}
	}

	return res
}

var reHTMLTitle = regexp.MustCompile(`(?i)<title[^>]*>([^<]+)</title>`)

// HTTPProbeResult Web 嗅探结果
type HTTPProbeResult struct {
	IsOpen bool
	Port   int
	Server string
	Title  string
}

// ProbeHTTP 快速探测 Web 端口（80, 8080, 8000 等），抓取 Title 和 Server
func ProbeHTTP(ip string, port int, timeout time.Duration) *HTTPProbeResult {
	url := fmt.Sprintf("http://%s:%d/", ip, port)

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
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CamFinder")

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	bodyStr := string(bodyBytes)

	title := ""
	if match := reHTMLTitle.FindStringSubmatch(bodyStr); len(match) > 1 {
		title = strings.TrimSpace(match[1])
	}

	return &HTTPProbeResult{
		IsOpen: true,
		Port:   port,
		Server: resp.Header.Get("Server"),
		Title:  title,
	}
}
