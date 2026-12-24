package scanner

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// BroadcastDeviceResult 通用二层跨网段广播/组播协议发现结果
type BroadcastDeviceResult struct {
	IP              string
	MAC             string
	Name            string
	Manufacturer    string
	DeviceType      string
	OS              string
	HttpPort        int
	ServicePort     int
	ServiceURL      string
	ServiceBanner   string
	DiscoverySource string
}

// ==================== 1. 大华 DHIP 协议 (UDP 37810 + 组播 239.255.255.251) ====================

// BuildDahuaDHIPProbeMessage 构造标准 32 字节帧头的大华新版 DHIP 跨网段发现报文
func BuildDahuaDHIPProbeMessage() []byte {
	body := []byte(`{"method":"DHDiscover.search","params":{"mac":"","uni":1}}` + "\n")
	header := make([]byte, 32)
	binary.LittleEndian.PutUint32(header[0:4], 0x20)
	copy(header[4:8], []byte("DHIP"))
	binary.LittleEndian.PutUint32(header[8:12], 0)
	binary.LittleEndian.PutUint32(header[12:16], 0)
	binary.LittleEndian.PutUint32(header[16:20], uint32(len(body)))
	binary.LittleEndian.PutUint32(header[20:24], 0)
	binary.LittleEndian.PutUint32(header[24:28], uint32(len(body)))
	binary.LittleEndian.PutUint32(header[28:32], 0)
	return append(header, body...)
}

// BuildDahuaProbeMessage 构造大华兼容旧版 JSON 广播报文
func BuildDahuaProbeMessage() []byte {
	data := map[string]interface{}{
		"method": "client.search",
		"params": map[string]interface{}{
			"mac": "",
		},
		"id": 1,
	}
	b, _ := json.Marshal(data)
	return b
}

// ParseDahuaResponse 解析大华 DHIP（新版 32 字节帧头与旧版 JSON）跨网段响应
func ParseDahuaResponse(data []byte, fromAddr *net.UDPAddr) *BroadcastDeviceResult {
	// 定位 JSON 起始大括号，兼容 32 字节 DHIP 二进制包头
	idx := bytes.IndexByte(data, '{')
	if idx < 0 {
		return nil
	}
	jsonPart := bytes.TrimSpace(data[idx:])
	text := string(jsonPart)

	// 忽略我们自己发出的查询报文
	if strings.Contains(text, `"DHDiscover.search"`) || strings.Contains(text, `"client.search"`) {
		return nil
	}
	if !strings.Contains(text, "mac") && !strings.Contains(text, "deviceInfo") && !strings.Contains(text, "IPv4Address") {
		return nil
	}

	res := &BroadcastDeviceResult{
		Manufacturer:    "大华股份 (Dahua)",
		DeviceType:      "网络摄像头",
		OS:              "Embedded Linux (IPC)",
		DiscoverySource: "大华 DHIP",
	}
	if fromAddr != nil {
		res.IP = fromAddr.IP.String()
	}

	var m map[string]interface{}
	if err := json.Unmarshal(jsonPart, &m); err == nil {
		// 兼容 params / params.deviceInfo 双层结构
		if params, ok := m["params"].(map[string]interface{}); ok {
			extractDahuaMap(params, res)
			if devInfo, ok := params["deviceInfo"].(map[string]interface{}); ok {
				extractDahuaMap(devInfo, res)
			}
		}
		if mac, ok := m["mac"].(string); ok && res.MAC == "" {
			res.MAC = normalizeMAC(mac)
		}
	}

	if res.IP == "" || res.IP == "0.0.0.0" {
		return nil
	}
	if res.HttpPort == 0 {
		res.HttpPort = 80
	}
	res.ServiceURL = fmt.Sprintf("http://%s:%d/", res.IP, res.HttpPort)
	return res
}

func extractDahuaMap(mp map[string]interface{}, res *BroadcastDeviceResult) {
	if ip, ok := mp["ip"].(string); ok && isValidIPv4Str(ip) {
		res.IP = ip
	}
	if ipObj, ok := mp["IPv4Address"].(map[string]interface{}); ok {
		if ip, ok := ipObj["IPAddress"].(string); ok && isValidIPv4Str(ip) {
			res.IP = ip
		}
	}
	if mac, ok := mp["mac"].(string); ok && mac != "" {
		res.MAC = normalizeMAC(mac)
	}
	if mac, ok := mp["MAC"].(string); ok && mac != "" {
		res.MAC = normalizeMAC(mac)
	}
	if dt, ok := mp["DeviceType"].(string); ok && dt != "" {
		res.Name = dt
	} else if dt, ok := mp["deviceType"].(string); ok && dt != "" && res.Name == "" {
		res.Name = dt
	}
	if hp, ok := mp["HttpPort"].(float64); ok && hp > 0 {
		res.HttpPort = int(hp)
	}
}

// ==================== 2. 雄迈 / 巨峰协议 (UDP 34569 广播) ====================

// BuildXMProbeMessage 构造雄迈/巨峰标准 20 字节跨网段搜索广播
func BuildXMProbeMessage() []byte {
	return []byte{
		0xff, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0xfa, 0x05, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
	}
}

// ParseXMResponse 解析雄迈/巨峰 UDP 34569 跨网段广播响应
func ParseXMResponse(data []byte, fromAddr *net.UDPAddr) *BroadcastDeviceResult {
	idx := bytes.IndexByte(data, '{')
	if idx < 0 {
		return nil
	}
	jsonPart := bytes.TrimRight(data[idx:], "\x00\r\n ")
	var wrapper map[string]interface{}
	if err := json.Unmarshal(jsonPart, &wrapper); err != nil {
		return nil
	}

	// 雄迈回包通常包裹在 "NetWork.NetCommon" 字段下
	info, ok := wrapper["NetWork.NetCommon"].(map[string]interface{})
	if !ok {
		info = wrapper
	}

	res := &BroadcastDeviceResult{
		Manufacturer:    "雄迈科技 (Xiongmai)",
		DeviceType:      "网络摄像头",
		OS:              "Embedded Linux (IPC)",
		DiscoverySource: "雄迈广播",
	}
	if fromAddr != nil {
		res.IP = fromAddr.IP.String()
	}

	// 雄迈 HostIP 常为 0x 开头的小端十六进制字符串，例如 "0x0B10A8C0" -> 192.168.16.11
	if hostIP, ok := info["HostIP"].(string); ok && hostIP != "" {
		if parsed := parseHexLittleEndianIP(hostIP); parsed != "" {
			res.IP = parsed
		} else if isValidIPv4Str(hostIP) {
			res.IP = hostIP
		}
	}
	if mac, ok := info["MAC"].(string); ok && mac != "" {
		res.MAC = normalizeMAC(mac)
	}
	if name, ok := info["HostName"].(string); ok && name != "" {
		res.Name = name
	}
	if hp, ok := info["HttpPort"].(float64); ok && hp > 0 {
		res.HttpPort = int(hp)
	}
	if tp, ok := info["TCPPort"].(float64); ok && tp > 0 {
		res.ServicePort = int(tp)
	}

	if res.IP == "" || res.IP == "0.0.0.0" {
		return nil
	}
	if res.HttpPort == 0 {
		res.HttpPort = 80
	}
	res.ServiceURL = fmt.Sprintf("http://%s:%d/", res.IP, res.HttpPort)
	return res
}

func parseHexLittleEndianIP(s string) string {
	clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
	val, err := strconv.ParseUint(clean, 16, 32)
	if err != nil {
		return ""
	}
	b0 := byte(val & 0xFF)
	b1 := byte((val >> 8) & 0xFF)
	b2 := byte((val >> 16) & 0xFF)
	b3 := byte((val >> 24) & 0xFF)
	if b0 == 0 || b0 == 127 || b0 >= 224 {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d", b0, b1, b2, b3)
}

// ==================== 3. TP-Link 安防 IPC 发现协议 (UDP 20000 / 20002) ====================

// BuildTPLinkIPCProbeMessage 构造 TP-Link 商用安防 IPC 跨网段发现报文
func BuildTPLinkIPCProbeMessage() []byte {
	return []byte(`{"method":"get","params":{"table":["dev_info","network"]}}`)
}

// ParseTPLinkIPCResponse 解析 TP-Link 安防设备广播响应
func ParseTPLinkIPCResponse(data []byte, fromAddr *net.UDPAddr) *BroadcastDeviceResult {
	idx := bytes.IndexByte(data, '{')
	if idx < 0 {
		return nil
	}
	text := string(data[idx:])
	if strings.Contains(text, `"method":"get"`) {
		return nil
	}
	if !strings.Contains(text, "mac") && !strings.Contains(text, "ipaddr") && !strings.Contains(text, "device_model") {
		return nil
	}

	res := &BroadcastDeviceResult{
		Manufacturer:    "普联技术 (TP-LINK)",
		DeviceType:      "网络摄像头",
		OS:              "Embedded Linux (IPC)",
		DiscoverySource: "TP-LINK 广播",
	}
	if fromAddr != nil {
		res.IP = fromAddr.IP.String()
	}

	reIP := regexp.MustCompile(`"(?:ipaddr|ip)"\s*:\s*"(\d+\.\d+\.\d+\.\d+)"`)
	reMAC := regexp.MustCompile(`"mac"\s*:\s*"([0-9a-fA-F:-]{12,17})"`)
	reModel := regexp.MustCompile(`"(?:device_model|model|device_name)"\s*:\s*"([^"]+)"`)

	if m := reIP.FindStringSubmatch(text); len(m) > 1 && isValidIPv4Str(m[1]) {
		res.IP = m[1]
	}
	if m := reMAC.FindStringSubmatch(text); len(m) > 1 {
		res.MAC = normalizeMAC(m[1])
	}
	if m := reModel.FindStringSubmatch(text); len(m) > 1 {
		res.Name = m[1]
	}

	if res.IP == "" {
		return nil
	}
	return res
}

// ==================== 4. SSDP / UPnP 组播发现 (UDP 1900 + 239.255.255.250) ====================

// BuildSSDPProbeMessage 构造 SSDP M-SEARCH 组播发现报文
func BuildSSDPProbeMessage() []byte {
	return []byte("M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 2\r\n" +
		"ST: ssdp:all\r\n\r\n")
}

var (
	reIPv4InURL   = regexp.MustCompile(`http://(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::(\d+))?`)
	reEUI64InIPv6 = regexp.MustCompile(`(?i)fe80::([0-9a-f]{1,4}):([0-9a-f]{1,4})ff:fe([0-9a-f]{1,2}):([0-9a-f]{1,4})`)
)

// ParseSSDPResponse 解析 SSDP 响应或 NOTIFY 组播通告
func ParseSSDPResponse(data []byte, fromAddr *net.UDPAddr) *BroadcastDeviceResult {
	text := string(data)
	if !strings.HasPrefix(text, "HTTP/1.1 200") && !strings.HasPrefix(text, "NOTIFY ") {
		return nil
	}

	res := &BroadcastDeviceResult{
		DiscoverySource: "SSDP/UPnP",
	}
	if fromAddr != nil {
		res.IP = fromAddr.IP.String()
	}

	lines := strings.Split(text, "\r\n")
	var location, server, st string
	for _, line := range lines {
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		k := strings.ToUpper(strings.TrimSpace(line[:colon]))
		v := strings.TrimSpace(line[colon+1:])
		switch k {
		case "LOCATION":
			location = v
		case "SERVER":
			server = v
		case "ST", "NT":
			if st == "" {
				st = v
			}
		}
	}

	if location != "" {
		res.ServiceURL = location
		if m := reIPv4InURL.FindStringSubmatch(location); len(m) > 1 && isValidIPv4Str(m[1]) {
			res.IP = m[1]
			if len(m) > 2 && m[2] != "" {
				if p, err := strconv.Atoi(m[2]); err == nil {
					res.HttpPort = p
				}
			}
		}
		// 如果 LOCATION 包含 IPv6 EUI-64 地址，自动还原物理 MAC 地址
		if mac := extractMACFromEUI64(location); mac != "" {
			res.MAC = mac
		}
	}

	if res.IP == "" || res.IP == "0.0.0.0" {
		return nil
	}

	res.ServiceBanner = server
	// 从 SERVER 推断设备厂商、名称或类型
	lowerSrv := strings.ToLower(server + " " + st)
	if strings.Contains(lowerSrv, "tpos") || strings.Contains(lowerSrv, "tp-link") {
		res.Manufacturer = "普联技术 (TP-LINK)"
	}
	switch {
	case strings.Contains(lowerSrv, "igd") || strings.Contains(lowerSrv, "internetgateway") || strings.Contains(lowerSrv, "router") || strings.Contains(lowerSrv, "tpos"):
		res.DeviceType = "路由器 / 网关"
	case strings.Contains(lowerSrv, "camera") || strings.Contains(lowerSrv, "ipc") || strings.Contains(lowerSrv, "hikvision") || strings.Contains(lowerSrv, "dahua"):
		res.DeviceType = "网络摄像头"
	case strings.Contains(lowerSrv, "windows"):
		res.DeviceType = "Windows 电脑 / 主机"
		res.OS = "Windows"
	case strings.Contains(lowerSrv, "synology") || strings.Contains(lowerSrv, "qnap") || strings.Contains(lowerSrv, "nas"):
		res.DeviceType = "NAS 存储设备"
	default:
		res.DeviceType = "UPnP 网络设备"
	}

	if server != "" {
		// 仅提取有辨识度的标识，避免覆盖后续更准确的 HTTP 标题或设备型号
		parts := strings.Split(server, " ")
		if len(parts) > 0 && len(parts[0]) <= 36 {
			p0Lower := strings.ToLower(parts[0])
			if !strings.HasPrefix(p0Lower, "linux") && !strings.HasPrefix(p0Lower, "tpos") && !strings.HasPrefix(p0Lower, "unix") {
				res.Name = parts[0]
			}
		}
	}
	return res
}

// extractMACFromEUI64 从 IPv6 Link-Local EUI-64 地址反向还原 48 位物理 MAC 地址
func extractMACFromEUI64(text string) string {
	// 匹配形如 fe80::9e47:82ff:fe34:c552
	m := regexp.MustCompile(`(?i)fe80::([0-9a-f]{1,4}):([0-9a-f]{1,4}):([0-9a-f]{1,4}):([0-9a-f]{1,4})`).FindStringSubmatch(text)
	if len(m) != 5 {
		return ""
	}
	g1, err1 := strconv.ParseUint(m[1], 16, 16)
	g2, err2 := strconv.ParseUint(m[2], 16, 16)
	g3, err3 := strconv.ParseUint(m[3], 16, 16)
	g4, err4 := strconv.ParseUint(m[4], 16, 16)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return ""
	}
	// 验证 EUI-64 中间固定字节 0xFF 0xFE
	if (g2&0xFF) != 0xFF || ((g3>>8)&0xFF) != 0xFE {
		return ""
	}
	b0 := byte((g1 >> 8) & 0xFF)
	b0 ^= 0x02 // 翻转 U/L 位还原原始物理 MAC
	b1 := byte(g1 & 0xFF)
	b2 := byte((g2 >> 8) & 0xFF)
	b3 := byte(g3 & 0xFF)
	b4 := byte((g4 >> 8) & 0xFF)
	b5 := byte(g4 & 0xFF)
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", b0, b1, b2, b3, b4, b5)
}

// ==================== 5. mDNS / Bonjour 组播发现 (UDP 5353 + 224.0.0.251) ====================

// BuildMDNSProbeMessage 构造标准 mDNS DNS-SD 服务枚举查询报文
func BuildMDNSProbeMessage() []byte {
	// 查询 _services._dns-sd._udp.local (PTR) 与 _http._tcp.local (PTR)
	buf := bytes.NewBuffer(nil)
	// Header: ID=0, Flags=0, QDCOUNT=2, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
	buf.Write([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	// Q1: _services._dns-sd._udp.local
	writeDNSName(buf, "_services._dns-sd._udp.local")
	buf.Write([]byte{0x00, 0x0c, 0x00, 0x01}) // PTR, IN
	// Q2: _http._tcp.local
	writeDNSName(buf, "_http._tcp.local")
	buf.Write([]byte{0x00, 0x0c, 0x00, 0x01}) // PTR, IN
	return buf.Bytes()
}

func writeDNSName(buf *bytes.Buffer, name string) {
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 {
			continue
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0x00)
}

// ParseMDNSResponse 解析 mDNS 响应报文中的 A 记录 IPv4 与主机名
func ParseMDNSResponse(data []byte, fromAddr *net.UDPAddr) *BroadcastDeviceResult {
	if len(data) < 12 {
		return nil
	}
	flags := binary.BigEndian.Uint16(data[2:4])
	// 仅处理响应报文 (QR=1)
	if (flags & 0x8000) == 0 {
		return nil
	}

	qdCount := int(binary.BigEndian.Uint16(data[4:6]))
	anCount := int(binary.BigEndian.Uint16(data[6:8]))
	nsCount := int(binary.BigEndian.Uint16(data[8:10]))
	arCount := int(binary.BigEndian.Uint16(data[10:12]))

	offset := 12
	// 跳过 Question 段
	for i := 0; i < qdCount; i++ {
		_, next, ok := readDNSName(data, offset)
		if !ok || next+4 > len(data) {
			return nil
		}
		offset = next + 4
	}

	var foundIP, foundHost string
	totalRR := anCount + nsCount + arCount
	for i := 0; i < totalRR && offset < len(data); i++ {
		name, next, ok := readDNSName(data, offset)
		if !ok || next+10 > len(data) {
			break
		}
		rrType := binary.BigEndian.Uint16(data[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(data[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdLen > len(data) {
			break
		}
		// Type A (IPv4)
		if rrType == 1 && rdLen == 4 {
			ip := net.IPv4(data[rdataStart], data[rdataStart+1], data[rdataStart+2], data[rdataStart+3]).To4()
			if ip != nil && ip[0] != 127 && ip[0] < 224 && !(ip[0] == 169 && ip[1] == 254) {
				foundIP = ip.String()
				cleanHost := strings.TrimSuffix(strings.TrimSuffix(name, "."), ".local")
				if cleanHost != "" {
					foundHost = cleanHost
				}
			}
		}
		offset = rdataStart + rdLen
	}

	if foundIP == "" && fromAddr != nil {
		ip4 := fromAddr.IP.To4()
		if ip4 != nil && ip4[0] != 127 && ip4[0] < 224 {
			foundIP = ip4.String()
		}
	}
	if foundIP == "" {
		return nil
	}

	return &BroadcastDeviceResult{
		IP:              foundIP,
		Name:            foundHost,
		DeviceType:      "网络设备 (mDNS)",
		DiscoverySource: "mDNS 组播",
	}
}

func readDNSName(data []byte, offset int) (string, int, bool) {
	var labels []string
	jumped := false
	origNext := offset
	maxJumps := 10
	jumps := 0

	for offset < len(data) {
		length := int(data[offset])
		if length == 0 {
			if !jumped {
				origNext = offset + 1
			}
			return strings.Join(labels, "."), origNext, true
		}
		if (length & 0xC0) == 0xC0 {
			if offset+1 >= len(data) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(data[offset:offset+2]) & 0x3FFF)
			if !jumped {
				origNext = offset + 2
				jumped = true
			}
			offset = ptr
			jumps++
			if jumps > maxJumps {
				return "", 0, false
			}
			continue
		}
		offset++
		if offset+length > len(data) {
			return "", 0, false
		}
		labels = append(labels, string(data[offset:offset+length]))
		offset += length
	}
	return "", 0, false
}

// ==================== 工具函数 ====================

func normalizeMAC(mac string) string {
	clean := strings.ToUpper(strings.TrimSpace(strings.ReplaceAll(mac, "-", ":")))
	if len(clean) == 12 && !strings.Contains(clean, ":") {
		return fmt.Sprintf("%s:%s:%s:%s:%s:%s",
			clean[0:2], clean[2:4], clean[4:6], clean[6:8], clean[8:10], clean[10:12])
	}
	return clean
}

func isValidIPv4Str(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	if ip4[0] == 0 || ip4[0] == 127 || ip4[0] >= 224 {
		return false
	}
	return true
}
