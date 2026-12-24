package scanner

import (
	"crypto/rand"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

const (
	// WSDiscoveryMulticastAddr 标准 ONVIF WS-Discovery 组播地址
	WSDiscoveryMulticastAddr = "239.255.255.250:3702"
	// WSDiscoveryPort 标准 ONVIF 端口
	WSDiscoveryPort = 3702
)

// ONVIFProbeResult 解析出来的 ONVIF 探针响应数据
type ONVIFProbeResult struct {
	FromIP   string
	UUID     string
	MAC      string
	XAddrs   string
	Scopes   string
	Types    string
}

// generateUUID 生成简单的符合 RFC4122 标准的 UUID 字符串
func generateUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40 // 版本 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 变体
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%12x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// BuildProbeMessage 构造兼容度最高、通配所有出厂及在线设备的 WS-Discovery Probe 报文
func BuildProbeMessage() []byte {
	uuidStr := generateUUID()
	// 使用通配 Probe (Types 为空)，全面兼容 Profile S/G/T、未激活出厂设备、NVR 与各类嵌入式 IPC
	msg := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>`+
		`<Envelope xmlns:dn="http://www.onvif.org/ver10/network/wsdl" xmlns="http://www.w3.org/2003/05/soap-envelope">`+
		`<Header>`+
		`<wsa:MessageID xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">uuid:%s</wsa:MessageID>`+
		`<wsa:To xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>`+
		`<wsa:Action xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>`+
		`</Header>`+
		`<Body>`+
		`<Probe xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns="http://schemas.xmlsoap.org/ws/2005/04/discovery">`+
		`<Types />`+
		`<Scopes />`+
		`</Probe>`+
		`</Body>`+
		`</Envelope>`, uuidStr)
	return []byte(msg)
}

// BuildVideoTransmitterProbeMessage 针对标准网络视频发射机特化的 Probe 报文
func BuildVideoTransmitterProbeMessage() []byte {
	uuidStr := generateUUID()
	msg := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>`+
		`<Envelope xmlns:dn="http://www.onvif.org/ver10/network/wsdl" xmlns="http://www.w3.org/2003/05/soap-envelope">`+
		`<Header>`+
		`<wsa:MessageID xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">uuid:%s</wsa:MessageID>`+
		`<wsa:To xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>`+
		`<wsa:Action xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>`+
		`</Header>`+
		`<Body>`+
		`<Probe xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns="http://schemas.xmlsoap.org/ws/2005/04/discovery">`+
		`<Types>dn:NetworkVideoTransmitter</Types>`+
		`<Scopes />`+
		`</Probe>`+
		`</Body>`+
		`</Envelope>`, uuidStr)
	return []byte(msg)
}

// 正则表达式用于无视 XML Namespace 前缀，提取关键字段
var (
	reXAddrs       = regexp.MustCompile(`(?i)<[^:]*:?XAddrs[^>]*>([^<]+)</[^:]*:?XAddrs>`)
	reScopes       = regexp.MustCompile(`(?i)<[^:]*:?Scopes[^>]*>([^<]+)</[^:]*:?Scopes>`)
	reTypes        = regexp.MustCompile(`(?i)<[^:]*:?Types[^>]*>([^<]+)</[^:]*:?Types>`)
	reEndpointUUID = regexp.MustCompile(`(?i)<[^:]*:?Address[^>]*>\s*(?:urn:)?uuid:([a-f0-9\-]+)\s*</[^:]*:?Address>`)
	reUUID         = regexp.MustCompile(`(?i)urn:uuid:([a-f0-9\-]+)`)
	reMACInText    = regexp.MustCompile(`(?i)([0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2}[:-][0-9a-f]{2})`)
)

// ParseProbeMatches 解析 WS-Discovery 响应内容 (同时兼容 ProbeMatches 与设备主动广播的 Hello 报文)
func ParseProbeMatches(data []byte, fromAddr *net.UDPAddr) *ONVIFProbeResult {
	text := string(data)
	if !strings.Contains(text, "ProbeMatches") && !strings.Contains(text, ":Hello") && !strings.Contains(text, "<Hello") {
		return nil
	}

	res := &ONVIFProbeResult{}
	if fromAddr != nil {
		res.FromIP = fromAddr.IP.String()
	}

	// 匹配 XAddrs (服务地址)
	if matches := reXAddrs.FindStringSubmatch(text); len(matches) > 1 {
		res.XAddrs = strings.TrimSpace(matches[1])
		// 优先从 XAddrs 中提取真实设备 IPv4 地址，确保跨网段组播转发时也能还原准确 IP
		if ipMatch := reIPv4InURL.FindStringSubmatch(res.XAddrs); len(ipMatch) > 1 && isValidIPv4Str(ipMatch[1]) {
			res.FromIP = ipMatch[1]
		}
	}

	if res.FromIP == "" || res.FromIP == "0.0.0.0" {
		return nil
	}

	// 匹配 Scopes (包含硬件型号/名称等)
	if matches := reScopes.FindStringSubmatch(text); len(matches) > 1 {
		res.Scopes = strings.TrimSpace(matches[1])
	}

	// 匹配 Types
	if matches := reTypes.FindStringSubmatch(text); len(matches) > 1 {
		res.Types = strings.TrimSpace(matches[1])
	}

	// 优先匹配 EndpointReference 中的设备真实 UUID (避免误匹配 Header 中的随机 MessageID)
	if matches := reEndpointUUID.FindStringSubmatch(text); len(matches) > 1 {
		res.UUID = matches[1]
		res.MAC = ExtractMACFromUUID(res.UUID)
	} else if matches := reUUID.FindStringSubmatch(text); len(matches) > 1 {
		res.UUID = matches[1]
		res.MAC = ExtractMACFromUUID(res.UUID)
	}

	// 若尚未提取出 MAC，尝试从 Scopes 或全文文本中正则匹配物理 MAC
	if res.MAC == "" {
		if macMatch := reMACInText.FindStringSubmatch(res.Scopes); len(macMatch) > 1 {
			res.MAC = strings.ToUpper(strings.ReplaceAll(macMatch[1], "-", ":"))
		} else if macMatch := reMACInText.FindStringSubmatch(text); len(macMatch) > 1 {
			res.MAC = strings.ToUpper(strings.ReplaceAll(macMatch[1], "-", ":"))
		}
	}

	return res
}

// ExtractMACFromUUID 从 ONVIF 设备 UUID 或标识中提取真实的物理 MAC 地址
// 严格避免把随机 UUID v4 (如 xxxx-xxxx-4xxx-yxxx-zzzzzzzzzzzz) 的随机尾部误判为物理 MAC
func ExtractMACFromUUID(uuidStr string) string {
	clean := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(uuidStr), "-", ""), ":", ""))
	clean = strings.TrimPrefix(clean, "urnuuid")
	clean = strings.TrimPrefix(clean, "uuid")

	if len(clean) < 12 {
		return ""
	}

	// 1. 厂商特征：前后 12 位相同 (例如 bc071800-2294-8801-ae86-bc0718002294) -> 100% 确定为真实 MAC
	if len(clean) == 32 && clean[:12] == clean[20:] {
		if isValidUnicastMAC12(clean[:12]) {
			return formatMAC(clean[:12])
		}
	}

	// 2. 若是标准 32 位 UUID，检查版本位 (第 13 个十六进制字符，索引 12)：
	//    - 版本 '4' 表示纯随机 UUID v4，其后 12 位是随机数，绝不是 MAC 地址！
	//    - 仅版本 '1' (RFC 4122 时间+IEEE 802 MAC) 的后 12 位才是标准 Node MAC
	if len(clean) == 32 {
		verChar := clean[12]
		if verChar == '4' {
			return ""
		}
		suffix := clean[20:]
		if isValidUnicastMAC12(suffix) {
			return formatMAC(suffix)
		}
		return ""
	}

	// 3. 恰好 12 位纯十六进制 MAC
	if len(clean) == 12 && isValidUnicastMAC12(clean) {
		return formatMAC(clean)
	}
	return ""
}

// isValidUnicastMAC12 严格校验 12 位十六进制字符串是否为合法的单播硬件 MAC
func isValidUnicastMAC12(s string) bool {
	if !isHex12(s) || isAllZeroOrF(s) {
		return false
	}
	// 排除伪造/无效的前导双零字节 (如 0000xxxxxxxx)
	if strings.HasPrefix(s, "0000") {
		return false
	}
	// 解析首字节，单播 MAC 首字节最低位必须为 0（最低位为 1 表示组播/广播 MAC）
	firstByte := hexByte(s[0], s[1])
	if (firstByte & 0x01) != 0 {
		return false
	}
	return true
}

func hexByte(hi, lo byte) byte {
	return (hexNibble(hi) << 4) | hexNibble(lo)
}

func hexNibble(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	default:
		return 0
	}
}

func isHex12(s string) bool {
	if len(s) != 12 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isAllZeroOrF(s string) bool {
	if s == "000000000000" || s == "ffffffffffff" {
		return true
	}
	return false
}

func formatMAC(s string) string {
	return strings.ToUpper(fmt.Sprintf("%s:%s:%s:%s:%s:%s",
		s[0:2], s[2:4], s[4:6], s[6:8], s[8:10], s[10:12]))
}

// SendUnicastProbe 向指定目标 IP 单播发送 ONVIF 探针
func SendUnicastProbe(conn *net.UDPConn, targetIP string, probeMsg []byte) error {
	addr := &net.UDPAddr{
		IP:   net.ParseIP(targetIP),
		Port: WSDiscoveryPort,
	}
	_, err := conn.WriteToUDP(probeMsg, addr)
	return err
}

// SendMulticastProbe 发送标准同网段组播探针
func SendMulticastProbe(conn *net.UDPConn, probeMsg []byte) error {
	mcastAddr, err := net.ResolveUDPAddr("udp4", WSDiscoveryMulticastAddr)
	if err != nil {
		return err
	}
	_, err = conn.WriteToUDP(probeMsg, mcastAddr)
	return err
}

// ListenAndCollectONVIFResponses 在指定 UDPConn 上监听所有返回的 ProbeMatches，并通过回调实时汇报
func ListenAndCollectONVIFResponses(conn *net.UDPConn, timeout time.Duration, onDeviceFound func(*ONVIFProbeResult)) {
	buf := make([]byte, 65535)
	deadline := time.Now().Add(timeout)
	_ = conn.SetReadDeadline(deadline)

	for {
		n, remoteAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			// 超时退出
			break
		}

		if n > 0 {
			res := ParseProbeMatches(buf[:n], remoteAddr)
			if res != nil {
				onDeviceFound(res)
			}
		}
	}
}
