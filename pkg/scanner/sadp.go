package scanner

import (
	"net"
	"regexp"
	"strconv"
	"strings"
)

const (
	SADPPort = 37020
)

// SADPProbeResult 海康威视 SADP 协议返回的设备信息
type SADPProbeResult struct {
	IP          string
	MAC         string
	Model       string
	DeviceType  string
	HttpPort    int
	CommandPort int
	Netmask     string
	Gateway     string
}

var (
	reSADPIPv4    = regexp.MustCompile(`(?i)<IPv4Address>([^<]+)</IPv4Address>`)
	reSADPMAC     = regexp.MustCompile(`(?i)<MAC>([^<]+)</MAC>`)
	reSADPModel   = regexp.MustCompile(`(?i)<DeviceType>([^<]+)</DeviceType>`)
	reSADPDesc    = regexp.MustCompile(`(?i)<DeviceDescription>([^<]+)</DeviceDescription>`)
	reSADPHttp    = regexp.MustCompile(`(?i)<HttpPort>([^<]+)</HttpPort>`)
	reSADPCmd     = regexp.MustCompile(`(?i)<CommandPort>([^<]+)</CommandPort>`)
	reSADPMask    = regexp.MustCompile(`(?i)<IPv4SubnetMask>([^<]+)</IPv4SubnetMask>`)
	reSADPGateway = regexp.MustCompile(`(?i)<IPv4Gateway>([^<]+)</IPv4Gateway>`)
)

// BuildSADPProbeMessage 构造海康 SADP 广播报文
func BuildSADPProbeMessage() []byte {
	return []byte(`<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>` + generateUUID() + `</Uuid><Types>inquiry</Types></Probe>`)
}

// ParseSADPResponse 解析海康 SADP 回包
func ParseSADPResponse(data []byte, fromAddr *net.UDPAddr) *SADPProbeResult {
	text := string(data)
	if !strings.Contains(text, "ProbeMatch") && !strings.Contains(text, "IPv4Address") {
		return nil
	}

	res := &SADPProbeResult{
		IP: fromAddr.IP.String(),
	}

	if m := reSADPIPv4.FindStringSubmatch(text); len(m) > 1 {
		res.IP = strings.TrimSpace(m[1])
	}
	if m := reSADPMAC.FindStringSubmatch(text); len(m) > 1 {
		res.MAC = normalizeMAC(m[1])
	}
	if m := reSADPModel.FindStringSubmatch(text); len(m) > 1 {
		res.Model = strings.TrimSpace(m[1])
	} else if m := reSADPDesc.FindStringSubmatch(text); len(m) > 1 {
		res.Model = strings.TrimSpace(m[1])
	}
	if m := reSADPHttp.FindStringSubmatch(text); len(m) > 1 {
		if p, err := strconv.Atoi(strings.TrimSpace(m[1])); err == nil && p > 0 {
			res.HttpPort = p
		}
	}
	if m := reSADPCmd.FindStringSubmatch(text); len(m) > 1 {
		if p, err := strconv.Atoi(strings.TrimSpace(m[1])); err == nil && p > 0 {
			res.CommandPort = p
		}
	}
	if m := reSADPMask.FindStringSubmatch(text); len(m) > 1 {
		res.Netmask = strings.TrimSpace(m[1])
	}
	if m := reSADPGateway.FindStringSubmatch(text); len(m) > 1 {
		res.Gateway = strings.TrimSpace(m[1])
	}

	return res
}

// SendSADPBroadcast 向 255.255.255.255:37020 和组播 239.255.255.250:37020 发送海康 SADP 广播探针
func SendSADPBroadcast(conn *net.UDPConn) {
	msg := BuildSADPProbeMessage()
	bcastAddr := &net.UDPAddr{IP: net.IPv4bcast, Port: SADPPort}
	mcastAddr, _ := net.ResolveUDPAddr("udp4", "239.255.255.250:37020")

	_, _ = conn.WriteToUDP(msg, bcastAddr)
	if mcastAddr != nil {
		_, _ = conn.WriteToUDP(msg, mcastAddr)
	}
}
