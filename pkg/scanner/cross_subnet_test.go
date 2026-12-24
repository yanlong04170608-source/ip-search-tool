package scanner

import (
	"camfinder/pkg/models"
	"encoding/binary"
	"net"
	"testing"
)

// TestCrossSubnetProtocolParsers 验证各大跨网段协议的 IP 与 MAC 解析能力
func TestCrossSubnetProtocolParsers(t *testing.T) {
	// 1. 测试大华 32 字节 DHIP 响应解析
	dhJSON := `{"method":"client.notifyDevInfo","params":{"deviceInfo":{"DeviceType":"IPC-HFW2433M","HttpPort":80,"IPv4Address":{"IPAddress":"192.168.16.11"},"mac":"bc:07:18:03:5f:62"}}}`
	dhHdr := make([]byte, 32)
	binary.LittleEndian.PutUint32(dhHdr[0:4], 0x20)
	copy(dhHdr[4:8], []byte("DHIP"))
	dhRes := ParseDahuaResponse(append(dhHdr, []byte(dhJSON)...), &net.UDPAddr{IP: net.ParseIP("192.168.16.11"), Port: 37810})
	if dhRes == nil || dhRes.IP != "192.168.16.11" || dhRes.MAC != "BC:07:18:03:5F:62" || dhRes.Name != "IPC-HFW2433M" {
		t.Fatalf("大华 DHIP 解析失败: %+v", dhRes)
	}

	// 2. 测试雄迈小端十六进制 HostIP (0x0B10A8C0 -> 192.168.16.11) 与 MAC 解析
	xmJSON := `{"NetWork.NetCommon":{"HostIP":"0x0B10A8C0","MAC":"00:12:16:ab:cd:ef","HostName":"XM-IPC-01","HttpPort":80,"TCPPort":34567}}`
	xmHdr := make([]byte, 20)
	xmRes := ParseXMResponse(append(xmHdr, []byte(xmJSON)...), &net.UDPAddr{IP: net.ParseIP("192.168.16.11"), Port: 34569})
	if xmRes == nil || xmRes.IP != "192.168.16.11" || xmRes.MAC != "00:12:16:AB:CD:EF" || xmRes.Name != "XM-IPC-01" {
		t.Fatalf("雄迈响应解析失败: %+v", xmRes)
	}

	// 3. 测试海康 SADP XML 解析
	sadpXML := `<?xml version="1.0" encoding="UTF-8"?><ProbeMatch><Uuid>1234</Uuid><IPv4Address>192.168.16.64</IPv4Address><MAC>c0-56-e3-11-22-33</MAC><DeviceType>DS-2CD2T46WD</DeviceType><HttpPort>8080</HttpPort><CommandPort>8000</CommandPort></ProbeMatch>`
	sadpRes := ParseSADPResponse([]byte(sadpXML), &net.UDPAddr{IP: net.ParseIP("192.168.16.64"), Port: 37020})
	if sadpRes == nil || sadpRes.IP != "192.168.16.64" || sadpRes.MAC != "C0:56:E3:11:22:33" || sadpRes.HttpPort != 8080 {
		t.Fatalf("海康 SADP 解析失败: %+v", sadpRes)
	}

	// 4. 测试 ONVIF ProbeMatches 从 XAddrs 还原 IP 与 EndpointReference UUID 提取 MAC (不误取随机 MessageID)
	onvifXML := `<env:Envelope><env:Header><wsa:MessageID>uuid:5d7f0a4f-47e5-4e7c-2635-000066634547</wsa:MessageID></env:Header><env:Body><d:ProbeMatches><d:ProbeMatch><wsa:EndpointReference><wsa:Address>urn:uuid:bc071803-5f62-8801-ae86-bc0718035f62</wsa:Address></wsa:EndpointReference><d:Types>dn:NetworkVideoTransmitter</d:Types><d:Scopes>onvif://www.onvif.org/hardware/HW20200610</d:Scopes><d:XAddrs>http://192.168.16.11:80/onvif/device_service</d:XAddrs></d:ProbeMatch></d:ProbeMatches></env:Body></env:Envelope>`
	onvifRes := ParseProbeMatches([]byte(onvifXML), &net.UDPAddr{IP: net.ParseIP("192.168.1.1"), Port: 3702})
	if onvifRes == nil || onvifRes.FromIP != "192.168.16.11" || onvifRes.MAC != "BC:07:18:03:5F:62" {
		t.Fatalf("ONVIF 解析失败: %+v", onvifRes)
	}

	// 4.1 验证纯随机 UUID v4 绝不伪造 MAC
	if fake := ExtractMACFromUUID("5d7f0a4f-47e5-4e7c-8635-aabbccddeeff"); fake != "" {
		t.Fatalf("UUID v4 不应被伪造为 MAC，却返回了: %s", fake)
	}
	// 4.2 验证组播 MAC (首字节奇数 01:xx) 绝不通过校验
	if mcast := ExtractMACFromUUID("01005e7ffffa"); mcast != "" {
		t.Fatalf("组播 MAC 不应通过校验: %s", mcast)
	}

	// 5. 测试 SSDP 从 IPv6 EUI-64 还原真实 MAC 地址
	ssdpResp := "HTTP/1.1 200 OK\r\nLOCATION: http://[fe80::9e47:82ff:fe34:c552]:1900/igd.xml\r\nSERVER: Linux UPnP/1.0\r\n\r\n"
	ssdpRes := ParseSSDPResponse([]byte(ssdpResp), &net.UDPAddr{IP: net.ParseIP("192.168.16.249"), Port: 1900})
	if ssdpRes == nil || ssdpRes.IP != "192.168.16.249" || ssdpRes.MAC != "9C:47:82:34:C5:52" {
		t.Fatalf("SSDP EUI-64 MAC 还原失败: %+v", ssdpRes)
	}
}

// TestCrossSubnetEngineAcceptance 模拟“电脑在 192.168.1.x，工具发现直连的 192.168.16.x 设备及 MAC”
func TestCrossSubnetEngineAcceptance(t *testing.T) {
	_, localNet, _ := net.ParseCIDR("192.168.1.0/24")
	targets, _ := ParseTargets("192.168.1.1-192.168.1.254")

	// 场景 A：开启跨网段自动发现 (EnableCrossSubnet = true)
	engOn := NewEngine(ScanConfig{
		Targets:           targets,
		EnableCrossSubnet: true,
	})
	engOn.localNets = []*net.IPNet{localNet}
	engOn.localIPMap = map[string]bool{"127.0.0.1": true, "192.168.1.100": true}

	// 模拟收到 192.168.16.11 的 ONVIF 二层回包
	engOn.mergeONVIFResult(&ONVIFProbeResult{
		FromIP: "192.168.16.11",
		MAC:    "BC:07:18:03:5F:62",
		Scopes: "onvif://www.onvif.org/hardware/HW20200610",
		XAddrs: "http://192.168.16.11:80/onvif/device_service",
		Types:  "dn:NetworkVideoTransmitter",
	})
	// 模拟收到本机 192.168.1.100 的回环包 (应被过滤)
	engOn.mergeONVIFResult(&ONVIFProbeResult{
		FromIP: "192.168.1.100",
		MAC:    "8C:EC:4B:CF:A2:7C",
	})

	devs := engOn.registry.GetAll()
	if len(devs) != 1 {
		t.Fatalf("预期发现 1 台跨网段设备，实际 %d 台: %+v", len(devs), devs)
	}
	if devs[0].IP != "192.168.16.11" || devs[0].MAC != "BC:07:18:03:5F:62" || !devs[0].IsCrossSubnet || devs[0].Subnet != "192.168.16.x" {
		t.Fatalf("跨网段设备信息不符合预期: %+v", devs[0])
	}

	// 场景 B：关闭跨网段自动发现 (EnableCrossSubnet = false)
	engOff := NewEngine(ScanConfig{
		Targets:           targets,
		EnableCrossSubnet: false,
	})
	engOff.localNets = []*net.IPNet{localNet}
	engOff.localIPMap = map[string]bool{"127.0.0.1": true, "192.168.1.100": true}
	engOff.mergeONVIFResult(&ONVIFProbeResult{
		FromIP: "192.168.16.11",
		MAC:    "BC:07:18:03:5F:62",
	})
	if len(engOff.registry.GetAll()) != 0 {
		t.Fatalf("关闭跨网段自动发现时不应收录 192.168.16.11")
	}
}

// TestL2RawFrameBuilders 验证二层 Raw ARP 与 Raw UDP (IPv4+UDP校验和) 帧构造正确性
func TestL2RawFrameBuilders(t *testing.T) {
	srcMAC, _ := net.ParseMAC("8c:ec:4b:cf:a2:7c")
	dstMAC, _ := net.ParseMAC("bc:07:18:00:22:94")
	srcIP := net.IPv4(192, 168, 1, 253)
	dstIP := net.IPv4(192, 168, 1, 10)

	// 1. 校验 60 字节 ARP Request 帧
	arpReq := buildARPRequestFrame(srcMAC, srcIP, dstIP)
	if len(arpReq) != 60 {
		t.Fatalf("ARP 帧长度错误: %d", len(arpReq))
	}
	if binary.BigEndian.Uint16(arpReq[12:14]) != 0x0806 || binary.BigEndian.Uint16(arpReq[20:22]) != 0x0001 {
		t.Fatalf("ARP 帧 EtherType 或 Opcode 错误")
	}
	if !net.IP(arpReq[28:32]).Equal(srcIP.To4()) || !net.IP(arpReq[38:42]).Equal(dstIP.To4()) {
		t.Fatalf("ARP 帧源/目标 IP 编码错误")
	}

	// 2. 校验 Raw UDP (ONVIF) 帧 IPv4 校验和应归零验证通过
	payload := []byte("HELLO_ONVIF")
	udpFrame := buildRawUDPFrame(srcMAC, dstMAC, srcIP, dstIP, 37021, 3702, payload)
	if binary.BigEndian.Uint16(udpFrame[12:14]) != 0x0800 {
		t.Fatalf("IPv4 EtherType 错误")
	}
	if checksum16(udpFrame[14:34]) != 0 {
		t.Fatalf("IPv4 头部校验和验证未归零: 0x%04x", checksum16(udpFrame[14:34]))
	}
	udpLen := int(binary.BigEndian.Uint16(udpFrame[38:40]))
	if udpLen != 8+len(payload) {
		t.Fatalf("UDP 长度字段错误: %d", udpLen)
	}
	if udpChecksum(srcIP.To4(), dstIP.To4(), udpFrame[34:34+udpLen]) != 0xFFFF &&
		checksum16WithPseudo(srcIP.To4(), dstIP.To4(), udpFrame[34:34+udpLen]) != 0 {
		t.Fatalf("UDP 校验和验证未通过")
	}
}

// TestMACTrustOverride 验证高置信度硬件 MAC 能够纠正低置信度 MAC 并自动刷新 OUI 厂商，且低置信度绝不覆写高置信度
func TestMACTrustOverride(t *testing.T) {
	targets, _ := ParseTargets("192.168.16.1-192.168.16.254")
	eng := NewEngine(ScanConfig{Targets: targets, EnableCrossSubnet: true})

	// 先由 ONVIF 弱置信度 (trust=1) 写入一个误识别 MAC (触发 OUI 写成 Dell)
	eng.registry.Update("192.168.16.10", func(dev *models.Device) {
		eng.applyMAC(dev, "8C:EC:4B:CF:A2:7C", 1)
	})
	d1 := eng.registry.GetIfExists("192.168.16.10")
	if d1.MAC != "8C:EC:4B:CF:A2:7C" || d1.Manufacturer != "Dell Inc." {
		t.Fatalf("前置状态异常: %+v", d1)
	}

	// 再由 L2 ARP 权威硬件 MAC (trust=3) 纠正为真实摄像头 MAC (BC:07:18:00:22:94)
	eng.registry.Update("192.168.16.10", func(dev *models.Device) {
		eng.applyMAC(dev, "BC:07:18:00:22:94", 3)
	})
	d2 := eng.registry.GetIfExists("192.168.16.10")
	if d2.MAC != "BC:07:18:00:22:94" || d2.Manufacturer != "未知" {
		t.Fatalf("硬件 MAC 未能正确覆盖并重置错配厂商: %+v", d2)
	}

	// 随后即便再次收到低置信度 (trust=1) 的 MAC，也绝不能覆写硬件 MAC
	eng.registry.Update("192.168.16.10", func(dev *models.Device) {
		eng.applyMAC(dev, "8C:EC:4B:CF:A2:7C", 1)
	})
	d3 := eng.registry.GetIfExists("192.168.16.10")
	if d3.MAC != "BC:07:18:00:22:94" {
		t.Fatalf("低置信度 MAC 越权覆盖了硬件 MAC: %+v", d3)
	}
}

func checksum16WithPseudo(srcIP, dstIP net.IP, udpSeg []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += uint32(17)
	sum += uint32(len(udpSeg))
	for i := 0; i+1 < len(udpSeg); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udpSeg[i : i+2]))
	}
	if len(udpSeg)%2 == 1 {
		sum += uint32(udpSeg[len(udpSeg)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}
