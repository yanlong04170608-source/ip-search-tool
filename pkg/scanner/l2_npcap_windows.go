//go:build windows

package scanner

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// ==================== Npcap (wpcap.dll) 零 CGO 动态加载封装 ====================

var (
	npcapMu         sync.Mutex
	npcapLoaded     bool
	npcapVersionStr string
	npcapErrMsg     string

	wpcapDLL            *syscall.DLL
	procPcapFindAllDevs *syscall.Proc
	procPcapFreeAllDevs *syscall.Proc
	procPcapOpenLive    *syscall.Proc
	procPcapClose       *syscall.Proc
	procPcapNextEx      *syscall.Proc
	procPcapSendPacket  *syscall.Proc
	procPcapLibVersion  *syscall.Proc
)

// Windows x64 下 pcap.h 结构体严格内存布局
type pcapIf struct {
	Next        *pcapIf
	Name        *byte
	Description *byte
	Addresses   *pcapAddr
	Flags       uint32
	_           uint32
}

type pcapAddr struct {
	Next      *pcapAddr
	Addr      *rawSockaddrIn
	Netmask   *rawSockaddrIn
	Broadaddr *rawSockaddrIn
	Dstaddr   *rawSockaddrIn
}

type rawSockaddrIn struct {
	Family uint16
	Port   uint16
	Addr   [4]byte
	Zero   [8]byte
}

// Windows LLP64 模型中 struct timeval 的 tv_sec / tv_usec 均为 32 位 int32
type pcapPktHdr struct {
	TsSec  int32
	TsUsec int32
	CapLen uint32
	Len    uint32
}

// initNpcap 支持热检测：尚未加载时每次检测都会尝试从 System32\Npcap 或系统 PATH 动态加载 wpcap.dll
// 用户在程序运行期间一键安装完 Npcap 后无需重启软件即可立即激活二层跨网段能力
func initNpcap() {
	npcapMu.Lock()
	defer npcapMu.Unlock()

	if npcapLoaded {
		return
	}

	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	npcapDir := filepath.Join(sysRoot, "System32", "Npcap")
	npcapWpcap := filepath.Join(npcapDir, "wpcap.dll")

	// 将 System32\Npcap 加入 DLL 搜索路径，确保依赖的 Packet.dll 可一并加载
	if _, err := os.Stat(npcapWpcap); err == nil {
		kernel32 := syscall.NewLazyDLL("kernel32.dll")
		setDllDir := kernel32.NewProc("SetDllDirectoryW")
		if dirPtr, err := syscall.UTF16PtrFromString(npcapDir); err == nil {
			_, _, _ = setDllDir.Call(uintptr(unsafe.Pointer(dirPtr)))
		}
		if dll, err := syscall.LoadDLL(npcapWpcap); err == nil {
			wpcapDLL = dll
		}
	}

	// 回退尝试系统默认路径的 wpcap.dll (WinPcap 兼容模式)
	if wpcapDLL == nil {
		if dll, err := syscall.LoadDLL("wpcap.dll"); err == nil {
			wpcapDLL = dll
		}
	}

	if wpcapDLL == nil {
		npcapErrMsg = "未检测到 Npcap 驱动"
		return
	}

	var err error
	if procPcapFindAllDevs, err = wpcapDLL.FindProc("pcap_findalldevs"); err != nil {
		npcapErrMsg = "wpcap.dll 缺少 pcap_findalldevs"
		return
	}
	if procPcapFreeAllDevs, err = wpcapDLL.FindProc("pcap_freealldevs"); err != nil {
		npcapErrMsg = "wpcap.dll 缺少 pcap_freealldevs"
		return
	}
	if procPcapOpenLive, err = wpcapDLL.FindProc("pcap_open_live"); err != nil {
		npcapErrMsg = "wpcap.dll 缺少 pcap_open_live"
		return
	}
	if procPcapClose, err = wpcapDLL.FindProc("pcap_close"); err != nil {
		npcapErrMsg = "wpcap.dll 缺少 pcap_close"
		return
	}
	if procPcapNextEx, err = wpcapDLL.FindProc("pcap_next_ex"); err != nil {
		npcapErrMsg = "wpcap.dll 缺少 pcap_next_ex"
		return
	}
	if procPcapSendPacket, err = wpcapDLL.FindProc("pcap_sendpacket"); err != nil {
		npcapErrMsg = "wpcap.dll 缺少 pcap_sendpacket"
		return
	}
	procPcapLibVersion, _ = wpcapDLL.FindProc("pcap_lib_version")

	if procPcapLibVersion != nil {
		ptr, _, _ := procPcapLibVersion.Call()
		if ptr != 0 {
			npcapVersionStr = cStringFromUintptr(ptr)
		}
	}
	if npcapVersionStr == "" {
		npcapVersionStr = "Npcap Ready"
	}
	npcapErrMsg = ""
	npcapLoaded = true
}

// IsNpcapAvailable 返回本机是否已安装并成功加载 Npcap 二层原始帧驱动
func IsNpcapAvailable() (bool, string) {
	initNpcap()
	if npcapLoaded {
		return true, npcapVersionStr
	}
	return false, npcapErrMsg
}

func cStringToGo(p *byte) string {
	if p == nil {
		return ""
	}
	var buf []byte
	for i := 0; i < 512; i++ {
		b := *(*byte)(unsafe.Add(unsafe.Pointer(p), i))
		if b == 0 {
			break
		}
		buf = append(buf, b)
	}
	return string(buf)
}

//go:nocheckptr
func cStringFromUintptr(addr uintptr) string {
	if addr == 0 {
		return ""
	}
	// 通过非指针整型经由 C 堆地址安全读取只读静态版本字符串
	var p *byte
	*(*uintptr)(unsafe.Pointer(&p)) = addr
	return cStringToGo(p)
}

// physicalPcapAdapter 匹配到的物理网卡 Npcap 句柄信息
type physicalPcapAdapter struct {
	DeviceName string
	LocalIP    net.IP
	MAC        net.HardwareAddr
}

// findPhysicalPcapAdapters 将本机真实物理网卡 IP 与 Npcap 设备名及硬件 MAC 精确关联
func findPhysicalPcapAdapters() []physicalPcapAdapter {
	initNpcap()
	if !npcapLoaded {
		return nil
	}

	// 建立 物理网卡 IPv4 -> HardwareAddr 映射
	ipToMAC := make(map[string]net.HardwareAddr)
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || len(iface.HardwareAddr) != 6 {
			continue
		}
		lname := strings.ToLower(iface.Name)
		if strings.Contains(lname, "meta") || strings.Contains(lname, "clash") ||
			strings.Contains(lname, "wintun") || strings.Contains(lname, "tap") ||
			strings.Contains(lname, "tun") || strings.Contains(lname, "tailscale") ||
			strings.Contains(lname, "zerotier") || strings.Contains(lname, "vmware") ||
			strings.Contains(lname, "virtualbox") || strings.Contains(lname, "vethernet") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || (ip4[0] == 169 && ip4[1] == 254) || (ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19)) {
				continue
			}
			ipToMAC[ip4.String()] = iface.HardwareAddr
		}
	}
	if len(ipToMAC) == 0 {
		return nil
	}

	var alldevs *pcapIf
	errbuf := make([]byte, 256)
	ret, _, _ := procPcapFindAllDevs.Call(
		uintptr(unsafe.Pointer(&alldevs)),
		uintptr(unsafe.Pointer(&errbuf[0])),
	)
	if int32(ret) != 0 || alldevs == nil {
		return nil
	}
	defer procPcapFreeAllDevs.Call(uintptr(unsafe.Pointer(alldevs)))

	var adapters []physicalPcapAdapter
	seenDev := make(map[string]bool)

	for dev := alldevs; dev != nil; dev = dev.Next {
		devName := cStringToGo(dev.Name)

		for pa := dev.Addresses; pa != nil; pa = pa.Next {
			if pa.Addr != nil {
				sa := pa.Addr
				if sa.Family == 2 { // AF_INET
					ip := net.IPv4(sa.Addr[0], sa.Addr[1], sa.Addr[2], sa.Addr[3]).To4()
					if mac, ok := ipToMAC[ip.String()]; ok && !seenDev[devName] {
						seenDev[devName] = true
						adapters = append(adapters, physicalPcapAdapter{
							DeviceName: devName,
							LocalIP:    ip,
							MAC:        mac,
						})
					}
				}
			}
		}
	}

	return adapters
}

// L2DiscoveredEvent 二层原始帧捕获到的跨网段设备事件
type L2DiscoveredEvent struct {
	IP              string
	MAC             string
	ONVIF           *ONVIFProbeResult
	DiscoverySource string
}

// RunL2CrossSubnetScan 使用 Npcap 在物理以太网二层直接执行 Raw ARP + Raw ONVIF 跨网段穿透扫描
// 全程零修改 Windows 网卡 IP、子网掩码与路由表，即可捕获同一物理链路/交换机内任意其他网段设备的真实 IP、MAC 与 ONVIF 信息
func RunL2CrossSubnetScan(ctx context.Context, targetIPs []string, onFound func(L2DiscoveredEvent)) bool {
	adapters := findPhysicalPcapAdapters()
	if len(adapters) == 0 {
		return false
	}

	// 去重并按 C 段整理需要二层探测的目标 IP
	validTargets := make([]net.IP, 0, len(targetIPs))
	seenIP := make(map[string]bool, len(targetIPs))
	for _, s := range targetIPs {
		ip4 := net.ParseIP(s).To4()
		if ip4 == nil || seenIP[ip4.String()] {
			continue
		}
		seenIP[ip4.String()] = true
		validTargets = append(validTargets, ip4)
	}
	if len(validTargets) == 0 {
		return true
	}

	var wg sync.WaitGroup
	for _, adapter := range adapters {
		wg.Add(1)
		go func(ad physicalPcapAdapter) {
			defer wg.Done()
			scanAdapterL2(ctx, ad, validTargets, onFound)
		}(adapter)
	}

	wg.Wait()
	return true
}

func scanAdapterL2(ctx context.Context, ad physicalPcapAdapter, targets []net.IP, onFound func(L2DiscoveredEvent)) {
	devNameBytes := append([]byte(ad.DeviceName), 0)
	errbuf := make([]byte, 256)

	// 打开物理网卡混杂模式，读取超时 40ms
	handle, _, _ := procPcapOpenLive.Call(
		uintptr(unsafe.Pointer(&devNameBytes[0])),
		uintptr(65536),
		uintptr(1),
		uintptr(40),
		uintptr(unsafe.Pointer(&errbuf[0])),
	)
	if handle == 0 {
		return
	}
	defer procPcapClose.Call(handle)

	var sendMu sync.Mutex
	sendFrame := func(frame []byte) {
		if len(frame) == 0 {
			return
		}
		sendMu.Lock()
		_, _, _ = procPcapSendPacket.Call(
			handle,
			uintptr(unsafe.Pointer(&frame[0])),
			uintptr(len(frame)),
		)
		sendMu.Unlock()
	}

	// 记录我们用于二层跨网段探测的临时源 IP 集合（用于自动响应设备发来的反向 ARP 询问，打通 Raw ONVIF 单播回包）
	probeSrcIPs := make(map[string]bool)
	for _, t := range targets {
		probeSrcIPs[pickProbeSourceIP(t).String()] = true
	}

	var onvifSentMu sync.Mutex
	onvifSent := make(map[string]bool)
	onvifProbeXML := BuildProbeMessage()
	onvifVTXML := BuildVideoTransmitterProbeMessage()

	// 子上下文控制监听协程退出
	listenCtx, stopListen := context.WithCancel(ctx)
	var listenWg sync.WaitGroup
	listenWg.Add(1)

	go func() {
		defer listenWg.Done()
		var hdr *pcapPktHdr
		var dataPtr *byte

		for {
			select {
			case <-listenCtx.Done():
				return
			default:
			}

			res, _, _ := procPcapNextEx.Call(
				handle,
				uintptr(unsafe.Pointer(&hdr)),
				uintptr(unsafe.Pointer(&dataPtr)),
			)
			r := int32(res)
			if r == 0 {
				continue // 超时继续检查 ctx
			}
			if r < 0 {
				return
			}
			if hdr == nil || dataPtr == nil {
				continue
			}

			if hdr.CapLen < 42 || hdr.CapLen > 65535 {
				continue
			}

			// 安全拷贝数据包到 Go 切片
			pkt := make([]byte, hdr.CapLen)
			srcSlice := unsafe.Slice(dataPtr, hdr.CapLen)
			copy(pkt, srcSlice)

			// 忽略本机自己发出去的以太网帧
			if bytes.Equal(pkt[6:12], ad.MAC) {
				continue
			}

			etherType := binary.BigEndian.Uint16(pkt[12:14])

			// ==================== 分支 1：ARP 帧 (0x0806) ====================
			if etherType == 0x0806 && len(pkt) >= 42 {
				op := binary.BigEndian.Uint16(pkt[20:22])
				senderMAC := net.HardwareAddr(pkt[22:28])
				senderIP := net.IPv4(pkt[28], pkt[29], pkt[30], pkt[31]).To4()
				targetIP := net.IPv4(pkt[38], pkt[39], pkt[40], pkt[41]).To4()

				// A. 若远端设备正在 ARP 询问我们的临时探测源 IP，立即在二层回一帧 ARP Reply，使其 ONVIF 回包直达本机网卡！
				if op == 1 && probeSrcIPs[targetIP.String()] && !isAllZeroOrFF(senderMAC) && isValidIPv4Str(senderIP.String()) {
					replyFrame := buildARPReplyFrame(ad.MAC, senderMAC, targetIP, senderIP)
					sendFrame(replyFrame)
				}

				// B. 无论是 ARP Reply (op==2) 还是同链路设备主动发出的 ARP Request (op==1)，只要是合法单播硬件 MAC 即上报
				if (op == 1 || op == 2) && !isAllZeroOrFF(senderMAC) && (senderMAC[0]&0x01) == 0 && isValidIPv4Str(senderIP.String()) {
					ipStr := senderIP.String()
					macStr := strings.ToUpper(senderMAC.String())
					srcTag := "L2 ARP 穿透"
					if op == 1 {
						srcTag = "L2 被动嗅探"
					}
					if onFound != nil {
						onFound(L2DiscoveredEvent{
							IP:              ipStr,
							MAC:             macStr,
							DiscoverySource: srcTag,
						})
					}

					// 收到跨网段设备真实 MAC 后，立即向其单播发送 Raw ONVIF 探测帧以获取摄像头型号与端点！
					onvifSentMu.Lock()
					alreadySent := onvifSent[ipStr]
					if !alreadySent {
						onvifSent[ipStr] = true
					}
					onvifSentMu.Unlock()

					if !alreadySent {
						probeSrc := pickProbeSourceIP(senderIP)
						dstMACCopy := make(net.HardwareAddr, 6)
						copy(dstMACCopy, senderMAC)
						go func(dIP net.IP, dMAC net.HardwareAddr, sIP net.IP) {
							// 先单播一次 ARP Reply，确保跨网段设备 ARP 表立即记住临时探测 IP -> 本机 MAC
							sendFrame(buildARPReplyFrame(ad.MAC, dMAC, sIP, dIP))
							time.Sleep(10 * time.Millisecond)
							f1 := buildRawUDPFrame(ad.MAC, dMAC, sIP, dIP, 37021, 3702, onvifProbeXML)
							f2 := buildRawUDPFrame(ad.MAC, dMAC, sIP, dIP, 37022, 3702, onvifVTXML)
							// 同时向 239.255.255.250:3702 组播发一帧以兼容仅监听组播地址的 ONVIF 摄像头
							mcastMAC := net.HardwareAddr{0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa}
							f3 := buildRawUDPFrame(ad.MAC, mcastMAC, sIP, net.IPv4(239, 255, 255, 250), 37021, 3702, onvifProbeXML)
							sendFrame(f1)
							sendFrame(f3)
							time.Sleep(25 * time.Millisecond)
							sendFrame(f2)
						}(senderIP, dstMACCopy, probeSrc)
					}
				}
				continue
			}

			// ==================== 分支 2：IPv4 UDP 帧 (捕获 Raw ONVIF 回包) ====================
			if etherType == 0x0800 && len(pkt) >= 42 {
				ihl := int(pkt[14]&0x0F) * 4
				if ihl < 20 || 14+ihl+8 > len(pkt) {
					continue
				}
				proto := pkt[14+9]
				if proto != 17 { // 仅处理 UDP
					continue
				}
				udpOffset := 14 + ihl
				srcPort := binary.BigEndian.Uint16(pkt[udpOffset : udpOffset+2])
				dstPort := binary.BigEndian.Uint16(pkt[udpOffset+2 : udpOffset+4])
				udpLen := int(binary.BigEndian.Uint16(pkt[udpOffset+4 : udpOffset+6]))
				if udpLen < 8 || udpOffset+udpLen > len(pkt) {
					continue
				}

				if srcPort == 3702 || dstPort == 37021 || dstPort == 37022 || dstPort == 3702 {
					srcIP := net.IPv4(pkt[14+12], pkt[14+13], pkt[14+14], pkt[14+15]).To4()
					srcMAC := net.HardwareAddr(pkt[6:12])
					payload := pkt[udpOffset+8 : udpOffset+udpLen]
					if res := ParseProbeMatches(payload, &net.UDPAddr{IP: srcIP, Port: int(srcPort)}); res != nil {
						if res.MAC == "" && !isAllZeroOrFF(srcMAC) {
							res.MAC = strings.ToUpper(srcMAC.String())
						}
						if onFound != nil {
							onFound(L2DiscoveredEvent{
								IP:              res.FromIP,
								MAC:             res.MAC,
								ONVIF:           res,
								DiscoverySource: "L2 ONVIF 穿透",
							})
						}
					}
				}
			}
		}
	}()

	// 给监听协程 30ms 启动缓冲
	time.Sleep(30 * time.Millisecond)

	// 发送 2 轮二层 Raw ARP 广播帧，平滑节流避免交换机丢包
	for round := 0; round < 2; round++ {
		for _, targetIP := range targets {
			select {
			case <-ctx.Done():
				stopListen()
				listenWg.Wait()
				return
			default:
			}
			srcIP := pickProbeSourceIP(targetIP)
			frame := buildARPRequestFrame(ad.MAC, srcIP, targetIP)
			sendFrame(frame)
			time.Sleep(1500 * time.Microsecond)
		}
		if round == 0 {
			select {
			case <-ctx.Done():
				stopListen()
				listenWg.Wait()
				return
			case <-time.After(180 * time.Millisecond):
			}
		}
	}

	// 等待 Raw ARP 与 Raw ONVIF 回包收集完成
	select {
	case <-ctx.Done():
	case <-time.After(750 * time.Millisecond):
	}

	stopListen()
	listenWg.Wait()
}

// pickProbeSourceIP 为目标 IP 选择同 C 段的临时二层 ARP 源 IP（不修改本机网卡配置）
func pickProbeSourceIP(targetIP net.IP) net.IP {
	ip4 := targetIP.To4()
	if ip4 == nil {
		return net.IPv4(192, 168, 1, 253)
	}
	host := byte(253)
	if ip4[3] == 253 {
		host = 252
	}
	return net.IPv4(ip4[0], ip4[1], ip4[2], host)
}

// buildARPRequestFrame 构造 60 字节标准以太网 ARP Request 广播帧
func buildARPRequestFrame(srcMAC net.HardwareAddr, srcIP, dstIP net.IP) []byte {
	frame := make([]byte, 60)
	// Ethernet Header (14 bytes)
	copy(frame[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) // Broadcast
	copy(frame[6:12], srcMAC[:6])
	binary.BigEndian.PutUint16(frame[12:14], 0x0806) // ARP

	// ARP Payload (28 bytes)
	binary.BigEndian.PutUint16(frame[14:16], 0x0001) // Ethernet
	binary.BigEndian.PutUint16(frame[16:18], 0x0800) // IPv4
	frame[18] = 6                                    // Hardware size
	frame[19] = 4                                    // Protocol size
	binary.BigEndian.PutUint16(frame[20:22], 0x0001) // Opcode: Request
	copy(frame[22:28], srcMAC[:6])
	copy(frame[28:32], srcIP.To4())
	// Target MAC 全 0 (32..38)
	copy(frame[38:42], dstIP.To4())
	return frame
}

// buildARPReplyFrame 构造 60 字节单播 ARP Reply 帧
func buildARPReplyFrame(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP) []byte {
	frame := make([]byte, 60)
	copy(frame[0:6], dstMAC[:6])
	copy(frame[6:12], srcMAC[:6])
	binary.BigEndian.PutUint16(frame[12:14], 0x0806)

	binary.BigEndian.PutUint16(frame[14:16], 0x0001)
	binary.BigEndian.PutUint16(frame[16:18], 0x0800)
	frame[18] = 6
	frame[19] = 4
	binary.BigEndian.PutUint16(frame[20:22], 0x0002) // Opcode: Reply
	copy(frame[22:28], srcMAC[:6])
	copy(frame[28:32], srcIP.To4())
	copy(frame[32:38], dstMAC[:6])
	copy(frame[38:42], dstIP.To4())
	return frame
}

// buildRawUDPFrame 构造完整以太网 + IPv4 + UDP 原始帧 (含精确 IPv4 与 UDP 校验和)
func buildRawUDPFrame(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	sIP := srcIP.To4()
	dIP := dstIP.To4()
	udpLen := 8 + len(payload)
	ipTotalLen := 20 + udpLen
	frameLen := 14 + ipTotalLen
	if frameLen < 60 {
		frameLen = 60
	}

	frame := make([]byte, frameLen)
	// Ethernet Header
	copy(frame[0:6], dstMAC[:6])
	copy(frame[6:12], srcMAC[:6])
	binary.BigEndian.PutUint16(frame[12:14], 0x0800) // IPv4

	// IPv4 Header (20 bytes)
	ipOff := 14
	frame[ipOff+0] = 0x45 // Version 4, IHL 5
	frame[ipOff+1] = 0x00
	binary.BigEndian.PutUint16(frame[ipOff+2:ipOff+4], uint16(ipTotalLen))
	binary.BigEndian.PutUint16(frame[ipOff+4:ipOff+6], 0x4321) // Identification
	binary.BigEndian.PutUint16(frame[ipOff+6:ipOff+8], 0x4000) // Don't Fragment
	frame[ipOff+8] = 64                                        // TTL
	frame[ipOff+9] = 17                                        // Protocol: UDP
	copy(frame[ipOff+12:ipOff+16], sIP)
	copy(frame[ipOff+16:ipOff+20], dIP)
	ipCsum := checksum16(frame[ipOff : ipOff+20])
	binary.BigEndian.PutUint16(frame[ipOff+10:ipOff+12], ipCsum)

	// UDP Header (8 bytes) + Payload
	udpOff := ipOff + 20
	binary.BigEndian.PutUint16(frame[udpOff+0:udpOff+2], srcPort)
	binary.BigEndian.PutUint16(frame[udpOff+2:udpOff+4], dstPort)
	binary.BigEndian.PutUint16(frame[udpOff+4:udpOff+6], uint16(udpLen))
	copy(frame[udpOff+8:udpOff+8+len(payload)], payload)

	// UDP Checksum (带 IPv4 伪首部)
	udpCsum := udpChecksum(sIP, dIP, frame[udpOff:udpOff+udpLen])
	binary.BigEndian.PutUint16(frame[udpOff+6:udpOff+8], udpCsum)

	return frame
}

func checksum16(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func udpChecksum(srcIP, dstIP net.IP, udpSegment []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += uint32(17) // UDP protocol
	sum += uint32(len(udpSegment))

	for i := 0; i+1 < len(udpSegment); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udpSegment[i : i+2]))
	}
	if len(udpSegment)%2 == 1 {
		sum += uint32(udpSegment[len(udpSegment)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	res := ^uint16(sum)
	if res == 0 {
		return 0xFFFF
	}
	return res
}

// FormatL2StatusDesc 返回面向前端展示的二层引擎状态
func FormatL2StatusDesc() (bool, string) {
	ok, ver := IsNpcapAvailable()
	if ok {
		return true, fmt.Sprintf("L2原始帧已就绪 (%s)", ver)
	}
	return false, "未安装 Npcap（仅应用层跨网段）"
}
