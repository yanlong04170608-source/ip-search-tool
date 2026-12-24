//go:build windows

package scanner

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

const (
	soReuseAddr    = 0x04
	soBroadcast    = 0x20
	ipMulticastIF  = 9
	ipMulticastTTL = 10
	ipMulticastLP  = 11
)

var (
	procGetIpNetTable = modiphlpapi.NewProc("GetIpNetTable")
)

// ListenPhysicalUDPSender 创建绑定到指定物理网卡的 UDP 发送/单播接收套接字
// 强制设置 IP_MULTICAST_IF 与 SO_BROADCAST，彻底绕过 Clash/Meta TUN 虚拟网卡的组播与广播劫持
func ListenPhysicalUDPSender(localIP net.IP) (*net.UDPConn, error) {
	ip4 := localIP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("无效的 IPv4 地址: %v", localIP)
	}

	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				h := syscall.Handle(fd)
				_ = syscall.SetsockoptInt(h, syscall.SOL_SOCKET, soReuseAddr, 1)
				_ = syscall.SetsockoptInt(h, syscall.SOL_SOCKET, soBroadcast, 1)

				var addr4 [4]byte
				copy(addr4[:], ip4)
				_ = syscall.SetsockoptInet4Addr(h, syscall.IPPROTO_IP, ipMulticastIF, addr4)
				_ = syscall.SetsockoptInt(h, syscall.IPPROTO_IP, ipMulticastTTL, 4)
				_ = syscall.SetsockoptInt(h, syscall.IPPROTO_IP, ipMulticastLP, 0)
			})
			if err != nil {
				return err
			}
			return sockErr
		},
	}

	pc, err := lc.ListenPacket(context.Background(), "udp4", fmt.Sprintf("%s:0", ip4.String()))
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// ListenMulticastBroadcastPort 创建支持端口复用的固定 UDP 广播/组播监听套接字
// 通过将所有物理网卡显式加入组播组，捕获跨网段设备的组播回包（如 SADP 37020、ONVIF 3702、大华 37810、雄迈 34569、SSDP 1900、mDNS 5353）
func ListenMulticastBroadcastPort(port int, physIPs []net.IP, mcastGroups []string) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				h := syscall.Handle(fd)
				_ = syscall.SetsockoptInt(h, syscall.SOL_SOCKET, soReuseAddr, 1)
				_ = syscall.SetsockoptInt(h, syscall.SOL_SOCKET, soBroadcast, 1)
			})
		},
	}

	pc, err := lc.ListenPacket(context.Background(), "udp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return nil, err
	}
	conn := pc.(*net.UDPConn)

	// 将每个物理网卡显式加入目标组播组
	if len(mcastGroups) > 0 && len(physIPs) > 0 {
		rawConn, err := conn.SyscallConn()
		if err == nil {
			_ = rawConn.Control(func(fd uintptr) {
				h := syscall.Handle(fd)
				for _, grpStr := range mcastGroups {
					grpIP := net.ParseIP(grpStr).To4()
					if grpIP == nil {
						continue
					}
					for _, localIP := range physIPs {
						ip4 := localIP.To4()
						if ip4 == nil {
							continue
						}
						mreq := &syscall.IPMreq{}
						copy(mreq.Multiaddr[:], grpIP)
						copy(mreq.Interface[:], ip4)
						_ = syscall.SetsockoptIPMreq(h, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, mreq)
					}
				}
			})
		}
	}

	return conn, nil
}

// mibIpNetRow 对应 Windows MIB_IPNETROW 结构
type mibIpNetRow struct {
	Index       uint32
	PhysAddrLen uint32
	PhysAddr    [8]byte
	Addr        uint32
	Type        uint32 // 3=Dynamic, 4=Static
}

// GetSystemARPTable 通过 Windows 原生 GetIpNetTable 读取当前系统 ARP 邻居表 (IP -> MAC)
func GetSystemARPTable() map[string]string {
	result := make(map[string]string)

	var size uint32
	// 首次调用获取所需缓冲区大小
	_, _, _ = procGetIpNetTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if size == 0 {
		return result
	}

	buf := make([]byte, size+256)
	size = uint32(len(buf))
	ret, _, _ := procGetIpNetTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
	)
	if ret != 0 {
		return result
	}

	numEntries := binary.LittleEndian.Uint32(buf[0:4])
	rowSize := int(unsafe.Sizeof(mibIpNetRow{}))
	offset := 4

	for i := uint32(0); i < numEntries; i++ {
		if offset+rowSize > len(buf) {
			break
		}
		row := (*mibIpNetRow)(unsafe.Pointer(&buf[offset]))
		offset += rowSize

		// 仅取动态(3)与静态(4)且 MAC 长度为 6 字节的条目
		if (row.Type != 3 && row.Type != 4) || row.PhysAddrLen != 6 {
			continue
		}

		macBytes := row.PhysAddr[:6]
		// 过滤全 0、广播 (FF:FF:FF:FF:FF:FF) 与组播 MAC (首字节最低位为 1)
		if isAllZeroOrFF(macBytes) || (macBytes[0]&0x01) != 0 {
			continue
		}

		var ipBytes [4]byte
		binary.LittleEndian.PutUint32(ipBytes[:], row.Addr)
		ip := net.IPv4(ipBytes[0], ipBytes[1], ipBytes[2], ipBytes[3]).To4()
		if ip == nil {
			continue
		}

		// 过滤虚拟网卡、回环、组播与广播 IP
		if ip[0] == 127 || ip[0] >= 224 || (ip[0] == 169 && ip[1] == 254) || (ip[0] == 198 && (ip[1] == 18 || ip[1] == 19)) || ip[3] == 255 {
			continue
		}

		macStr := fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X",
			macBytes[0], macBytes[1], macBytes[2], macBytes[3], macBytes[4], macBytes[5])
		result[ip.String()] = macStr
	}

	return result
}
