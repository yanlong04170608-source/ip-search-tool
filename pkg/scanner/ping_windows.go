//go:build windows

package scanner

import (
	"encoding/binary"
	"net"
	"syscall"
	"time"
	"unsafe"
)

var (
	procIcmpCreateFile  = modiphlpapi.NewProc("IcmpCreateFile")
	procIcmpSendEcho    = modiphlpapi.NewProc("IcmpSendEcho")
	procIcmpSendEcho2Ex = modiphlpapi.NewProc("IcmpSendEcho2Ex")
	procIcmpCloseHandle = modiphlpapi.NewProc("IcmpCloseHandle")
)

type icmpEchoReply struct {
	Address       uint32
	Status        uint32
	RoundTripTime uint32
	DataSize      uint16
	Reserved      uint16
	Data          uintptr
	Options       [8]byte
}

// PingWindows 使用 Windows 原生 IcmpSendEcho2Ex (绑定物理网卡源 IP) 进行三层 ICMP Ping
// 彻底规避代理客户端（Clash / Meta TUN 虚拟网卡）的默认路由劫持
func PingWindows(ipStr string, timeout time.Duration) (bool, int64) {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return false, 0
	}

	handle, _, _ := procIcmpCreateFile.Call()
	if handle == 0 || handle == uintptr(syscall.InvalidHandle) {
		return false, 0
	}
	defer procIcmpCloseHandle.Call(handle)

	destIP := binary.LittleEndian.Uint32(ip)
	sendData := []byte("CamFinderPingCheck")
	replySize := unsafe.Sizeof(icmpEchoReply{}) + uintptr(len(sendData)) + 16
	replyBuf := make([]byte, replySize)

	timeoutMs := uint32(timeout.Milliseconds())
	if timeoutMs == 0 {
		timeoutMs = 500
	}

	var ret uintptr
	physIPs := GetPhysicalIPs()
	if len(physIPs) > 0 && procIcmpSendEcho2Ex.Find() == nil {
		srcIP := binary.LittleEndian.Uint32(physIPs[0].To4())
		ret, _, _ = procIcmpSendEcho2Ex.Call(
			handle,
			0,
			0,
			0,
			uintptr(srcIP),
			uintptr(destIP),
			uintptr(unsafe.Pointer(&sendData[0])),
			uintptr(len(sendData)),
			0,
			uintptr(unsafe.Pointer(&replyBuf[0])),
			replySize,
			uintptr(timeoutMs),
		)
	} else {
		ret, _, _ = procIcmpSendEcho.Call(
			handle,
			uintptr(destIP),
			uintptr(unsafe.Pointer(&sendData[0])),
			uintptr(len(sendData)),
			0,
			uintptr(unsafe.Pointer(&replyBuf[0])),
			replySize,
			uintptr(timeoutMs),
		)
	}

	if ret > 0 {
		reply := (*icmpEchoReply)(unsafe.Pointer(&replyBuf[0]))
		if reply.Status == 0 { // IP_SUCCESS
			return true, int64(reply.RoundTripTime)
		}
	}

	return false, 0
}
