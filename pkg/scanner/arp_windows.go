//go:build windows

package scanner

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

var (
	modiphlpapi = syscall.NewLazyDLL("iphlpapi.dll")
	procSendARP = modiphlpapi.NewProc("SendARP")
)

// SendARP 获取指定目标 IPv4 地址的 MAC 地址 (适用于同网段)
func SendARP(ipStr string) (string, error) {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return "", fmt.Errorf("无效的 IPv4 地址: %s", ipStr)
	}

	destIP := binary.LittleEndian.Uint32(ip)
	var mac [6]byte
	macLen := uint32(len(mac))

	ret, _, _ := procSendARP.Call(
		uintptr(destIP),
		0,
		uintptr(unsafe.Pointer(&mac[0])),
		uintptr(unsafe.Pointer(&macLen)),
	)

	if ret != 0 {
		return "", fmt.Errorf("SendARP 失败, 错误码: %d", ret)
	}

	macStr := fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X",
		mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
	return macStr, nil
}
