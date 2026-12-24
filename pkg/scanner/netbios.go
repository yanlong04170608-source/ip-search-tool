package scanner

import (
	"bytes"
	"fmt"
	"net"
	"strings"
	"time"
)

// NetBIOSResult NetBIOS 探测返回的结果
type NetBIOSResult struct {
	ComputerName string
	Workgroup    string
	MAC          string
	User         string
}

// ProbeNetBIOS 向目标 IP 的 UDP 137 发送 Node Status Query
// 可跨网段探测 Windows PC、Windows Server、NAS、Samba 设备的计算机名、工作组和真实物理 MAC 地址
func ProbeNetBIOS(ip string, timeout time.Duration) *NetBIOSResult {
	conn, err := net.DialTimeout("udp4", fmt.Sprintf("%s:137", ip), timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	// NetBIOS 节点状态查询报文 (NBSTAT)
	req := []byte{
		0x82, 0x28, // 事务 ID
		0x00, 0x00, // Flags (标准查询)
		0x00, 0x01, // Questions: 1
		0x00, 0x00, // Answer RRs: 0
		0x00, 0x00, // Authority RRs: 0
		0x00, 0x00, // Additional RRs: 0
		0x20, // Name length: 32 bytes
		// 编码后的 "*" (通配符)
		0x43, 0x4b, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
		0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
		0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
		0x41, 0x41, 0x00,
		0x00, 0x21, // Type: NBSTAT
		0x00, 0x01, // Class: IN
	}

	_, err = conn.Write(req)
	if err != nil {
		return nil
	}

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n < 57 {
		return nil
	}

	res := parseNetBIOSResponse(buf[:n])
	return res
}

func parseNetBIOSResponse(data []byte) *NetBIOSResult {
	// 查找 Answer 部分中的 Names
	// 56 偏移通常是 Number of Names (1 字节)
	if len(data) < 57 {
		return nil
	}

	numNames := int(data[56])
	offset := 57

	if len(data) < offset+numNames*18+6 {
		return nil
	}

	res := &NetBIOSResult{}
	var computerNames []string
	var workgroups []string

	for i := 0; i < numNames; i++ {
		entry := data[offset : offset+18]
		offset += 18

		nameBytes := entry[0:15]
		nameType := entry[15]
		flags := (uint16(entry[16]) << 8) | uint16(entry[17])
		isGroup := (flags & 0x8000) != 0

		cleanName := strings.TrimSpace(string(bytes.ReplaceAll(nameBytes, []byte{0}, []byte(" "))))

		if cleanName == "" || cleanName == ".." || cleanName == "__MSBROWSE__" {
			continue
		}

		if isGroup {
			workgroups = append(workgroups, cleanName)
		} else {
			if nameType == 0x00 || nameType == 0x20 {
				computerNames = append(computerNames, cleanName)
			} else if nameType == 0x03 {
				// 通常为用户名
				if res.User == "" {
					res.User = cleanName
				}
			}
		}
	}

	if len(computerNames) > 0 {
		res.ComputerName = computerNames[0]
	}
	if len(workgroups) > 0 {
		res.Workgroup = workgroups[0]
	}

	// Names 数组后面的 6 个字节是物理 MAC 地址
	if len(data) >= offset+6 {
		macBytes := data[offset : offset+6]
		// 过滤全0或广播MAC
		if !isAllZeroOrFF(macBytes) {
			res.MAC = fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X",
				macBytes[0], macBytes[1], macBytes[2], macBytes[3], macBytes[4], macBytes[5])
		}
	}

	if res.ComputerName == "" && res.Workgroup == "" && res.MAC == "" {
		return nil
	}

	return res
}

func isAllZeroOrFF(b []byte) bool {
	allZero := true
	allFF := true
	for _, v := range b {
		if v != 0 {
			allZero = false
		}
		if v != 0xFF {
			allFF = false
		}
	}
	return allZero || allFF
}
