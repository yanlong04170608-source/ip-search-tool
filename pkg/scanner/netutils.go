package scanner

import (
	"bytes"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// GetPhysicalIPNets 获取本机所有物理真实网卡的 IPv4 直连子网对象
func GetPhysicalIPNets() []*net.IPNet {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}

	var ipNets []*net.IPNet

	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		ifaceName := strings.ToLower(iface.Name)
		if strings.Contains(ifaceName, "meta") ||
			strings.Contains(ifaceName, "clash") ||
			strings.Contains(ifaceName, "wintun") ||
			strings.Contains(ifaceName, "tap") ||
			strings.Contains(ifaceName, "tun") ||
			strings.Contains(ifaceName, "tailscale") ||
			strings.Contains(ifaceName, "zerotier") ||
			strings.Contains(ifaceName, "vmware") ||
			strings.Contains(ifaceName, "virtualbox") ||
			strings.Contains(ifaceName, "vethernet") {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}

			ipv4 := ipNet.IP.To4()
			if ipv4 == nil {
				continue
			}

			if (ipv4[0] == 169 && ipv4[1] == 254) || (ipv4[0] == 198 && (ipv4[1] == 18 || ipv4[1] == 19)) {
				continue
			}

			// 必须将 IP 规范化为网络地址 (IP.Mask(Mask))，否则 ipNet.Contains(ip) 会因主机位不为 0 导致比对失败
			maskedIP := ipv4.Mask(ipNet.Mask)
			ipNets = append(ipNets, &net.IPNet{
				IP:   maskedIP,
				Mask: ipNet.Mask,
			})
		}
	}

	return ipNets
}

// GetPhysicalIPs 获取本机所有真实物理网卡的本地 IPv4 地址列表 (返回具体接口IP，用于绑定 UDP Socket 发包)
func GetPhysicalIPs() []net.IP {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}

	var ips []net.IP
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		ifaceName := strings.ToLower(iface.Name)
		if strings.Contains(ifaceName, "meta") ||
			strings.Contains(ifaceName, "clash") ||
			strings.Contains(ifaceName, "wintun") ||
			strings.Contains(ifaceName, "tap") ||
			strings.Contains(ifaceName, "tun") ||
			strings.Contains(ifaceName, "tailscale") ||
			strings.Contains(ifaceName, "zerotier") ||
			strings.Contains(ifaceName, "vmware") ||
			strings.Contains(ifaceName, "virtualbox") ||
			strings.Contains(ifaceName, "vethernet") {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}

			ipv4 := ipNet.IP.To4()
			if ipv4 == nil {
				continue
			}

			if (ipv4[0] == 169 && ipv4[1] == 254) || (ipv4[0] == 198 && (ipv4[1] == 18 || ipv4[1] == 19)) {
				continue
			}

			ips = append(ips, ipv4)
		}
	}
	return ips
}

// GetLocalSubnets 获取本机所有活动物理网卡的 IPv4 子网 CIDR 字符串
func GetLocalSubnets() ([]string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	var subnets []string
	seen := make(map[string]bool)

	for _, iface := range interfaces {
		// 跳过已禁用或回环网卡
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		// 排除常见代理 TUN 虚拟网卡、虚拟机网卡
		ifaceName := strings.ToLower(iface.Name)
		if strings.Contains(ifaceName, "meta") ||
			strings.Contains(ifaceName, "clash") ||
			strings.Contains(ifaceName, "wintun") ||
			strings.Contains(ifaceName, "tap") ||
			strings.Contains(ifaceName, "tun") ||
			strings.Contains(ifaceName, "tailscale") ||
			strings.Contains(ifaceName, "zerotier") ||
			strings.Contains(ifaceName, "vmware") ||
			strings.Contains(ifaceName, "virtualbox") ||
			strings.Contains(ifaceName, "vethernet") {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}

			// 仅处理 IPv4
			ipv4 := ipNet.IP.To4()
			if ipv4 == nil {
				continue
			}

			// 排除 169.254.x.x (APIPA) 与 198.18.x.x (代理软件 FakeIP / TUN 地址)
			if (ipv4[0] == 169 && ipv4[1] == 254) || (ipv4[0] == 198 && (ipv4[1] == 18 || ipv4[1] == 19)) {
				continue
			}

			// 计算网段
			network := ipNet.IP.Mask(ipNet.Mask)
			ones, _ := ipNet.Mask.Size()
			cidr := fmt.Sprintf("%s/%d", network.String(), ones)

			if !seen[cidr] {
				seen[cidr] = true
				subnets = append(subnets, cidr)
			}
		}
	}

	return subnets, nil
}

// ParseTargets 解析用户输入的多种格式目标（CIDR、范围、逗号/换行分隔），去重并返回 IP 字符串列表
func ParseTargets(input string) ([]string, error) {
	rawTargets := strings.FieldsFunc(input, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
	})

	var ipList []string
	seen := make(map[string]bool)

	for _, target := range rawTargets {
		target = strings.TrimSpace(target)
		if target == "" {
			continue
		}

		// 格式 1: CIDR，如 192.168.1.0/24
		if strings.Contains(target, "/") {
			ips, err := parseCIDR(target)
			if err != nil {
				return nil, fmt.Errorf("解析网段 CIDR [%s] 失败: %w", target, err)
			}
			for _, ip := range ips {
				if !seen[ip] {
					seen[ip] = true
					ipList = append(ipList, ip)
				}
			}
			continue
		}

		// 格式 2: IP 范围，如 192.168.1.10-192.168.1.50 或 192.168.1.10-50
		if strings.Contains(target, "-") {
			ips, err := parseIPRange(target)
			if err != nil {
				return nil, fmt.Errorf("解析 IP 范围 [%s] 失败: %w", target, err)
			}
			for _, ip := range ips {
				if !seen[ip] {
					seen[ip] = true
					ipList = append(ipList, ip)
				}
			}
			continue
		}

		// 格式 3: 单个 IP
		parsed := net.ParseIP(target)
		if parsed == nil || parsed.To4() == nil {
			return nil, fmt.Errorf("无效的 IP 地址: %s", target)
		}
		ipStr := parsed.To4().String()
		if !seen[ipStr] {
			seen[ipStr] = true
			ipList = append(ipList, ipStr)
		}
	}

	return ipList, nil
}

// parseCIDR 解析标准的 CIDR 网段，并剔除网络号与广播号 (对于 /24 等常见子网)
func parseCIDR(cidrStr string) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(cidrStr)
	if err != nil {
		return nil, err
	}

	var ips []string
	for ip := ip.Mask(ipnet.Mask); ipnet.Contains(ip); incIP(ip) {
		ips = append(ips, ip.String())
	}

	// 对于 /31 或 /32 保留全部，大于等于 /30 排除网络号与广播号
	ones, bits := ipnet.Mask.Size()
	if bits-ones >= 2 && len(ips) > 2 {
		return ips[1 : len(ips)-1], nil
	}

	return ips, nil
}

// incIP 递增 IP 字节数组
func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

// parseIPRange 解析 IP 范围
func parseIPRange(rangeStr string) ([]string, error) {
	parts := strings.Split(rangeStr, "-")
	if len(parts) != 2 {
		return nil, fmt.Errorf("范围格式应为 Start-End")
	}

	startStr := strings.TrimSpace(parts[0])
	endStr := strings.TrimSpace(parts[1])

	startIP := net.ParseIP(startStr).To4()
	if startIP == nil {
		return nil, fmt.Errorf("起始 IP 格式错误: %s", startStr)
	}

	var endIP net.IP
	if strings.Contains(endStr, ".") {
		endIP = net.ParseIP(endStr).To4()
		if endIP == nil {
			return nil, fmt.Errorf("结束 IP 格式错误: %s", endStr)
		}
	} else {
		// 简写形式：如 192.168.1.10-50
		lastOctet, err := strconv.Atoi(endStr)
		if err != nil || lastOctet < 0 || lastOctet > 255 {
			return nil, fmt.Errorf("结束 IP 偏移错误: %s", endStr)
		}
		endIP = net.IPv4(startIP[0], startIP[1], startIP[2], byte(lastOctet)).To4()
	}

	if bytes.Compare(startIP, endIP) > 0 {
		return nil, fmt.Errorf("起始 IP 不能大于结束 IP")
	}

	var ips []string
	curr := make(net.IP, len(startIP))
	copy(curr, startIP)

	for bytes.Compare(curr, endIP) <= 0 {
		ips = append(ips, curr.String())
		incIP(curr)
	}

	return ips, nil
}
