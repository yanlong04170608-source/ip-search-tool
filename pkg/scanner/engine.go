package scanner

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"camfinder/pkg/models"
	"camfinder/pkg/oui"
)

// ScanConfig 扫描参数配置
type ScanConfig struct {
	Targets           []string      // 目标 IP 列表
	Timeout           time.Duration // 单个 TCP 探测超时
	Concurrency       int           // 并发 Worker 数量
	EnableONVIF       bool          // 是否启用多协议广播/组播探测
	EnablePorts       bool          // 是否启用多服务端口探测
	EnableCrossSubnet bool          // 是否启用跨网段二层自动发现 (无需改本机IP，自动捕获同交换机其他网段设备)
	LocalCIDRs        []string      // 本机网卡直连子网，用于区分是否可以 SendARP
}

// DefaultScanConfig 返回推荐的默认扫描配置
func DefaultScanConfig() ScanConfig {
	subnets, _ := GetLocalSubnets()
	return ScanConfig{
		Timeout:           800 * time.Millisecond,
		Concurrency:       150,
		EnableONVIF:       true,
		EnablePorts:       true,
		EnableCrossSubnet: true,
		LocalCIDRs:        subnets,
	}
}

// ProgressInfo 扫描进度信息
type ProgressInfo struct {
	Completed int
	Total     int
	Percent   float64
	Device    *models.Device
}

// Engine 扫描调度引擎
type Engine struct {
	config           ScanConfig
	registry         *models.DeviceRegistry
	localNets        []*net.IPNet
	physIPs          []net.IP
	targetMap        map[string]bool
	localIPMap       map[string]bool
	arpTable         map[string]string
	arpMu            sync.RWMutex
	macTrust         map[string]int // IP -> MAC 置信度 (3=硬件ARP/L2/SADP/NetBIOS, 2=EUI64, 1=ONVIF UUID)
	macTrustMu       sync.Mutex
	progressCallback func(ProgressInfo)
}

// NewEngine 创建扫描引擎
func NewEngine(cfg ScanConfig) *Engine {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 150
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 800 * time.Millisecond
	}

	// 动态获取本机所有物理网卡 IPv4 直连子网与本地 IP
	localNets := GetPhysicalIPNets()
	for _, cidr := range cfg.LocalCIDRs {
		_, ipnet, err := net.ParseCIDR(cidr)
		if err == nil && ipnet != nil {
			exists := false
			for _, ln := range localNets {
				if ln.String() == ipnet.String() {
					exists = true
					break
				}
			}
			if !exists {
				localNets = append(localNets, ipnet)
			}
		}
	}

	physIPs := GetPhysicalIPs()
	targetMap := make(map[string]bool, len(cfg.Targets))
	for _, t := range cfg.Targets {
		targetMap[t] = true
	}

	localIPMap := make(map[string]bool)
	localIPMap["127.0.0.1"] = true
	for _, ip := range physIPs {
		localIPMap[ip.String()] = true
	}

	return &Engine{
		config:     cfg,
		registry:   models.NewDeviceRegistry(),
		localNets:  localNets,
		physIPs:    physIPs,
		targetMap:  targetMap,
		localIPMap: localIPMap,
		arpTable:   GetSystemARPTable(),
		macTrust:   make(map[string]int),
	}
}

// isStandardMAC 校验 MAC 地址是否为规范的 6 字节单播 MAC (XX:XX:XX:XX:XX:XX)
func isStandardMAC(mac string) bool {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil || len(hw) != 6 {
		return false
	}
	if isAllZeroOrFF(hw) || (hw[0]&0x01) != 0 {
		return false
	}
	return true
}

// applyMAC 按置信度安全写入设备 MAC，当高置信度 MAC 替换低置信度 MAC 时同步刷新 OUI 厂商
func (e *Engine) applyMAC(dev *models.Device, candidate string, trust int) {
	norm := normalizeMAC(candidate)
	if !isStandardMAC(norm) {
		return
	}

	e.macTrustMu.Lock()
	curTrust := e.macTrust[dev.IP]
	if dev.MAC != "" && trust < curTrust {
		e.macTrustMu.Unlock()
		return
	}
	changed := dev.MAC != norm
	dev.MAC = norm
	e.macTrust[dev.IP] = trust
	e.macTrustMu.Unlock()

	// 若 MAC 首次赋值或被更高置信度的硬件 MAC 纠正，同步通过精确 OUI 树刷新厂商
	if changed {
		if v := oui.Lookup(norm); v != "" {
			dev.Manufacturer = v
		} else if trust > curTrust && curTrust > 0 {
			// 旧 MAC 曾错配过 OUI，如今真 MAC 未在库中命中时重置为未知，避免残留错误厂商
			dev.Manufacturer = "未知"
		}
	}
}

// isLocalSubnet 判断 IP 是否属于本机直连的子网
func (e *Engine) isLocalSubnet(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, ipnet := range e.localNets {
		if ipnet.Contains(ip) {
			return true
		}
	}
	return false
}

// ipToSubnetLabel 将 IPv4 格式化为所属 C 段标签 (如 192.168.16.x)
func ipToSubnetLabel(ipStr string) string {
	parts := strings.Split(ipStr, ".")
	if len(parts) == 4 {
		return fmt.Sprintf("%s.%s.%s.x", parts[0], parts[1], parts[2])
	}
	return "-"
}

// shouldAcceptDiscoveredIP 判断二层广播/组播发现的设备是否应当纳入扫描结果
func (e *Engine) shouldAcceptDiscoveredIP(ipStr string) bool {
	if !isValidIPv4Str(ipStr) || e.localIPMap[ipStr] {
		return false
	}
	if e.targetMap[ipStr] {
		return true
	}
	// 开启跨网段二层发现时，自动接纳同一物理链路/交换机内响应广播组播的其他网段设备
	return e.config.EnableCrossSubnet
}

// lookupARPMAC 从系统 ARP 缓存中查询已知 MAC
func (e *Engine) lookupARPMAC(ipStr string) string {
	e.arpMu.RLock()
	mac := e.arpTable[ipStr]
	e.arpMu.RUnlock()
	return mac
}

// Run 执行扫描任务
func (e *Engine) Run(ctx context.Context, progress func(ProgressInfo)) ([]*models.Device, error) {
	e.progressCallback = progress
	totalIPs := len(e.config.Targets)
	if totalIPs == 0 {
		return nil, fmt.Errorf("扫描目标 IP 列表为空")
	}

	// 独立派生探针子上下文，确保扫描结束时所有二层监听套接字与协程零残留释放
	probeCtx, probeCancel := context.WithCancel(ctx)
	defer probeCancel()

	scanStart := time.Now()
	var completedCounter int64

	// 1. 启动全协议物理二层广播/组播穿透探针 (支持固定回包端口复用与强制物理网卡 IP_MULTICAST_IF)
	if e.config.EnableONVIF {
		e.startONVIFProbe(probeCtx)
		e.startSADPProbe(probeCtx)
		e.startDahuaProbe(probeCtx)
		e.startXMProbe(probeCtx)
		e.startTPLinkIPCProbe(probeCtx)
		e.startSSDPProbe(probeCtx)
		e.startMDNSProbe(probeCtx)
		e.startNetBIOSBroadcastProbe(probeCtx)
	}

	// 1.5 若系统已安装 Npcap 驱动，并发启动 L2 原始以太网帧 (Raw ARP + Raw ONVIF) 跨网段穿透引擎
	var l2Wg sync.WaitGroup
	l2Targets := e.buildL2CrossSubnetTargets()
	if len(l2Targets) > 0 {
		if ok, _ := IsNpcapAvailable(); ok {
			l2Wg.Add(1)
			go func() {
				defer l2Wg.Done()
				RunL2CrossSubnetScan(probeCtx, l2Targets, func(ev L2DiscoveredEvent) {
					e.mergeL2Event(ev)
				})
			}()
		}
	}

	// 2. 并发 Worker 池调度扫描用户指定 IP 范围
	ipChan := make(chan string, e.config.Concurrency*2)
	var wg sync.WaitGroup

	for i := 0; i < e.config.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range ipChan {
				select {
				case <-ctx.Done():
					return
				default:
				}

				dev := e.probeFullDevice(ip)
				done := atomic.AddInt64(&completedCounter, 1)

				if progress != nil {
					info := ProgressInfo{
						Completed: int(done),
						Total:     totalIPs,
						Percent:   float64(done) / float64(totalIPs) * 100.0,
						Device:    dev,
					}
					progress(info)
				}
			}
		}()
	}

	// 分发 IP
	go func() {
		defer close(ipChan)
		for _, ip := range e.config.Targets {
			select {
			case <-ctx.Done():
				return
			case ipChan <- ip:
			}
		}
	}()

	wg.Wait()
	l2Wg.Wait()

	// 确保二层跨网段多协议广播探针拥有充足的回包收集窗口 (总计至少 1.8 秒，尾段至少 450ms)
	waitDur := 450 * time.Millisecond
	if elapsed := time.Since(scanStart); elapsed < 1800*time.Millisecond {
		if remain := 1800*time.Millisecond - elapsed; remain > waitDur {
			waitDur = remain
		}
	}
	select {
	case <-ctx.Done():
	case <-time.After(waitDur):
	}

	// 终止所有二层监听协程并释放端口
	probeCancel()

	// 刷新系统 ARP 缓存表，为所有已发现设备补全可能遗漏的物理 MAC 与 OUI 厂商信息
	e.refreshARPAndEnrich()

	list := e.registry.GetAll()
	sortDevicesByIP(list)
	return list, nil
}

// refreshARPAndEnrich 扫描收尾阶段统一用最新系统 ARP 表补全 MAC 和 OUI 厂商
func (e *Engine) refreshARPAndEnrich() {
	latestARP := GetSystemARPTable()
	e.arpMu.Lock()
	e.arpTable = latestARP
	e.arpMu.Unlock()

	for _, existing := range e.registry.GetAll() {
		e.registry.Update(existing.IP, func(dev *models.Device) {
			dev.Subnet = ipToSubnetLabel(dev.IP)
			dev.IsCrossSubnet = !e.isLocalSubnet(dev.IP)
			if m := latestARP[dev.IP]; m != "" {
				e.applyMAC(dev, m, 3)
			}
			if dev.MAC != "" && (dev.Manufacturer == "" || dev.Manufacturer == "未知") {
				if v := oui.Lookup(dev.MAC); v != "" {
					dev.Manufacturer = v
				}
			}
		})
	}
}

// getTargetBroadcasts 提取扫描目标及跨网段常用出厂网段的 .255 定向广播地址
func (e *Engine) getTargetBroadcasts() []string {
	bcastMap := make(map[string]bool)
	for _, target := range e.config.Targets {
		parts := strings.Split(target, ".")
		if len(parts) == 4 {
			bcast := fmt.Sprintf("%s.%s.%s.255", parts[0], parts[1], parts[2])
			bcastMap[bcast] = true
		}
	}
	// 开启跨网段二层发现时，自动补充最常见安防/工业出厂 C 段定向广播
	if e.config.EnableCrossSubnet {
		for _, commonBcast := range []string{"192.168.1.255", "192.168.16.255", "192.168.0.255"} {
			bcastMap[commonBcast] = true
		}
	}

	var res []string
	for b := range bcastMap {
		res = append(res, b)
	}
	return res
}

// newPhysicalDialer 创建绑定本机物理网卡的 TCP Dialer，彻底避开代理 TUN 虚拟网卡假握手
func (e *Engine) newPhysicalDialer(timeout time.Duration) *net.Dialer {
	var localDialAddr *net.TCPAddr
	if len(e.physIPs) > 0 {
		localDialAddr = &net.TCPAddr{IP: e.physIPs[0]}
	}
	return &net.Dialer{
		Timeout:   timeout,
		LocalAddr: localDialAddr,
	}
}

// probeFullDevice 对单个 IP 进行多维深度探测（高精度过滤，杜绝 TUN 虚拟网卡假握手）
func (e *Engine) probeFullDevice(ip string) *models.Device {
	if e.localIPMap[ip] {
		return nil
	}

	start := time.Now()
	var mac string
	var computerName string
	var workgroup string
	var user string
	var isOnline bool
	var latency int64
	var source string

	isLocal := e.isLocalSubnet(ip)

	if isLocal {
		// ==================== 1. 同网段判定规则 (ARP 硬件级精准校验) ====================
		if arpMAC, err := SendARP(ip); err == nil && arpMAC != "" {
			mac = arpMAC
			isOnline = true
			source = "ARP"
		} else {
			if existing := e.registry.GetIfExists(ip); existing != nil {
				return existing
			}
			return nil
		}
	} else {
		// ==================== 2. 跨网段判定规则 (防 TUN 劫持交叉验证) ====================
		if existing := e.registry.GetIfExists(ip); existing != nil {
			isOnline = true
			if existing.MAC != "" {
				mac = existing.MAC
			}
			source = existing.DiscoverySource
		}

		// A. Windows 原生 ICMP Ping (三层真实回包)
		if !isOnline {
			if pingOK, rtt := PingWindows(ip, e.config.Timeout); pingOK {
				isOnline = true
				latency = rtt
				source = "ICMP Ping"
			}
		}

		// B. NetBIOS 节点状态探测 (可跨三层路由获取主机名与物理 MAC)
		nbRes := ProbeNetBIOS(ip, e.config.Timeout)
		if nbRes != nil {
			isOnline = true
			if source == "" {
				source = "NetBIOS"
			}
			if nbRes.ComputerName != "" {
				computerName = nbRes.ComputerName
			}
			if nbRes.Workgroup != "" {
				workgroup = nbRes.Workgroup
			}
			if nbRes.User != "" {
				user = nbRes.User
			}
			if mac == "" && nbRes.MAC != "" {
				mac = nbRes.MAC
			}
		}

		// C. 绑定真实物理网卡的常用安防/管理端口定向握手探测 (绝不走 Meta TUN)
		if !isOnline {
			dialer := e.newPhysicalDialer(e.config.Timeout)
			scanPorts := []int{80, 554, 8000, 37777, 34567, 8080, 443}
			for _, port := range scanPorts {
				target := net.JoinHostPort(ip, strconv.Itoa(port))
				conn, err := dialer.Dial("tcp", target)
				if err == nil {
					_ = conn.Close()
					isOnline = true
					source = "TCP 探测"
					break
				}
			}
		}
	}

	if !isOnline {
		return nil
	}

	if latency == 0 {
		latency = time.Since(start).Milliseconds()
	}

	// 同网段设备补充一次 NetBIOS，以获取 Windows 计算机名和工作组
	if isLocal && computerName == "" {
		if nbRes := ProbeNetBIOS(ip, 350*time.Millisecond); nbRes != nil {
			if nbRes.ComputerName != "" {
				computerName = nbRes.ComputerName
			}
			if nbRes.Workgroup != "" {
				workgroup = nbRes.Workgroup
			}
			if nbRes.User != "" {
				user = nbRes.User
			}
			if mac == "" && nbRes.MAC != "" {
				mac = nbRes.MAC
			}
		}
	}

	// ==================== 3. 绑定物理网卡并发探测开放端口 (修复被 TUN 误报全端口开放的缺陷) ====================
	var openPorts []int
	if e.config.EnablePorts {
		var portMu sync.Mutex
		var portWg sync.WaitGroup
		dialer := e.newPhysicalDialer(260 * time.Millisecond)
		for _, port := range CommonPorts {
			portWg.Add(1)
			go func(p int) {
				defer portWg.Done()
				target := net.JoinHostPort(ip, strconv.Itoa(p))
				conn, err := dialer.Dial("tcp", target)
				if err == nil {
					_ = conn.Close()
					portMu.Lock()
					openPorts = append(openPorts, p)
					portMu.Unlock()
				}
			}(port)
		}
		portWg.Wait()
	}

	// 4. DNS 反向解析 (PTR)
	if computerName == "" {
		names, err := net.LookupAddr(ip)
		if err == nil && len(names) > 0 {
			cleanName := strings.TrimSuffix(names[0], ".")
			if cleanName != "" && cleanName != ip {
				computerName = cleanName
			}
		}
	}

	// 5. 并发安全写入设备注册表
	dev := e.registry.Update(ip, func(dev *models.Device) {
		dev.LatencyMs = latency
		dev.Status = "在线"
		dev.Subnet = ipToSubnetLabel(ip)
		dev.IsCrossSubnet = !isLocal
		if dev.DiscoverySource == "" && source != "" {
			dev.DiscoverySource = source
		}
		if computerName != "" && (dev.Name == "-" || dev.Name == "") {
			dev.Name = computerName
		}
		if workgroup != "" {
			dev.Workgroup = workgroup
		}
		if user != "" {
			dev.User = user
		}
		if mac != "" {
			e.applyMAC(dev, mac, 3)
		} else if cached := e.lookupARPMAC(ip); cached != "" {
			e.applyMAC(dev, cached, 3)
		}

		// 合并开放端口
		portMap := make(map[int]bool)
		for _, p := range dev.OpenPorts {
			portMap[p] = true
		}
		for _, p := range openPorts {
			if !portMap[p] {
				dev.OpenPorts = append(dev.OpenPorts, p)
				portMap[p] = true
			}
		}
	})

	// 6. 深度服务探测 (端口已由物理网卡真实校验，同网段与三层可达跨网段均可安全识别 Web 标题与 RTSP)
	var detectedServices []models.ServiceInfo
	if len(dev.OpenPorts) > 0 {
		detectedServices = DetectServices(ip, dev.OpenPorts, e.config.Timeout)
	}

	// 7. 融合服务、OUI 厂商与设备类型推断
	dev = e.registry.Update(ip, func(dev *models.Device) {
		for _, s := range detectedServices {
			appendServiceUnique(dev, s)
			// 优先采用有意义的 HTTP 网页标题作为设备名称
			if (s.Type == "HTTP" || s.Type == "HTTPS") && s.Banner != "" && (dev.Name == "-" || dev.Name == "") {
				dev.Name = s.Banner
			}
		}

		// OUI 厂商查询
		if dev.MAC != "" && (dev.Manufacturer == "未知" || dev.Manufacturer == "") {
			if ouiVendor := oui.Lookup(dev.MAC); ouiVendor != "" {
				dev.Manufacturer = ouiVendor
			}
		}

		var bannerText string
		for _, s := range dev.Services {
			if s.Banner != "" {
				bannerText += " " + s.Banner
			}
		}
		secVendor, model := IdentifyVendor("", bannerText, "", dev.OpenPorts)
		if secVendor != "" && (dev.Manufacturer == "未知" || dev.Manufacturer == "") {
			dev.Manufacturer = secVendor
		}
		if model != "" && (dev.Name == "-" || dev.Name == "") {
			dev.Name = model
		}

		// 如果已被协议明确识别为网络摄像头，不降级覆盖
		devType, osType := InferDeviceTypeAndOS(dev.OpenPorts, dev.Services, dev.Manufacturer, "")
		if dev.DeviceType == "" || dev.DeviceType == "通用网络设备" {
			dev.DeviceType = devType
		}
		if dev.OS == "" || dev.OS == "未知" {
			dev.OS = osType
		}
	})

	return dev
}

// ==================== 全协议物理二层跨网段探针模块 ====================

func (e *Engine) getActivePhysIPs() []net.IP {
	if len(e.physIPs) > 0 {
		return e.physIPs
	}
	return []net.IP{net.IPv4zero}
}

// startONVIFProbe 启动 ONVIF / WS-Discovery 双向跨网段监听 (3702 组播端口 + 物理网卡临时端口)
func (e *Engine) startONVIFProbe(ctx context.Context) {
	physIPs := e.getActivePhysIPs()
	probeMsg := BuildProbeMessage()
	vtMsg := BuildVideoTransmitterProbeMessage()
	targetBcasts := e.getTargetBroadcasts()

	// 1. 启动固定端口 3702 组播/广播监听 (捕获跨网段组播回包及设备开机 Hello 公告)
	if mcastConn, err := ListenMulticastBroadcastPort(WSDiscoveryPort, physIPs, []string{"239.255.255.250"}); err == nil {
		go e.readUDPLoop(ctx, mcastConn, func(data []byte, addr *net.UDPAddr) {
			if res := ParseProbeMatches(data, addr); res != nil {
				e.mergeONVIFResult(res)
			}
		})
	}

	// 2. 每个物理网卡绑定独立发送套接字 (设置 IP_MULTICAST_IF 绕开虚拟网卡)
	for _, localIP := range physIPs {
		conn, err := ListenPhysicalUDPSender(localIP)
		if err != nil {
			continue
		}

		go e.readUDPLoop(ctx, conn, func(data []byte, addr *net.UDPAddr) {
			if res := ParseProbeMatches(data, addr); res != nil {
				e.mergeONVIFResult(res)
			}
		})

		// 多轮发送组播 + 全网广播 + 目标定向广播
		go func(c *net.UDPConn) {
			bcastAddr := &net.UDPAddr{IP: net.IPv4bcast, Port: WSDiscoveryPort}
			for loop := 0; loop < 3; loop++ {
				select {
				case <-ctx.Done():
					return
				default:
				}
				_ = SendMulticastProbe(c, probeMsg)
				_ = SendMulticastProbe(c, vtMsg)
				_, _ = c.WriteToUDP(probeMsg, bcastAddr)
				_, _ = c.WriteToUDP(vtMsg, bcastAddr)

				for _, tb := range targetBcasts {
					tbAddr := &net.UDPAddr{IP: net.ParseIP(tb), Port: WSDiscoveryPort}
					_, _ = c.WriteToUDP(probeMsg, tbAddr)
					_, _ = c.WriteToUDP(vtMsg, tbAddr)
				}
				time.Sleep(260 * time.Millisecond)
			}
		}(conn)

		// 并发单播目标 IP
		go func(c *net.UDPConn) {
			for _, targetIP := range e.config.Targets {
				select {
				case <-ctx.Done():
					return
				default:
				}
				_ = SendUnicastProbe(c, targetIP, probeMsg)
				time.Sleep(1 * time.Millisecond)
			}
		}(conn)
	}
}

// startSADPProbe 启动海康威视 SADP (UDP 37020 + 239.255.255.250) 跨网段双向探测
func (e *Engine) startSADPProbe(ctx context.Context) {
	physIPs := e.getActivePhysIPs()
	targetBcasts := e.getTargetBroadcasts()

	// 关键修复：海康设备跨网段回包会发往组播 239.255.255.250:37020，必须监听 37020 并加组
	if mcastConn, err := ListenMulticastBroadcastPort(SADPPort, physIPs, []string{"239.255.255.250"}); err == nil {
		go e.readUDPLoop(ctx, mcastConn, func(data []byte, addr *net.UDPAddr) {
			if res := ParseSADPResponse(data, addr); res != nil {
				e.mergeSADPResult(res)
			}
		})
	}

	for _, localIP := range physIPs {
		conn, err := ListenPhysicalUDPSender(localIP)
		if err != nil {
			continue
		}

		go e.readUDPLoop(ctx, conn, func(data []byte, addr *net.UDPAddr) {
			if res := ParseSADPResponse(data, addr); res != nil {
				e.mergeSADPResult(res)
			}
		})

		go func(c *net.UDPConn) {
			for loop := 0; loop < 3; loop++ {
				select {
				case <-ctx.Done():
					return
				default:
				}
				sadpMsg := BuildSADPProbeMessage()
				SendSADPBroadcast(c)
				for _, tb := range targetBcasts {
					tbAddr := &net.UDPAddr{IP: net.ParseIP(tb), Port: SADPPort}
					_, _ = c.WriteToUDP(sadpMsg, tbAddr)
				}
				time.Sleep(260 * time.Millisecond)
			}
		}(conn)
	}
}

// startDahuaProbe 启动大华 DHIP (UDP 37810 + 组播 239.255.255.251) 跨网段双向探测
func (e *Engine) startDahuaProbe(ctx context.Context) {
	physIPs := e.getActivePhysIPs()
	targetBcasts := e.getTargetBroadcasts()
	dhipMsg := BuildDahuaDHIPProbeMessage()
	legacyMsg := BuildDahuaProbeMessage()

	// 大华跨网段回包发往组播 239.255.255.251:37810
	if mcastConn, err := ListenMulticastBroadcastPort(37810, physIPs, []string{"239.255.255.251", "239.255.255.250"}); err == nil {
		go e.readUDPLoop(ctx, mcastConn, func(data []byte, addr *net.UDPAddr) {
			if res := ParseDahuaResponse(data, addr); res != nil {
				e.mergeBroadcastResult(res)
			}
		})
	}

	for _, localIP := range physIPs {
		conn, err := ListenPhysicalUDPSender(localIP)
		if err != nil {
			continue
		}

		go e.readUDPLoop(ctx, conn, func(data []byte, addr *net.UDPAddr) {
			if res := ParseDahuaResponse(data, addr); res != nil {
				e.mergeBroadcastResult(res)
			}
		})

		go func(c *net.UDPConn) {
			mcastDH := &net.UDPAddr{IP: net.ParseIP("239.255.255.251"), Port: 37810}
			bcastDH := &net.UDPAddr{IP: net.IPv4bcast, Port: 37810}
			for loop := 0; loop < 3; loop++ {
				select {
				case <-ctx.Done():
					return
				default:
				}
				_, _ = c.WriteToUDP(dhipMsg, mcastDH)
				_, _ = c.WriteToUDP(dhipMsg, bcastDH)
				_, _ = c.WriteToUDP(legacyMsg, bcastDH)
				for _, tb := range targetBcasts {
					tbAddr := &net.UDPAddr{IP: net.ParseIP(tb), Port: 37810}
					_, _ = c.WriteToUDP(dhipMsg, tbAddr)
				}
				time.Sleep(260 * time.Millisecond)
			}
		}(conn)
	}
}

// startXMProbe 启动雄迈/巨峰 (UDP 34569 广播) 跨网段双向探测
func (e *Engine) startXMProbe(ctx context.Context) {
	physIPs := e.getActivePhysIPs()
	targetBcasts := e.getTargetBroadcasts()
	xmMsg := BuildXMProbeMessage()

	// 雄迈设备跨网段回包广播到 255.255.255.255:34569
	if bcastConn, err := ListenMulticastBroadcastPort(34569, physIPs, nil); err == nil {
		go e.readUDPLoop(ctx, bcastConn, func(data []byte, addr *net.UDPAddr) {
			if res := ParseXMResponse(data, addr); res != nil {
				e.mergeBroadcastResult(res)
			}
		})
	}

	for _, localIP := range physIPs {
		conn, err := ListenPhysicalUDPSender(localIP)
		if err != nil {
			continue
		}

		go e.readUDPLoop(ctx, conn, func(data []byte, addr *net.UDPAddr) {
			if res := ParseXMResponse(data, addr); res != nil {
				e.mergeBroadcastResult(res)
			}
		})

		go func(c *net.UDPConn) {
			bcastXM := &net.UDPAddr{IP: net.IPv4bcast, Port: 34569}
			for loop := 0; loop < 3; loop++ {
				select {
				case <-ctx.Done():
					return
				default:
				}
				_, _ = c.WriteToUDP(xmMsg, bcastXM)
				for _, tb := range targetBcasts {
					_, _ = c.WriteToUDP(xmMsg, &net.UDPAddr{IP: net.ParseIP(tb), Port: 34569})
				}
				time.Sleep(260 * time.Millisecond)
			}
		}(conn)
	}
}

// startTPLinkIPCProbe 启动 TP-Link 商用安防 IPC (UDP 20000) 跨网段广播探测
func (e *Engine) startTPLinkIPCProbe(ctx context.Context) {
	physIPs := e.getActivePhysIPs()
	msg := BuildTPLinkIPCProbeMessage()

	if bcastConn, err := ListenMulticastBroadcastPort(20000, physIPs, nil); err == nil {
		go e.readUDPLoop(ctx, bcastConn, func(data []byte, addr *net.UDPAddr) {
			if res := ParseTPLinkIPCResponse(data, addr); res != nil {
				e.mergeBroadcastResult(res)
			}
		})
	}

	for _, localIP := range physIPs {
		conn, err := ListenPhysicalUDPSender(localIP)
		if err != nil {
			continue
		}
		go e.readUDPLoop(ctx, conn, func(data []byte, addr *net.UDPAddr) {
			if res := ParseTPLinkIPCResponse(data, addr); res != nil {
				e.mergeBroadcastResult(res)
			}
		})
		go func(c *net.UDPConn) {
			for loop := 0; loop < 2; loop++ {
				select {
				case <-ctx.Done():
					return
				default:
				}
				_, _ = c.WriteToUDP(msg, &net.UDPAddr{IP: net.IPv4bcast, Port: 20000})
				_, _ = c.WriteToUDP(msg, &net.UDPAddr{IP: net.IPv4bcast, Port: 20002})
				time.Sleep(300 * time.Millisecond)
			}
		}(conn)
	}
}

// startSSDPProbe 启动 SSDP / UPnP (UDP 1900 + 239.255.255.250) 跨网段组播发现
func (e *Engine) startSSDPProbe(ctx context.Context) {
	physIPs := e.getActivePhysIPs()
	ssdpMsg := BuildSSDPProbeMessage()

	if mcastConn, err := ListenMulticastBroadcastPort(1900, physIPs, []string{"239.255.255.250"}); err == nil {
		go e.readUDPLoop(ctx, mcastConn, func(data []byte, addr *net.UDPAddr) {
			if res := ParseSSDPResponse(data, addr); res != nil {
				e.mergeBroadcastResult(res)
			}
		})
	}

	for _, localIP := range physIPs {
		conn, err := ListenPhysicalUDPSender(localIP)
		if err != nil {
			continue
		}
		go e.readUDPLoop(ctx, conn, func(data []byte, addr *net.UDPAddr) {
			if res := ParseSSDPResponse(data, addr); res != nil {
				e.mergeBroadcastResult(res)
			}
		})
		go func(c *net.UDPConn) {
			mcastAddr := &net.UDPAddr{IP: net.ParseIP("239.255.255.250"), Port: 1900}
			for loop := 0; loop < 2; loop++ {
				select {
				case <-ctx.Done():
					return
				default:
				}
				_, _ = c.WriteToUDP(ssdpMsg, mcastAddr)
				time.Sleep(300 * time.Millisecond)
			}
		}(conn)
	}
}

// startMDNSProbe 启动 mDNS / Bonjour (UDP 5353 + 224.0.0.251) 跨网段组播发现
func (e *Engine) startMDNSProbe(ctx context.Context) {
	physIPs := e.getActivePhysIPs()
	mdnsMsg := BuildMDNSProbeMessage()

	if mcastConn, err := ListenMulticastBroadcastPort(5353, physIPs, []string{"224.0.0.251"}); err == nil {
		go e.readUDPLoop(ctx, mcastConn, func(data []byte, addr *net.UDPAddr) {
			if res := ParseMDNSResponse(data, addr); res != nil {
				e.mergeBroadcastResult(res)
			}
		})
	}

	for _, localIP := range physIPs {
		conn, err := ListenPhysicalUDPSender(localIP)
		if err != nil {
			continue
		}
		go e.readUDPLoop(ctx, conn, func(data []byte, addr *net.UDPAddr) {
			if res := ParseMDNSResponse(data, addr); res != nil {
				e.mergeBroadcastResult(res)
			}
		})
		go func(c *net.UDPConn) {
			mcastAddr := &net.UDPAddr{IP: net.ParseIP("224.0.0.251"), Port: 5353}
			for loop := 0; loop < 2; loop++ {
				select {
				case <-ctx.Done():
					return
				default:
				}
				_, _ = c.WriteToUDP(mdnsMsg, mcastAddr)
				time.Sleep(300 * time.Millisecond)
			}
		}(conn)
	}
}

// startNetBIOSBroadcastProbe 向二层全网广播发送 NetBIOS NBSTAT 查询，捕获带物理 MAC 的 Windows/NAS 设备
func (e *Engine) startNetBIOSBroadcastProbe(ctx context.Context) {
	physIPs := e.getActivePhysIPs()
	targetBcasts := e.getTargetBroadcasts()
	req := []byte{
		0x82, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x20,
		0x43, 0x4b, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
		0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
		0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
		0x41, 0x41, 0x00,
		0x00, 0x21, 0x00, 0x01,
	}

	for _, localIP := range physIPs {
		conn, err := ListenPhysicalUDPSender(localIP)
		if err != nil {
			continue
		}
		go e.readUDPLoop(ctx, conn, func(data []byte, addr *net.UDPAddr) {
			if addr == nil {
				return
			}
			res := parseNetBIOSResponse(data)
			if res == nil {
				return
			}
			ip := addr.IP.String()
			if !e.shouldAcceptDiscoveredIP(ip) {
				return
			}
			dev := e.registry.Update(ip, func(dev *models.Device) {
				dev.Status = "在线"
				dev.Subnet = ipToSubnetLabel(ip)
				dev.IsCrossSubnet = !e.isLocalSubnet(ip)
				if dev.DiscoverySource == "" {
					dev.DiscoverySource = "NetBIOS 广播"
				}
				if res.ComputerName != "" && (dev.Name == "-" || dev.Name == "") {
					dev.Name = res.ComputerName
				}
				if res.Workgroup != "" {
					dev.Workgroup = res.Workgroup
				}
				if res.User != "" {
					dev.User = res.User
				}
				if res.MAC != "" {
					e.applyMAC(dev, res.MAC, 3)
				}
				if dev.DeviceType == "" || dev.DeviceType == "通用网络设备" {
					dev.DeviceType = "Windows 电脑 / NAS"
				}
				if dev.MAC != "" && (dev.Manufacturer == "" || dev.Manufacturer == "未知") {
					if v := oui.Lookup(dev.MAC); v != "" {
						dev.Manufacturer = v
					}
				}
			})
			if e.progressCallback != nil {
				e.progressCallback(ProgressInfo{Device: dev})
			}
		})
		go func(c *net.UDPConn) {
			_, _ = c.WriteToUDP(req, &net.UDPAddr{IP: net.IPv4bcast, Port: 137})
			for _, tb := range targetBcasts {
				_, _ = c.WriteToUDP(req, &net.UDPAddr{IP: net.ParseIP(tb), Port: 137})
			}
		}(conn)
	}
}

// readUDPLoop 通用安全 UDP 读取循环，随扫描上下文取消自动关闭释放套接字
func (e *Engine) readUDPLoop(ctx context.Context, conn *net.UDPConn, handler func([]byte, *net.UDPAddr)) {
	defer conn.Close()
	buf := make([]byte, 65535)

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		_ = conn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		n, remoteAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				continue
			}
		}

		if n > 0 && remoteAddr != nil {
			// 过滤本机回环包
			if e.localIPMap[remoteAddr.IP.String()] {
				continue
			}
			payload := make([]byte, n)
			copy(payload, buf[:n])
			handler(payload, remoteAddr)
		}
	}
}

// ==================== 协议响应结果聚合 ====================

// mergeBroadcastResult 聚合大华/雄迈/TP-Link/SSDP/mDNS 等通用广播协议回包
func (e *Engine) mergeBroadcastResult(res *BroadcastDeviceResult) {
	if res == nil || !e.shouldAcceptDiscoveredIP(res.IP) {
		return
	}

	dev := e.registry.Update(res.IP, func(dev *models.Device) {
		dev.Status = "在线"
		dev.Subnet = ipToSubnetLabel(res.IP)
		dev.IsCrossSubnet = !e.isLocalSubnet(res.IP)
		if dev.DiscoverySource == "" || dev.DiscoverySource == "ARP" {
			dev.DiscoverySource = res.DiscoverySource
		}
		if res.MAC != "" {
			trust := 3
			if res.DiscoverySource == "SSDP/UPnP" {
				trust = 2
			}
			e.applyMAC(dev, res.MAC, trust)
		} else if cached := e.lookupARPMAC(res.IP); cached != "" {
			e.applyMAC(dev, cached, 3)
		}
		if res.Name != "" && (dev.Name == "-" || dev.Name == "") {
			dev.Name = res.Name
		}
		if res.Manufacturer != "" && (dev.Manufacturer == "" || dev.Manufacturer == "未知") {
			dev.Manufacturer = res.Manufacturer
		}
		if dev.MAC != "" && (dev.Manufacturer == "" || dev.Manufacturer == "未知") {
			if v := oui.Lookup(dev.MAC); v != "" {
				dev.Manufacturer = v
			}
		}
		if res.DeviceType != "" && (dev.DeviceType == "" || dev.DeviceType == "通用网络设备") {
			dev.DeviceType = res.DeviceType
		}
		if res.OS != "" && (dev.OS == "" || dev.OS == "未知") {
			dev.OS = res.OS
		}
		if res.HttpPort > 0 {
			appendPortUnique(dev, res.HttpPort)
			if res.ServiceURL != "" {
				appendServiceUnique(dev, models.ServiceInfo{
					Type:        "HTTP",
					Port:        res.HttpPort,
					Description: res.DiscoverySource + " 服务入口",
					ActionURL:   res.ServiceURL,
					Banner:      res.ServiceBanner,
				})
			}
		}
		if res.ServicePort > 0 {
			appendPortUnique(dev, res.ServicePort)
		}
	})

	if e.progressCallback != nil {
		e.progressCallback(ProgressInfo{Device: dev})
	}
}

// mergeSADPResult 聚合海康 SADP 探针回包
func (e *Engine) mergeSADPResult(res *SADPProbeResult) {
	if res == nil || !e.shouldAcceptDiscoveredIP(res.IP) {
		return
	}

	dev := e.registry.Update(res.IP, func(dev *models.Device) {
		dev.Status = "在线"
		dev.Subnet = ipToSubnetLabel(res.IP)
		dev.IsCrossSubnet = !e.isLocalSubnet(res.IP)
		dev.DiscoverySource = "海康 SADP"
		dev.Manufacturer = "海康威视 (Hikvision)"
		dev.DeviceType = "网络摄像头"
		dev.OS = "Embedded Linux (IPC)"

		if res.MAC != "" {
			e.applyMAC(dev, res.MAC, 3)
		}
		if res.Model != "" && (dev.Name == "-" || dev.Name == "") {
			dev.Name = res.Model
		}

		cmdPort := res.CommandPort
		if cmdPort == 0 {
			cmdPort = 8000
		}
		httpPort := res.HttpPort
		if httpPort == 0 {
			httpPort = 80
		}
		appendPortUnique(dev, cmdPort)
		appendPortUnique(dev, httpPort)
		appendServiceUnique(dev, models.ServiceInfo{
			Type:        "HTTP",
			Port:        httpPort,
			Description: "海康 Web 管理页面",
			ActionURL:   fmt.Sprintf("http://%s:%d/", res.IP, httpPort),
		})
	})

	if e.progressCallback != nil {
		e.progressCallback(ProgressInfo{Device: dev})
	}
}

// mergeONVIFResult 聚合 ONVIF / WS-Discovery 探针回包
func (e *Engine) mergeONVIFResult(res *ONVIFProbeResult) {
	if res == nil || !e.shouldAcceptDiscoveredIP(res.FromIP) {
		return
	}

	dev := e.registry.Update(res.FromIP, func(dev *models.Device) {
		dev.Status = "在线"
		dev.Subnet = ipToSubnetLabel(res.FromIP)
		dev.IsCrossSubnet = !e.isLocalSubnet(res.FromIP)
		if dev.DiscoverySource == "" || dev.DiscoverySource == "ARP" {
			dev.DiscoverySource = "ONVIF 广播"
		}

		// 区分摄像头与通用 WS-Discovery 设备
		lowerTypes := strings.ToLower(res.Types + " " + res.Scopes)
		if strings.Contains(lowerTypes, "video") || strings.Contains(lowerTypes, "onvif") || strings.Contains(lowerTypes, "nvt") || strings.Contains(lowerTypes, "ipc") {
			dev.DeviceType = "网络摄像头"
			dev.OS = "Embedded Linux (IPC)"
		} else if dev.DeviceType == "" || dev.DeviceType == "通用网络设备" {
			dev.DeviceType = "WS-Discovery 网络设备"
		}

		// 硬件 ARP/L2 拿到的 MAC 置信度为 3，ONVIF UUID 推断 MAC 置信度为 1，绝不覆盖硬件真 MAC
		if res.MAC != "" {
			e.applyMAC(dev, res.MAC, 1)
		} else if res.UUID != "" {
			if extracted := ExtractMACFromUUID(res.UUID); extracted != "" {
				e.applyMAC(dev, extracted, 1)
			}
		}
		if cached := e.lookupARPMAC(res.FromIP); cached != "" {
			e.applyMAC(dev, cached, 3)
		}

		appendPortUnique(dev, WSDiscoveryPort)

		vendor, model := IdentifyVendor(res.Scopes, "", "", dev.OpenPorts)
		if dev.Manufacturer == "未知" || dev.Manufacturer == "" {
			if vendor != "未知/通用设备" && vendor != "" {
				dev.Manufacturer = vendor
			} else if dev.MAC != "" {
				if v := oui.Lookup(dev.MAC); v != "" {
					dev.Manufacturer = v
				}
			}
		}

		if model != "" && (dev.Name == "-" || dev.Name == "") {
			dev.Name = model
		}

		if res.XAddrs != "" {
			appendServiceUnique(dev, models.ServiceInfo{
				Type:        "ONVIF",
				Port:        3702,
				Description: "ONVIF 设备服务端点",
				ActionURL:   res.XAddrs,
				Banner:      res.Types,
			})
		}
	})

	if e.progressCallback != nil {
		e.progressCallback(ProgressInfo{Device: dev})
	}
}

func appendPortUnique(dev *models.Device, port int) {
	for _, p := range dev.OpenPorts {
		if p == port {
			return
		}
	}
	dev.OpenPorts = append(dev.OpenPorts, port)
}

func appendServiceUnique(dev *models.Device, svc models.ServiceInfo) {
	for _, s := range dev.Services {
		if s.Type == svc.Type && s.Port == svc.Port {
			return
		}
	}
	dev.Services = append(dev.Services, svc)
}

// buildL2CrossSubnetTargets 收集所有需要通过 Npcap 二层 Raw ARP 穿透探测的跨网段 IP
func (e *Engine) buildL2CrossSubnetTargets() []string {
	var list []string
	seen := make(map[string]bool)

	// 1. 用户明确输入的跨网段目标 IP
	for _, ip := range e.config.Targets {
		if !e.isLocalSubnet(ip) && !seen[ip] {
			seen[ip] = true
			list = append(list, ip)
		}
	}

	// 2. 开启“跨网段自动发现”时，自动追加未在本机子网内的常见出厂/安防网段 (192.168.1.x / 192.168.16.x)
	// 使电脑位于 16.x 时无需输入即可直接搜出 1.x，电脑位于 1.x 时无需输入即可直接搜出 16.x！
	if e.config.EnableCrossSubnet {
		autoSubnets := []string{"192.168.1.1-192.168.1.254", "192.168.16.1-192.168.16.254"}
		for _, rng := range autoSubnets {
			ips, err := ParseTargets(rng)
			if err != nil {
				continue
			}
			for _, ip := range ips {
				if !e.isLocalSubnet(ip) && !seen[ip] {
					seen[ip] = true
					list = append(list, ip)
				}
			}
		}
	}

	return list
}

// mergeL2Event 聚合 Npcap 二层 Raw ARP 与 Raw ONVIF 穿透捕获到的跨网段设备
func (e *Engine) mergeL2Event(ev L2DiscoveredEvent) {
	if !e.shouldAcceptDiscoveredIP(ev.IP) {
		return
	}

	// 若带有 Raw ONVIF 详细响应，先融合 ONVIF 信息（型号、服务端口等）
	if ev.ONVIF != nil {
		e.mergeONVIFResult(ev.ONVIF)
	}

	dev := e.registry.Update(ev.IP, func(dev *models.Device) {
		dev.Status = "在线"
		dev.Subnet = ipToSubnetLabel(ev.IP)
		dev.IsCrossSubnet = !e.isLocalSubnet(ev.IP)
		if ev.DiscoverySource != "" {
			// 优先级: L2 ONVIF 穿透 > L2 ARP 穿透 > L2 被动嗅探
			if dev.DiscoverySource == "" ||
				dev.DiscoverySource == "L2 被动嗅探" ||
				(dev.DiscoverySource == "L2 ARP 穿透" && ev.DiscoverySource == "L2 ONVIF 穿透") {
				dev.DiscoverySource = ev.DiscoverySource
			}
		}
		if ev.MAC != "" {
			e.applyMAC(dev, ev.MAC, 3)
		}
		if dev.MAC != "" && (dev.Manufacturer == "" || dev.Manufacturer == "未知") {
			if v := oui.Lookup(dev.MAC); v != "" {
				dev.Manufacturer = v
			}
		}
	})

	if e.progressCallback != nil {
		e.progressCallback(ProgressInfo{Device: dev})
	}
}

// sortDevicesByIP 按 IPv4 数值升序排序
func sortDevicesByIP(devices []*models.Device) {
	sort.Slice(devices, func(i, j int) bool {
		ipA := net.ParseIP(devices[i].IP).To4()
		ipB := net.ParseIP(devices[j].IP).To4()
		if ipA != nil && ipB != nil {
			return bytes.Compare(ipA, ipB) < 0
		}
		return devices[i].IP < devices[j].IP
	})
}
