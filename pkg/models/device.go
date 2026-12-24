package models

import "sync"

// ServiceInfo 设备开放的具体服务详情（对标 Advanced IP Scanner 展开子项）
type ServiceInfo struct {
	Type        string `json:"type"`        // 服务类型: HTTP, HTTPS, RDP, SMB, RTSP, ONVIF, SSH, FTP, SSDP 等
	Port        int    `json:"port"`        // 端口号
	Description string `json:"description"` // 描述: "Web 管理页面", "远程桌面", "Windows 共享文件夹", "RTSP 视频流"
	ActionURL   string `json:"action_url"`  // 操作链接: http://..., rdp://..., \\..., rtsp://...
	Banner      string `json:"banner"`      // 服务 Banner / 标题
}

// Device 完整设备信息（支持同网段与跨网段物理二层穿透资产展示）
type Device struct {
	IP              string        `json:"ip"`               // IP 地址
	Subnet          string        `json:"subnet"`           // 所属 C 段标识 (如 192.168.16.x)
	IsCrossSubnet   bool          `json:"is_cross_subnet"`  // 是否为跨网段发现的设备 (与本机不在同一子网)
	DiscoverySource string        `json:"discovery_source"` // 发现来源 (如 ARP / ONVIF / 海康 SADP / 大华 DHIP / 雄迈 / SSDP / mDNS)
	Status          string        `json:"status"`           // 状态: 在线 / 离线
	Name            string        `json:"name"`             // 主机名/计算机名/设备型号
	Workgroup       string        `json:"workgroup"`        // 工作组 / 域 (NetBIOS)
	User            string        `json:"user"`             // 用户名
	Manufacturer    string        `json:"manufacturer"`     // 制造商 (OUI 官方库或协议识别)
	MAC             string        `json:"mac"`              // MAC 物理地址 (格式: AA:BB:CC:DD:EE:FF)
	DeviceType      string        `json:"device_type"`      // 设备类型: 网络摄像头、Windows主机、路由器/网关等
	OS              string        `json:"os"`               // 推断的操作系统
	OpenPorts       []int         `json:"open_ports"`       // 开放端口列表
	Services        []ServiceInfo `json:"services"`         // 开放的服务树形列表
	LatencyMs       int64         `json:"latency_ms"`       // 响应延迟 (毫秒)
	Comment         string        `json:"comment"`          // 备注
	IsExpanded      bool          `json:"is_expanded"`      // 界面是否展开
}

// DeviceRegistry 并发安全设备注册表
type DeviceRegistry struct {
	mu      sync.RWMutex
	devices map[string]*Device
}

// NewDeviceRegistry 创建设备注册表
func NewDeviceRegistry() *DeviceRegistry {
	return &DeviceRegistry{
		devices: make(map[string]*Device),
	}
}

// Update 并发安全地创建或更新设备记录，并返回快照副本
func (r *DeviceRegistry) Update(ip string, fn func(dev *Device)) *Device {
	r.mu.Lock()
	defer r.mu.Unlock()

	dev, exists := r.devices[ip]
	if !exists {
		dev = &Device{
			IP:           ip,
			Status:       "在线",
			Name:         "-",
			Manufacturer: "未知",
			DeviceType:   "通用网络设备",
			OpenPorts:    make([]int, 0),
			Services:     make([]ServiceInfo, 0),
		}
		r.devices[ip] = dev
	}

	if fn != nil {
		fn(dev)
	}

	return cloneDevice(dev)
}

// GetOrAdd 获取或创建设备记录
func (r *DeviceRegistry) GetOrAdd(ip string) *Device {
	r.mu.Lock()
	defer r.mu.Unlock()

	if dev, exists := r.devices[ip]; exists {
		return dev
	}
	dev := &Device{
		IP:           ip,
		Status:       "在线",
		Name:         "-",
		Manufacturer: "未知",
		DeviceType:   "通用网络设备",
		OpenPorts:    make([]int, 0),
		Services:     make([]ServiceInfo, 0),
	}
	r.devices[ip] = dev
	return dev
}

// GetIfExists 如果已存在则返回副本，不存在返回 nil
func (r *DeviceRegistry) GetIfExists(ip string) *Device {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if dev, ok := r.devices[ip]; ok {
		return cloneDevice(dev)
	}
	return nil
}

// GetAll 获取当前所有设备列表副本
func (r *DeviceRegistry) GetAll() []*Device {
	r.mu.RLock()
	defer r.mu.RUnlock()

	list := make([]*Device, 0, len(r.devices))
	for _, dev := range r.devices {
		list = append(list, cloneDevice(dev))
	}
	return list
}

// Count 获取已发现设备总数
func (r *DeviceRegistry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.devices)
}

func cloneDevice(d *Device) *Device {
	if d == nil {
		return nil
	}
	cp := *d
	cp.OpenPorts = append([]int(nil), d.OpenPorts...)
	cp.Services = append([]ServiceInfo(nil), d.Services...)
	return &cp
}
