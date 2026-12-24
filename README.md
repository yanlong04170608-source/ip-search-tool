# IP搜索工具AI测试版 (CamFinder)

面向 Windows 局域网运维与安防调试的轻量级桌面网络资产发现工具。支持**免修改本机网卡 IP** 的物理二层跨网段设备发现，快速识别同一交换机或直连链路下任意网段设备的 **IP、物理 MAC、厂商、型号与开放服务**。

---

## 核心特性

- **免改本机 IP 的 L2 二层跨网段引擎**：内置纯 Go 动态加载 **Npcap** 二层原始帧驱动（Raw ARP + Raw ONVIF 穿透，支持反向 ARP 自动应答），全程不修改电脑网卡 IP、子网掩码或路由表，同时绕过代理 TUN 虚拟网卡劫持。
- **8 大物理二层发现协议全覆盖**：
  - ONVIF / WS-Discovery（UDP 3702，兼容设备主动 Hello 通告）
  - 海康威视 SADP（UDP 37020）
  - 大华股份 DHIP（32 字节标准帧头 + UDP 37810 组播）
  - 雄迈 / 巨峰（UDP 34569，兼容小端十六进制 IP 解析）
  - TP-Link 商用安防 IPC（UDP 20000 / 20002）
  - SSDP / UPnP（UDP 1900，支持 IPv6 EUI-64 还原物理 MAC）
  - mDNS / Bonjour（UDP 5353）与 NetBIOS 广播（UDP 137）
- **5.3 万条 IEEE 精确 OUI 厂商库与 3 级 MAC 保护**：
  - 内嵌官方 IEEE 区间库，按 **36 位 MA-S → 28 位 MA-M → 24 位 MA-L → 常见新前缀** 三级精确匹配。
  - 严格校验合法单播 MAC 并拦截 UUID v4 伪造 MAC，采用 3 级置信度策略（硬件 ARP / L2 / SADP / NetBIOS > EUI-64 > ONVIF UUID）。
- **现代化暗夜桌面 APP 体验**：
  - 前端页面、应用图标与 OUI 数据库全部内嵌至单个 `.exe`，免安装、零运行依赖、无黑框弹窗。
  - 支持 **跨网段自动发现开关**、全部 / 本机段 / 跨网段 / 摄像头一键筛选、列头排序、任意格式 MAC 过滤、IP/MAC 一键复制与设备服务详情展开。
  - **本地 Npcap 一键联动安装与免重启热激活**：检测到未安装 Npcap 时，点击界面右上角提示即可拉起同目录安装包，装完自动热激活无需重启软件。

---

## 分发与使用方式

### 1. 直接使用 / 分发给其他电脑（推荐）

从本仓库 **Releases** 下载以下两个文件并放在**同一个文件夹**即可：

- `IP搜索工具AI测试版.exe`（主程序，已内嵌全部界面资源与 OUI 厂商库）
- `npcap-1.90.exe`（Npcap 官方驱动安装包，供未安装驱动的电脑一键安装启用 L2 全网段穿透）

> 若目标电脑已安装过 Npcap / Wireshark / Nmap，仅需单个 `IP搜索工具AI测试版.exe` 即可直接双击运行。

### 2. 命令行 (CLI) 模式

```powershell
# 扫描指定网段（支持范围、CIDR 与逗号分隔）
.\IP搜索工具AI测试版.exe -targets "192.168.1.1-254, 192.168.16.1-254"

# 可选参数：-c 并发数，-timeout 超时毫秒，-o 导出CSV，-port Web端口，-no-browser 无窗口启动
```

---

## 从源码测试与编译

```powershell
# 静态检查与单元测试
go vet ./...
go test -v ./...

# 编译独立无黑框 Windows 桌面程序
go build -ldflags="-H windowsgui -s -w" -o "IP搜索工具AI测试版.exe" .
```
