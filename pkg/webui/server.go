package webui

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"camfinder/pkg/models"
	"camfinder/pkg/scanner"
)

//go:embed index.html
var indexHTML []byte

//go:embed favicon.ico
var faviconICO []byte

type ScanState struct {
	mu        sync.RWMutex
	IsRunning bool             `json:"is_running"`
	Completed int              `json:"completed"`
	Total     int              `json:"total"`
	Devices   []*models.Device `json:"devices"`
}

var globalState = &ScanState{
	Devices: make([]*models.Device, 0),
}

var (
	scanCancelFunc context.CancelFunc
	scanMutex      sync.Mutex
)

// ScanRequest 前端提交参数
type ScanRequest struct {
	Targets     string `json:"targets"`
	Concurrency int    `json:"concurrency"`
	TimeoutMs   int    `json:"timeout_ms"`
	CrossSubnet *bool  `json:"cross_subnet"` // 是否开启跨网段二层穿透发现 (默认 true)
}

// ActionRequest 本地操作调用（如远程桌面、打开共享）
type ActionRequest struct {
	Action string `json:"action"` // rdp, smb, ping, browser
	IP     string `json:"ip"`
	URL    string `json:"url"`
}

// StartServer 启动内置服务
func StartServer(port int, autoOpen bool) error {
	mux := http.NewServeMux()

	// 首页静态页面
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexHTML)
	})

	// 图标服务
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/x-icon")
		_, _ = w.Write(faviconICO)
	})

	// 获取本机活动网段及快速扫描范围
	mux.HandleFunc("/api/subnets", func(w http.ResponseWriter, r *http.Request) {
		subnets, err := scanner.GetLocalSubnets()
		if err != nil {
			subnets = []string{}
		}

		// 生成 Advanced IP Scanner 风格的默认 IP 范围 (如 192.168.1.1-254)
		var defaultRanges []string
		for _, sub := range subnets {
			ips, err := scanner.ParseTargets(sub)
			if err == nil && len(ips) > 0 {
				defaultRanges = append(defaultRanges, fmt.Sprintf("%s-%s", ips[0], ips[len(ips)-1]))
			}
		}

		// 获取本机物理网卡 IPv4 地址与 Npcap 二层引擎状态用于前端状态条展示
		physIPs := scanner.GetPhysicalIPs()
		var localIPStrs []string
		for _, p := range physIPs {
			localIPStrs = append(localIPStrs, p.String())
		}
		npcapReady, npcapDesc := scanner.FormatL2StatusDesc()
		localInstaller := ""
		if p := findLocalNpcapInstaller(); p != "" {
			localInstaller = filepath.Base(p)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"subnets":               subnets,
			"ranges":                defaultRanges,
			"local_ips":             localIPStrs,
			"npcap_ready":           npcapReady,
			"npcap_desc":            npcapDesc,
			"local_npcap_installer": localInstaller,
		})
	})

	// 本地一键联动安装 Npcap 驱动（优先拉起同目录 npcap-*.exe 安装向导，未找到则打开官方下载页）
	mux.HandleFunc("/api/install-npcap", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "仅支持 POST", http.StatusMethodNotAllowed)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		if ok, desc := scanner.FormatL2StatusDesc(); ok {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status":  "already_ready",
				"message": desc,
			})
			return
		}

		installerPath := findLocalNpcapInstaller()
		if installerPath != "" && runtime.GOOS == "windows" {
			// 通过 PowerShell Start-Process -Verb RunAs 触发标准 UAC 安装向导
			cmd := exec.Command("powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command",
				fmt.Sprintf(`Start-Process -FilePath '%s' -Verb RunAs`, strings.ReplaceAll(installerPath, "'", "''")))
			if err := cmd.Start(); err != nil {
				// 若用户取消或异常，回退普通启动
				_ = exec.Command("cmd", "/c", "start", "", installerPath).Start()
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status": "launched_local",
				"file":   filepath.Base(installerPath),
			})
			return
		}

		// 未找到同目录安装包时打开 Npcap 官网下载页
		const downloadURL = "https://npcap.com/#download"
		openFallbackBrowser(downloadURL)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status": "opened_web",
			"url":    downloadURL,
		})
	})

	// 启动扫描
	mux.HandleFunc("/api/scan", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "仅支持 POST", http.StatusMethodNotAllowed)
			return
		}

		scanMutex.Lock()
		defer scanMutex.Unlock()

		if globalState.IsRunning {
			http.Error(w, "扫描任务正在进行中", http.StatusConflict)
			return
		}

		var req ScanRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "参数格式错误", http.StatusBadRequest)
			return
		}

		ips, err := scanner.ParseTargets(req.Targets)
		if err != nil || len(ips) == 0 {
			http.Error(w, fmt.Sprintf("解析目标网段失败: %v", err), http.StatusBadRequest)
			return
		}

		globalState.mu.Lock()
		globalState.IsRunning = true
		globalState.Completed = 0
		globalState.Total = len(ips)
		globalState.Devices = make([]*models.Device, 0)
		globalState.mu.Unlock()

		ctx, cancel := context.WithCancel(context.Background())
		scanCancelFunc = cancel

		timeout := time.Duration(req.TimeoutMs) * time.Millisecond
		if timeout <= 0 {
			timeout = 800 * time.Millisecond
		}
		concurrency := req.Concurrency
		if concurrency <= 0 {
			concurrency = 150
		}

		// 构建本次用户指定扫描的目标 IP 集合 (严格对标 Advanced IP Scanner 行为，搜什么网段就只显示什么网段)
		targetMap := make(map[string]bool)
		for _, ip := range ips {
			targetMap[ip] = true
		}

		// 收集本机所有 IP，杜绝将本机自身当成外接摄像头加入扫描结果
		localIPMap := make(map[string]bool)
		localIPMap["127.0.0.1"] = true
		for _, ip := range scanner.GetPhysicalIPs() {
			localIPMap[ip.String()] = true
		}

		enableCrossSubnet := true
		if req.CrossSubnet != nil {
			enableCrossSubnet = *req.CrossSubnet
		}

		subnets, _ := scanner.GetLocalSubnets()
		cfg := scanner.ScanConfig{
			Targets:           ips,
			Timeout:           timeout,
			Concurrency:       concurrency,
			EnableONVIF:       true,
			EnablePorts:       true,
			EnableCrossSubnet: enableCrossSubnet,
			LocalCIDRs:        subnets,
		}

		engine := scanner.NewEngine(cfg)

		// 设备准入判断：排除本机 IP；开启跨网段二层发现时放行二层广播真实发现的其他网段设备
		acceptDevice := func(d *models.Device) bool {
			if d == nil || localIPMap[d.IP] {
				return false
			}
			if targetMap[d.IP] {
				return true
			}
			return enableCrossSubnet
		}

		go func() {
			defer func() {
				cancel()
				globalState.mu.Lock()
				globalState.IsRunning = false
				globalState.mu.Unlock()
			}()

			allFound, _ := engine.Run(ctx, func(info scanner.ProgressInfo) {
				globalState.mu.Lock()
				if info.Total > 0 {
					globalState.Completed = info.Completed
					globalState.Total = info.Total
				}
				if acceptDevice(info.Device) {
					exists := false
					for i, d := range globalState.Devices {
						if d.IP == info.Device.IP {
							globalState.Devices[i] = info.Device
							exists = true
							break
						}
					}
					if !exists {
						globalState.Devices = append(globalState.Devices, info.Device)
					}
				}
				globalState.mu.Unlock()
			})

			// 扫描结束收尾：用引擎最终丰富并排序后的列表同步状态
			globalState.mu.Lock()
			finalList := make([]*models.Device, 0, len(allFound))
			for _, d := range allFound {
				if acceptDevice(d) {
					finalList = append(finalList, d)
				}
			}
			globalState.Devices = finalList
			globalState.mu.Unlock()
		}()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": "started", "total": len(ips)})
	})

	// 停止扫描
	mux.HandleFunc("/api/stop", func(w http.ResponseWriter, r *http.Request) {
		scanMutex.Lock()
		if scanCancelFunc != nil {
			scanCancelFunc()
		}
		globalState.mu.Lock()
		globalState.IsRunning = false
		globalState.mu.Unlock()
		scanMutex.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": "stopped"})
	})

	// 获取实时状态
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		globalState.mu.RLock()
		defer globalState.mu.RUnlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(globalState)
	})

	// Windows 本地原生操作联动 (RDP, 共享文件夹, Ping)
	mux.HandleFunc("/api/launch", func(w http.ResponseWriter, r *http.Request) {
		var req ActionRequest
		_ = json.NewDecoder(r.Body).Decode(&req)

		if runtime.GOOS == "windows" {
			switch req.Action {
			case "rdp":
				_ = exec.Command("mstsc", fmt.Sprintf("/v:%s", req.IP)).Start()
			case "smb":
				_ = exec.Command("explorer", fmt.Sprintf("\\\\%s", req.IP)).Start()
			case "ping":
				_ = exec.Command("cmd", "/c", "start", "cmd", "/k", fmt.Sprintf("ping %s -t", req.IP)).Start()
			case "cmd":
				_ = exec.Command("cmd", "/c", "start", "cmd").Start()
			}
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"success": true})
	})

	// 退出服务接口 (前端窗口关闭时调用)
	mux.HandleFunc("/api/exit", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		go func() {
			time.Sleep(500 * time.Millisecond)
			os.Exit(0)
		}()
	})

	// 心跳保活接口 (记录最近活跃时间)
	var lastActiveTime int64 = time.Now().Unix()
	mux.HandleFunc("/api/ping", func(w http.ResponseWriter, r *http.Request) {
		atomic.StoreInt64(&lastActiveTime, time.Now().Unix())
		w.WriteHeader(http.StatusOK)
	})

	// 后台巡检协程：若连续 60 秒没有任何前端活跃心跳，自动退出后台进程
	go func() {
		for {
			time.Sleep(5 * time.Second)
			last := atomic.LoadInt64(&lastActiveTime)
			if time.Now().Unix()-last > 60 {
				os.Exit(0)
			}
		}
	}()

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		listener, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
	}

	actualPort := listener.Addr().(*net.TCPAddr).Port
	url := fmt.Sprintf("http://127.0.0.1:%d", actualPort)
	fmt.Printf("\n=======================================================\n")
	fmt.Printf(" [IP搜索工具AI测试版] 应用程序启动成功: %s\n", url)
	fmt.Printf(" 物理以太网二层全网穿透 · 智能摄像头与主机设备识别\n")
	fmt.Printf("=======================================================\n\n")

	if autoOpen {
		go func() {
			time.Sleep(300 * time.Millisecond)
			launchApp(url)
		}()
	}

	return http.Serve(listener, mux)
}

// launchApp 以独立的桌面应用窗口形式启动界面 (优先使用系统内置 Edge/Chrome 应用模式)
func launchApp(url string) {
	if runtime.GOOS != "windows" {
		openFallbackBrowser(url)
		return
	}

	// 常见 Edge / Chrome 安装路径
	candidates := []string{
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
		os.Getenv("LOCALAPPDATA") + `\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
		os.Getenv("LOCALAPPDATA") + `\Google\Chrome\Application\chrome.exe`,
	}

	for _, browserPath := range candidates {
		if _, err := os.Stat(browserPath); err == nil {
			// 以原生 APP 独立窗口启动，不显示地址栏与多余控件，拥有原生客户端视效
			appArg := fmt.Sprintf("--app=%s", url)
			cmd := exec.Command(browserPath, appArg, "--window-size=1320,860", "--window-position=80,60")
			if err := cmd.Start(); err == nil {
				return
			}
		}
	}

	// 若未找到 Edge/Chrome，使用系统常规默认浏览器兜底
	openFallbackBrowser(url)
}

// findLocalNpcapInstaller 在程序同目录或当前工作目录查找本地附带的 Npcap 安装程序 (如 npcap-1.90.exe)
func findLocalNpcapInstaller() string {
	var searchDirs []string
	if exePath, err := os.Executable(); err == nil {
		searchDirs = append(searchDirs, filepath.Dir(exePath))
	}
	if cwd, err := os.Getwd(); err == nil {
		searchDirs = append(searchDirs, cwd)
	}

	var candidates []string
	seen := make(map[string]bool)
	for _, dir := range searchDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			lname := strings.ToLower(entry.Name())
			if strings.HasPrefix(lname, "npcap") && strings.HasSuffix(lname, ".exe") {
				full := filepath.Join(dir, entry.Name())
				if !seen[full] {
					seen[full] = true
					candidates = append(candidates, full)
				}
			}
		}
	}

	if len(candidates) == 0 {
		return ""
	}
	// 按名称降序优先选择版本号最新的安装包
	sort.Slice(candidates, func(i, j int) bool {
		return filepath.Base(candidates[i]) > filepath.Base(candidates[j])
	})
	return candidates[0]
}

// openFallbackBrowser 调用系统默认浏览器打开 URL
func openFallbackBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

