package main

import (
	"context"
	"encoding/csv"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"camfinder/pkg/models"
	"camfinder/pkg/scanner"
	"camfinder/pkg/webui"
)

func main() {
	targetsFlag := flag.String("targets", "", "扫描目标 (支持多个网段，如: 192.168.1.1-254, 192.168.2.1-254 或 10.0.0.0/24)")
	concurrencyFlag := flag.Int("c", 150, "并发扫描协程数")
	timeoutFlag := flag.Int("timeout", 800, "单次网络探测超时 (毫秒)")
	webPortFlag := flag.Int("port", 8899, "内置 Web 控制台监听端口")
	noBrowserFlag := flag.Bool("no-browser", false, "启动 Web 控制台时不自动打开浏览器")
	outputCSVFlag := flag.String("o", "", "扫描结果导出 CSV 文件路径")
	flag.Parse()

	printBanner()

	// 命令行 CLI 模式
	if *targetsFlag != "" {
		runCLIMode(*targetsFlag, *concurrencyFlag, *timeoutFlag, *outputCSVFlag)
		return
	}

	// 默认图形 Web 控制台模式
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-sigChan
		fmt.Println("\n程序收到退出信号，正在安全关闭...")
		os.Exit(0)
	}()

	err := webui.StartServer(*webPortFlag, !*noBrowserFlag)
	if err != nil {
		fmt.Printf("启动 Web 服务失败: %v\n", err)
	}
}

func printBanner() {
	banner := `
   ______                 _______           __         
  / ____/___ _____ ___   / ____(_)___  ____/ /__  _____
 / /   / __ ` + "`" + `/ __ ` + "`" + `__ \ / /_  / / __ \/ __  / _ \/ ___/
/ /___/ /_/ / / / / / // __/ / / / / / /_/ /  __/ /    
\____/\__,_/_/ /_/ /_//_/   /_/_/ /_/\__,_/\___/_/     
   IP搜索工具AI测试版 (物理二层广播穿透 & 智能资产识别)
`
	fmt.Println(banner)
}

func runCLIMode(targetsInput string, concurrency, timeoutMs int, exportPath string) {
	fmt.Printf("[*] 解析目标范围中: %s\n", targetsInput)
	ips, err := scanner.ParseTargets(targetsInput)
	if err != nil {
		fmt.Printf("[!] 解析失败: %v\n", err)
		return
	}

	fmt.Printf("[+] 目标 IP 总计: %d 个\n", len(ips))
	fmt.Printf("[*] 正在启动并发扫描 (并发数: %d, 超时: %dms)...\n\n", concurrency, timeoutMs)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	subnets, _ := scanner.GetLocalSubnets()
	cfg := scanner.ScanConfig{
		Targets:           ips,
		Timeout:           time.Duration(timeoutMs) * time.Millisecond,
		Concurrency:       concurrency,
		EnableONVIF:       true,
		EnablePorts:       true,
		EnableCrossSubnet: true,
		LocalCIDRs:        subnets,
	}

	engine := scanner.NewEngine(cfg)
	start := time.Now()

	devices, err := engine.Run(ctx, func(info scanner.ProgressInfo) {
		fmt.Printf("\r[*] 进度: [%.1f%%] %d/%d", info.Percent, info.Completed, info.Total)
	})
	fmt.Println()

	if err != nil {
		fmt.Printf("[!] 扫描过程出错: %v\n", err)
		return
	}

	cost := time.Since(start).Round(time.Millisecond)
	fmt.Printf("\n[√] 扫描完成！耗时: %v，共发现在线设备: %d 台\n\n", cost, len(devices))

	printTable(devices)

	if exportPath != "" {
		exportCSV(exportPath, devices)
	}
}

func printTable(devices []*models.Device) {
	if len(devices) == 0 {
		fmt.Println("未发现活跃在线设备。")
		return
	}

	fmt.Printf("%-16s %-20s %-22s %-18s %-14s %-10s\n", "IP地址", "名称 (计算机/型号)", "制造商 (Manufacturer)", "MAC 地址", "设备类型", "开放服务")
	fmt.Println(strings.Repeat("-", 108))

	for _, d := range devices {
		name := d.Name
		if name == "" {
			name = "-"
		}
		if len(name) > 18 {
			name = name[:15] + "..."
		}

		vendor := d.Manufacturer
		if vendor == "" {
			vendor = "未知"
		}
		if len(vendor) > 20 {
			vendor = vendor[:17] + "..."
		}

		mac := d.MAC
		if mac == "" {
			mac = "-"
		}

		var sTypes []string
		for _, s := range d.Services {
			sTypes = append(sTypes, s.Type)
		}
		servicesStr := strings.Join(sTypes, ",")
		if len(servicesStr) > 12 {
			servicesStr = servicesStr[:10] + "..."
		}

		fmt.Printf("%-16s %-20s %-22s %-18s %-14s %-10s\n", d.IP, name, vendor, mac, d.DeviceType, servicesStr)
	}
	fmt.Println(strings.Repeat("-", 108))
}

func exportCSV(path string, devices []*models.Device) {
	f, err := os.Create(path)
	if err != nil {
		fmt.Printf("[!] 导出 CSV 失败: %v\n", err)
		return
	}
	defer f.Close()

	_, _ = f.WriteString("\xEF\xBB\xBF") // UTF-8 BOM
	w := csv.NewWriter(f)
	defer w.Flush()

	_ = w.Write([]string{"IP", "状态", "名称", "工作组", "用户", "制造商", "MAC地址", "设备类型", "操作系统", "开放端口", "开放服务"})

	for _, d := range devices {
		portsStr := make([]string, len(d.OpenPorts))
		for i, p := range d.OpenPorts {
			portsStr[i] = strconv.Itoa(p)
		}
		servicesStr := make([]string, len(d.Services))
		for i, s := range d.Services {
			servicesStr[i] = fmt.Sprintf("%s:%d", s.Type, s.Port)
		}

		_ = w.Write([]string{
			d.IP,
			d.Status,
			d.Name,
			d.Workgroup,
			d.User,
			d.Manufacturer,
			d.MAC,
			d.DeviceType,
			d.OS,
			strings.Join(portsStr, ";"),
			strings.Join(servicesStr, ";"),
		})
	}

	fmt.Printf("[+] 结果已成功导出至: %s\n", path)
}
