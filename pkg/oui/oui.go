package oui

import (
	"bufio"
	"bytes"
	_ "embed"
	"strconv"
	"strings"
	"sync"
)

//go:embed mac_interval_tree.txt
var ouiRawData []byte

var (
	oui36Map map[string]string // 36位 MA-S (前 9 位十六进制)
	oui28Map map[string]string // 28位 MA-M (前 7 位十六进制)
	oui24Map map[string]string // 24位 MA-L (前 6 位十六进制)
	ouiOnce  sync.Once
)

// extraOUI 补充 2022 年之后新分配的常见国内/消费级硬件 OUI 前缀（24位 MA-L）
var extraOUI = map[string]string{
	"9C4782": "TP-LINK Technologies Co.,Ltd.",
	"B4B024": "TP-LINK Technologies Co.,Ltd.",
	"D807B6": "TP-LINK Technologies Co.,Ltd.",
	"54A703": "TP-LINK Technologies Co.,Ltd.",
	"E4D332": "TP-LINK Technologies Co.,Ltd.",
	"C056E3": "Hangzhou Hikvision Digital Technology Co.,Ltd.",
	"4C11BF": "Zhejiang Dahua Technology Co.,Ltd.",
	"38AF29": "Zhejiang Uniview Technologies Co.,Ltd.",
}

// initDB 按 IEEE 三级前缀规范 (36位 MA-S > 28位 MA-M > 24位 MA-L) 构建 O(1) 精确查找表
func initDB() {
	oui36Map = make(map[string]string, 5000)
	oui28Map = make(map[string]string, 1000)
	oui24Map = make(map[string]string, 50000)

	scanner := bufio.NewScanner(bytes.NewReader(ouiRawData))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if len(line) < 13 {
			continue
		}

		endHex := strings.ToUpper(line[0:12])
		vendor := strings.TrimSpace(line[12:])
		if vendor == "" {
			continue
		}

		switch {
		case strings.HasSuffix(endHex, "FFFFFF"):
			prefix := endHex[:6]
			if _, exists := oui24Map[prefix]; !exists {
				oui24Map[prefix] = vendor
			}
		case strings.HasSuffix(endHex, "FFFFF"):
			prefix := endHex[:7]
			if _, exists := oui28Map[prefix]; !exists {
				oui28Map[prefix] = vendor
			}
		case strings.HasSuffix(endHex, "FFF"):
			prefix := endHex[:9]
			if _, exists := oui36Map[prefix]; !exists {
				oui36Map[prefix] = vendor
			}
		}
	}
}

// Lookup 根据 MAC 地址按最精确前缀优先 (36位 MA-S -> 28位 MA-M -> 24位 MA-L -> 补充表) 查询制造商名称
// 支持 AA:BB:CC:DD:EE:FF、AA-BB-CC-DD-EE-FF、AABBCCDDEEFF 等格式
func Lookup(mac string) string {
	ouiOnce.Do(initDB)

	clean := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(mac), ":", ""), "-", ""), ".", ""))
	if len(clean) != 12 {
		return ""
	}

	macVal, err := strconv.ParseUint(clean, 16, 64)
	if err != nil || macVal == 0 || macVal == 0xFFFFFFFFFFFF {
		return ""
	}

	// 1. 优先匹配 36 位 MA-S 精细前缀
	if v, ok := oui36Map[clean[:9]]; ok {
		return v
	}
	// 2. 次优先匹配 28 位 MA-M 前缀
	if v, ok := oui28Map[clean[:7]]; ok {
		return v
	}
	// 3. 匹配标准 24 位 MA-L OUI 前缀
	if v, ok := oui24Map[clean[:6]]; ok {
		return v
	}
	// 4. 兜底查询近年新增常见前缀表
	if v, ok := extraOUI[clean[:6]]; ok {
		return v
	}
	return ""
}
