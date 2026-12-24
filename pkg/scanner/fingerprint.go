package scanner

import (
	"fmt"
	"strings"
)

// IdentifyVendor 根据设备的多维度真实信息（Scopes、Server Banner、HTML标题等）推断厂商和型号
// 注意：绝不单凭端口号武断判定厂商，防止虚拟网卡假握手误判
func IdentifyVendor(scopes, banner, title string, openPorts []int) (vendor string, model string) {
	lowerText := strings.ToLower(fmt.Sprintf("%s %s %s", scopes, banner, title))
	trimmed := strings.TrimSpace(lowerText)

	// 1. 海康威视 (Hikvision / EZVIZ 萤石)
	if strings.Contains(trimmed, "hikvision") || strings.Contains(trimmed, "ezviz") ||
		strings.Contains(trimmed, "hik-") || strings.Contains(trimmed, "ds-2c") ||
		strings.Contains(trimmed, "ds-2d") || strings.Contains(trimmed, "ds-7") {
		vendor = "海康威视 (Hikvision)"
	} else if strings.Contains(trimmed, "dahua") || strings.Contains(trimmed, "dh-") ||
		strings.Contains(trimmed, "general_") || strings.Contains(trimmed, "imou") {
		// 2. 大华 (Dahua / IMOU 乐橙)
		vendor = "大华股份 (Dahua)"
	} else if strings.Contains(trimmed, "uniview") || strings.Contains(trimmed, "dss-rtsp") ||
		strings.Contains(trimmed, "unv") {
		// 3. 宇视科技 (Uniview)
		vendor = "宇视科技 (Uniview)"
	} else if strings.Contains(trimmed, "tiandy") {
		// 4. 天地伟业 (Tiandy)
		vendor = "天地伟业 (Tiandy)"
	} else if strings.Contains(trimmed, "xiongmai") || strings.Contains(trimmed, "xm_") ||
		strings.Contains(trimmed, "netsurveillance") {
		// 5. 雄迈 (Xiongmai)
		vendor = "雄迈技术 (Xiongmai)"
	} else if strings.Contains(trimmed, "axis") {
		// 6. 安讯士 (Axis)
		vendor = "安讯士 (Axis)"
	} else if strings.Contains(trimmed, "tp-link") || strings.Contains(trimmed, "tplink") {
		// 7. 普联 (TP-LINK)
		vendor = "TP-LINK"
	} else if strings.Contains(trimmed, "cisco") {
		vendor = "思科 (Cisco)"
	} else if strings.Contains(trimmed, "huawei") {
		vendor = "华为 (Huawei)"
	} else if strings.Contains(trimmed, "h3c") {
		vendor = "华三 (H3C)"
	} else {
		vendor = ""
	}

	// 提取型号（主要从 Scopes 里的 hardware 字段提取）
	model = extractModelFromScopes(scopes)
	if model == "" {
		model = extractModelFromText(lowerText)
	}

	return vendor, model
}

// extractModelFromScopes 从 ONVIF Scopes 字符串提取型号
// 常见 Scopes: onvif://www.onvif.org/hardware/DS-2CD2T46WD-I8 onvif://www.onvif.org/name/HIKVISION ...
func extractModelFromScopes(scopes string) string {
	if scopes == "" {
		return ""
	}
	parts := strings.Fields(scopes)
	for _, p := range parts {
		if strings.Contains(p, "/hardware/") {
			idx := strings.Index(p, "/hardware/")
			val := p[idx+len("/hardware/"):]
			if val != "" {
				return val
			}
		}
		if strings.Contains(p, "/name/") {
			idx := strings.Index(p, "/name/")
			val := p[idx+len("/name/"):]
			if val != "" {
				return val
			}
		}
	}
	return ""
}

// extractModelFromText 辅助提取
func extractModelFromText(text string) string {
	// 如果包含常见的摄像机前缀
	words := strings.Fields(text)
	for _, w := range words {
		wUpper := strings.ToUpper(w)
		if strings.HasPrefix(wUpper, "DS-") || strings.HasPrefix(wUpper, "DH-") ||
			strings.HasPrefix(wUpper, "IPC-") || strings.HasPrefix(wUpper, "TL-") {
			return strings.Trim(w, ",;\"'()")
		}
	}
	return ""
}

// GetPortDescription 获取端口在安防网络中的常见作用
func GetPortDescription(port int) string {
	switch port {
	case 80:
		return "HTTP Web管理"
	case 554:
		return "RTSP视频流"
	case 3702:
		return "ONVIF发现(UDP)"
	case 8000:
		return "海康威视私有SDK控制"
	case 8080, 8899, 81:
		return "备用Web管理"
	case 37777:
		return "大华私有SDK控制"
	case 34567:
		return "雄迈私有SDK控制"
	default:
		return "未知服务"
	}
}
