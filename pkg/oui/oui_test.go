package oui

import (
	"strings"
	"testing"
)

func TestOUIPreciseIntervalLookup(t *testing.T) {
	cases := []struct {
		mac      string
		expected string
	}{
		// 1. 常规 24位 MA-L 匹配（支持冒号/横杠/无分隔符/大小写）
		{"8C:EC:4B:CF:A2:7C", "Dell Inc."},
		{"8c-ec-4b-cf-a2-7c", "Dell Inc."},
		{"8cec4bcfa27c", "Dell Inc."},
		// 2. 36位 MA-S 精细区间匹配（验证修复 0050C2 冲突覆盖漏洞）
		{"00:50:C2:00:01:23", "T.L.S. Corp."},
		{"00:50:C2:00:34:56", "Microsoft"},
		{"00:50:C2:00:C1:11", "Vbrick Systems Inc."},
		// 3. 补充新 OUI 表匹配
		{"9C:47:82:34:C5:52", "TP-LINK"},
		// 4. 非法 MAC 与广播/全零拦截
		{"00:00:00:00:00:00", ""},
		{"FF:FF:FF:FF:FF:FF", ""},
		{"not-a-mac", ""},
		{"00:11:22", ""},
	}

	for _, c := range cases {
		got := Lookup(c.mac)
		if c.expected == "" {
			if got != "" {
				t.Errorf("Lookup(%q) 预期空，实际 %q", c.mac, got)
			}
		} else if !strings.Contains(got, c.expected) {
			t.Errorf("Lookup(%q) = %q, 预期包含 %q", c.mac, got, c.expected)
		}
	}
}
