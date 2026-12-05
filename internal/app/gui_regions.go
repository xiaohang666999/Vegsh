//go:build windows

package app

import (
	"fmt"
	"os"
	"strings"
	"time"
)

// vpnRegionNames covers the countries VPN Gate actually serves, in the same
// Chinese the rest of the UI uses. The pool's own CountryLong is the fallback:
// a country outside this table still gets a usable row instead of a bare code.
var vpnRegionNames = map[string]string{
	"JP": "日本", "KR": "韩国", "US": "美国", "GB": "英国", "DE": "德国",
	"FR": "法国", "CA": "加拿大", "NL": "荷兰", "RU": "俄罗斯", "SG": "新加坡",
	"HK": "中国香港", "TW": "中国台湾", "TH": "泰国", "VN": "越南", "IN": "印度",
	"AU": "澳大利亚", "BR": "巴西", "TR": "土耳其", "PL": "波兰", "SE": "瑞典",
	"CH": "瑞士", "IT": "意大利", "ES": "西班牙", "MY": "马来西亚", "ID": "印度尼西亚",
	"PH": "菲律宾", "UA": "乌克兰", "RO": "罗马尼亚", "CZ": "捷克", "AT": "奥地利",
	"BE": "比利时", "DK": "丹麦", "NO": "挪威", "FI": "芬兰", "IE": "爱尔兰",
	"PT": "葡萄牙", "MX": "墨西哥", "AR": "阿根廷", "CL": "智利", "ZA": "南非",
	"EG": "埃及", "AE": "阿联酋", "IL": "以色列", "SA": "沙特阿拉伯", "KZ": "哈萨克斯坦",
	"GE": "格鲁吉亚", "MD": "摩尔多瓦", "BG": "保加利亚", "HU": "匈牙利", "GR": "希腊",
	"RS": "塞尔维亚", "HR": "克罗地亚", "SK": "斯洛伐克", "SI": "斯洛文尼亚", "LT": "立陶宛",
	"LV": "拉脱维亚", "EE": "爱沙尼亚", "IS": "冰岛", "NZ": "新西兰", "CO": "哥伦比亚",
	"PE": "秘鲁", "IR": "伊朗", "IQ": "伊拉克", "JO": "约旦", "LB": "黎巴嫩",
	"CY": "塞浦路斯", "MT": "马耳他", "LU": "卢森堡", "MO": "中国澳门", "KH": "柬埔寨",
	"MM": "缅甸", "NP": "尼泊尔", "BD": "孟加拉国", "PK": "巴基斯坦", "LK": "斯里兰卡",
	"MN": "蒙古",
}

// vpnRegionName is the dropdown label for a VPN Gate country: the Chinese name
// when known, otherwise the pool's English country name, otherwise the code.
func vpnRegionName(cc string) string {
	cc = strings.ToUpper(cc)
	if zh, ok := vpnRegionNames[cc]; ok {
		return tr(zh)
	}
	return cc
}

// vpnCountryName names one pool entry, using its CountryLong when the Chinese
// table does not know the code.
func vpnCountryName(c vpnGateCountry) string {
	if zh, ok := vpnRegionNames[c.CC]; ok {
		return tr(zh)
	}
	if c.Name != "" {
		return c.Name
	}
	return c.CC
}

// vpnCountryLabel is vpnCountryName for a code whose pool entry may not be
// loaded right now (the dropdown redraws before the first pool refresh).
func (u *natUI) vpnCountryLabel(cc string) string {
	for _, c := range u.m.vpnCountries {
		if c.CC == cc {
			return vpnCountryName(c)
		}
	}
	return vpnRegionName(cc)
}

// regionOption is one Psiphon egress country. The Chinese name is the i18n
// key; the English name doubles as the popup's second line.
type regionOption struct{ cc, zh, en string }

// psiphonRegionsFallback is the built-in egress table shown before the first
// successful Psiphon run. Afterwards the dropdown uses the live list Psiphon
// itself reports (see currentPsiphonRegions).
var psiphonRegionsFallback = []regionOption{
	{"US", "美国", "United States"},
	{"GB", "英国", "United Kingdom"},
	{"DE", "德国", "Germany"},
	{"FR", "法国", "France"},
	{"NL", "荷兰", "Netherlands"},
	{"CA", "加拿大", "Canada"},
	{"JP", "日本", "Japan"},
	{"KR", "韩国", "South Korea"},
	{"SG", "新加坡", "Singapore"},
	{"HK", "中国香港", "Hong Kong"},
	{"IN", "印度", "India"},
	{"AU", "澳大利亚", "Australia"},
}

// regionEnglishNames is the popup's second line for every country the shared
// Chinese table knows; codes outside it fall back to the code itself.
var regionEnglishNames = map[string]string{
	"JP": "Japan", "KR": "South Korea", "US": "United States", "GB": "United Kingdom", "DE": "Germany",
	"FR": "France", "CA": "Canada", "NL": "Netherlands", "RU": "Russia", "SG": "Singapore",
	"HK": "Hong Kong", "TW": "Taiwan, China", "TH": "Thailand", "VN": "Vietnam", "IN": "India",
	"AU": "Australia", "BR": "Brazil", "TR": "Turkey", "PL": "Poland", "SE": "Sweden",
	"CH": "Switzerland", "IT": "Italy", "ES": "Spain", "MY": "Malaysia", "ID": "Indonesia",
	"PH": "Philippines", "UA": "Ukraine", "RO": "Romania", "CZ": "Czechia", "AT": "Austria",
	"BE": "Belgium", "DK": "Denmark", "NO": "Norway", "FI": "Finland", "IE": "Ireland",
	"PT": "Portugal", "MX": "Mexico", "AR": "Argentina", "CL": "Chile", "ZA": "South Africa",
	"EG": "Egypt", "AE": "United Arab Emirates", "IL": "Israel", "SA": "Saudi Arabia", "KZ": "Kazakhstan",
	"GE": "Georgia", "MD": "Moldova", "BG": "Bulgaria", "HU": "Hungary", "GR": "Greece",
	"RS": "Serbia", "HR": "Croatia", "SK": "Slovakia", "SI": "Slovenia", "LT": "Lithuania",
	"LV": "Latvia", "EE": "Estonia", "IS": "Iceland", "NZ": "New Zealand", "CO": "Colombia",
	"PE": "Peru", "IR": "Iran", "IQ": "Iraq", "JO": "Jordan", "LB": "Lebanon",
	"CY": "Cyprus", "MT": "Malta", "LU": "Luxembourg", "MO": "Macao, China", "KH": "Cambodia",
	"MM": "Myanmar", "NP": "Nepal", "BD": "Bangladesh", "PK": "Pakistan", "LK": "Sri Lanka",
	"MN": "Mongolia",
}

// psiphonRegionOption names one live region code: Chinese from the shared
// country table, English from the English table, otherwise the code itself.
func psiphonRegionOption(cc string) regionOption {
	zh, en := cc, cc
	if name, ok := vpnRegionNames[cc]; ok {
		zh = name
	}
	if name, ok := regionEnglishNames[cc]; ok {
		en = name
	}
	return regionOption{cc: cc, zh: zh, en: en}
}

func currentPsiphonRegions() []regionOption {
	var mt time.Time
	if p := psiphonRegionsPath(); p != "" {
		if fi, err := os.Stat(p); err == nil {
			mt = fi.ModTime()
		}
	}
	if regionCacheInit && mt.Equal(regionCacheMTime) {
		return regionCacheList
	}
	regionCacheInit = true
	regionCacheMTime = mt
	codes := loadPsiphonRegions()
	if len(codes) == 0 {
		regionCacheList = psiphonRegionsFallback
		return regionCacheList
	}
	list := make([]regionOption, 0, len(codes))
	for _, cc := range codes {
		list = append(list, psiphonRegionOption(cc))
	}
	regionCacheList = list
	return list
}

// displayRegions covers codes shown on the home geo tile that are not
// selectable Psiphon egress options (the exit table must not offer the local
// country, but the tile still has to name it).
var displayRegions = map[string]regionOption{
	"CN": {"CN", "中国", "China"},
}

func regionOptionByCC(cc string) (regionOption, bool) {
	for _, r := range currentPsiphonRegions() {
		if r.cc == cc {
			return r, true
		}
	}
	if r, ok := displayRegions[cc]; ok {
		return r, true
	}
	// A saved region Psiphon no longer offers still deserves a real name.
	if _, ok := vpnRegionNames[cc]; ok {
		return psiphonRegionOption(cc), true
	}
	return regionOption{}, false
}

// regionName is the main display name: automatic, the translated country
// name, or the raw code when it is not in the table.
func regionName(cc string) string {
	if cc == "" {
		return tr("自动选择")
	}
	if r, ok := regionOptionByCC(cc); ok {
		return tr(r.zh)
	}
	return cc
}

// regionLabel is the info card's country line: the Chinese name plus the ISO
// code, so the row identifies the country in either language ("中国 · CN").
func regionLabel(cc string) string {
	if cc == "" {
		return tr("自动选择")
	}
	return regionName(cc) + " · " + strings.ToUpper(cc)
}

// regionSubName is the popup's second line: the English name, always in
// English — it is a proper noun.
func regionSubName(cc string) string {
	if cc == "" {
		return "Automatic"
	}
	if r, ok := regionOptionByCC(cc); ok {
		return r.en
	}
	return ""
}

// protoDisplayName is the human protocol name used by the dropdown: the names
// the user asked for — WireGuard / AWG / GOOL / MASQUE H2 / MASQUE H3.
func protoDisplayName(p string) string {
	switch p {
	case protoWG:
		return "WireGuard"
	case protoAWG:
		return "AWG"
	case protoMASQUE:
		return "MASQUE H3"
	case protoMASQUEH2:
		return "MASQUE H2"
	case protoWWarp:
		return "GOOL"
	case protoMASQUEMASQUE:
		return "MASQUE in MASQUE"
	default:
		return strings.ToUpper(p)
	}
}

// textW estimates a string's rendered width in design units for a given font
// size in points. MeasureTextPixels answers in device pixels and a canvas is
// not always at hand at layout time, so the estimate is character-class based,
// same as chipWidth.
func (u *natUI) textW(s string, pt float64) float64 {
	w := 0.0
	for _, r := range s {
		switch {
		case r > 0x2E80: // CJK and fullwidth forms
			w += pt * 1.0
		case r >= 'A' && r <= 'Z':
			w += pt * 0.62
		case r >= '0' && r <= '9':
			w += pt * 0.58
		default:
			w += pt * 0.52
		}
	}
	return w
}

// sessionUptime is how long the recorded session has been up, from the state
// file's start stamp.
func sessionUptime(st clientState) time.Duration {
	if !st.Connected || st.StartedAt == "" {
		return 0
	}
	t, err := time.Parse(time.RFC3339, st.StartedAt)
	if err != nil {
		return 0
	}
	return time.Since(t)
}

func clockText(d time.Duration) string {
	if d <= 0 {
		return "00:00:00"
	}
	s := int64(d.Seconds())
	return fmt.Sprintf("%02d:%02d:%02d", s/3600, (s/60)%60, s%60)
}

func lastOf(v []int64) int64 {
	if len(v) == 0 {
		return 0
	}
	return v[len(v)-1]
}

// splitRate separates "12.4 KB/s" into the number and its unit, so the card can
// draw the number large and the unit a size smaller (the mock's treatment).
func splitRate(s string) (string, string) {
	if i := strings.LastIndexByte(s, ' '); i > 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

// probeFailReason turns a probe outcome into the three words a row can show.
// The stage is the most useful part: it tells the user whether the relay was
// dead on arrival (端口不可达), never linked (握手超时) or linked but could not
// carry bytes (下载中断) — the difference between "this node is dead" and
// "this node is slow", which a bare 失败 cannot express.
func probeFailReason(o ProbeOutcome) string {
	msg := ""
	if o.Err != nil {
		msg = o.Err.Error()
	}
	switch o.Stage {
	case "start":
		if strings.Contains(msg, "不可达") {
			return tr("端口不可达")
		}
		return tr("启动失败")
	case "handshake":
		if strings.Contains(msg, "deadline") || strings.Contains(msg, "超时") {
			return tr("握手超时")
		}
		return tr("握手失败")
	case "download":
		if strings.Contains(msg, "deadline") || strings.Contains(msg, "超时") {
			return tr("下载超时")
		}
		return tr("下载中断")
	}
	return tr("失败")
}
