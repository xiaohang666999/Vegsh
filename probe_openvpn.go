package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xhwarp/warp-client/internal/core"
)

// ---------------------------------------------------------------------------
// OpenVPN 出口地区弹窗的「延迟测试」。
//
// 这一遍只做一件事：让流量真的经该节点自己的隧道走一趟，请求 Google 的
// generate_204，拿回 2xx/3xx 就算这个节点「能连通」，并记下从内核就绪到首包
// 返回的毫秒数作为延迟。**不再做下载测速**：吞吐量那一步既慢又需要真实流量
// 预算，而这一栏要回答的问题只是「这个节点通不通、有多快响应」。
//
// 为什么必须严格隔离端口 / WorkDir / 进程：
//   - 线上正在运行的内核占用 7890（mixed）与 9090（controller），并把配置写在
//     core/config.yaml。探针若复用这些端口或目录，轻则绑定失败，重则把线上
//     正在用的 config.yaml 覆盖成临时节点，导致用户正在使用的会话被打断。
//   - 因此每个节点都在 cfg.WorkDir 下开一个独立子目录，写自己的 config.yaml，
//     用独立的 mixed/api 端口另起一个 mihomo 进程。多个探针内核（并发 slot）
//     也用错开的端口，彼此不冲突。所有临时文件随子目录在节点结束时删除。
//   - 探针内核绝不 TieCoreToClient：一旦为 true，core.Start 会 spawnWatchdog()，
//     那个看门狗在客户端退出时会去改系统代理、写 state.json、清理会话——这
//     些宿主状态都是探针绝对不能碰的。探针内核一律由本文件显式 Stop() 回收。
//   - 同理不调用 warmupOpenVPN：它内部写包级全局 connectStage/stageMsg 钩子，
//     并发探测多个节点时进度文案会互相串扰。这里自带一个无全局状态的握手循环。
// ---------------------------------------------------------------------------

// ProbeNode 是一个待探测的 OpenVPN 出口节点。ID 为 vpnGateNode.id()（例如
// "ca-179.194.130.222-995"），Region 仅用于日志展示；调用方应传入已排好序的
// 候选，本文件只做截断 TopN，不做地区筛选。
type ProbeNode struct {
	ID     string
	Region string
	// Server / Port are the relay's own TCP endpoint. They are only used for a
	// cheap reachability pre-check: a relay whose port does not answer a SYN in
	// three seconds cannot complete an OpenVPN handshake either, and finding
	// that out by spending the full node budget (plus a core start) is what
	// made an 8-node sweep look like "everything failed".
	Server string
	Port   int
	Proto  string
}

// ProbeOutcome 是单个节点的探测结果。
//   - HandshakeMS：从内核就绪到 generate_204 首次返回 2xx/3xx 的耗时（毫秒），
//     也就是节点行上显示的那个延迟。
//   - Stage：失败/结果所处阶段，取值 "start" / "handshake" / "ok"。下载阶段
//     已经移除，所以不会再出现 "download"。
type ProbeOutcome struct {
	NodeID      string
	HandshakeMS int64
	Stage       string
	Err         error
}

// ProbeConfig 是 RunOpenVPNProbe 的参数。MixedPort/APIPort/WorkDir 必须与线上
// 内核隔离；Render 由主代理注入，用于生成「订阅节点或 WARP 底座 + 该 OpenVPN
// 节点 dialer-proxy」的临时 mihomo config.yaml；Log 为日志出口（可为 nil）。
type ProbeConfig struct {
	TopN           int
	PerNodeTimeout time.Duration
	Concurrency    int
	MixedPort      int
	APIPort        int
	WorkDir        string
	CoreBin        string
	Render         func(nodeID string) ([]byte, error)
	Log            func(string)
	// Progress is called with (done, total, currentNodeID) before the first
	// node and after each completed node. Purely for UI; may be nil.
	Progress func(done, total int, current string)
	// SkipReachCheck turns off the direct TCP pre-check. It MUST be set when the
	// relay is probed through a carrier (WARP tunnel / subscription node): the
	// relay is often unreachable directly, and a direct SYN timeout says nothing
	// about whether the tunnel can reach it. That pre-check alone was killing
	// most of a 94-node list before any handshake was even attempted.
	SkipReachCheck bool
}

const (
	// 默认独立端口，刻意远离线上的 7890 / 9090；并发 slot 在此基础上 +slot。
	defaultProbeMixedPort = 47890
	defaultProbeAPIPort   = 49090
	// 单次握手探测请求的超时。必须大于 openvpn 出站自身的建链时间（实测
	// 直连 2s 左右，被隧道承载时 5-8s），否则每次请求都在握手途中被取消，
	// 重试还会把已经开始的握手打断——这正是「全部节点测速失败」的根因。
	probeHandshakeAttempt = 9 * time.Second
	// 端口可达性预检：连不上 TCP 的中继不可能握手成功，但也别判太早——
	// VPN Gate 的日本家宽节点从国内经 WARP 底座建 TCP 常要 3-5 秒，2 秒窗口
	// 会把大量本来能握手的节点直接标成「端口不可达」。用户实测同一批节点
	// 以往 80% 可用，现在只剩 5/46，主要就是这一条杀掉的。
	probeReachTimeout = 6 * time.Second
	// 明文 HTTP 即可证明出口转发了字节，避免高延迟链路上反复做 TLS 握手。
	probeHandshakeURL = "http://www.gstatic.com/generate_204"
)

// DefaultProbeConfig 返回默认参数：默认测调用方给的全部节点（TopN=0）、
// 单节点 30s、并发 6、独立端口。
//
// 参数全部来自实测：VPN Gate 的匿名家宽中继经隧道建链要 5-17 秒（靠 9 秒的
// 请求超时接力重试才握上），所以单节点预算 30 秒；一遍只请求 generate_204，
// 不再下载任何数据，因此一轮测速既不会吃掉用户流量，也不会被下行速率拖长。
// WorkDir / CoreBin / Render / Log 需由调用方补齐：WorkDir 为空时自动建系统
// 临时目录（绝不是 core/），CoreBin 为空时回退到可执行文件旁的 core/mihomo.exe。
func DefaultProbeConfig() ProbeConfig {
	return ProbeConfig{
		// TopN 0 = 测调用方给的全部节点。「全部」就该是全部：只测前 12 个时，
		// 用户看到的列表里其余节点仍是「未检测」，看上去就像整批失败。
		TopN: 0,
		// 30s = 6s 端口预检 + 握手窗口 + 余量。只剩握手一步之后不需要再为下载
		// 采样留时间，但 VPN Gate 家宽节点经隧道建链偏慢，30s 仍是实测的安全值。
		PerNodeTimeout: 30 * time.Second,
		// 10 rather than 6: every relay is mostly waiting on its own OpenVPN
		// handshake (5-17s), so extra slots cost no bandwidth and cut a 46-node
		// run from ~8 rounds to ~5. A generate_204 response is a few hundred
		// bytes, so ten concurrent requests cost nothing at all.
		Concurrency: 10,
		MixedPort:   defaultProbeMixedPort,
		APIPort:     defaultProbeAPIPort,
	}
}

// normalizeProbeConfig 用默认值补齐零值字段，并给出需在 RunOpenVPNProbe 结束时
// 调用的清理函数（仅在自动创建 WorkDir 时负责删除整个临时目录）。
//
// TopN 的语义：<0 用默认值，0 表示不截断（测全部），>0 只测前 N 个。
func normalizeProbeConfig(cfg ProbeConfig) (ProbeConfig, func()) {
	d := DefaultProbeConfig()
	if cfg.TopN < 0 {
		cfg.TopN = d.TopN
	}
	if cfg.PerNodeTimeout <= 0 {
		cfg.PerNodeTimeout = d.PerNodeTimeout
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = d.Concurrency
	}
	if cfg.MixedPort <= 0 {
		cfg.MixedPort = d.MixedPort
	}
	if cfg.APIPort <= 0 {
		cfg.APIPort = d.APIPort
	}
	if cfg.Log == nil {
		cfg.Log = func(string) {}
	}
	cleanup := func() {}
	if cfg.WorkDir == "" {
		// 绝不落到 core/（那里有线上正在运行的 config.yaml）。
		if dir, err := os.MkdirTemp("", "vegsh-openvpn-probe-"); err == nil {
			cfg.WorkDir = dir
			cleanup = func() { _ = os.RemoveAll(dir) }
		}
	}
	if cfg.CoreBin == "" {
		if exe, err := os.Executable(); err == nil {
			cfg.CoreBin = filepath.Join(filepath.Dir(exe), "core", "mihomo.exe")
		}
	}
	return cfg, cleanup
}

// RunOpenVPNProbe 对每个节点做一次真实连通性测试：另起隔离内核 → 等就绪 →
// 经该节点的 OpenVPN 出站请求 generate_204 → 回收。全程受 ctx 取消控制，
// 返回与输入顺序一一对应的 []ProbeOutcome。
func RunOpenVPNProbe(ctx context.Context, cfg ProbeConfig, nodes []ProbeNode) []ProbeOutcome {
	cfg, cleanup := normalizeProbeConfig(cfg)
	defer cleanup()

	if cfg.TopN > 0 && len(nodes) > cfg.TopN {
		nodes = nodes[:cfg.TopN]
	}
	outcomes := make([]ProbeOutcome, len(nodes))
	if len(nodes) == 0 {
		return outcomes
	}
	if cfg.Progress != nil {
		cfg.Progress(0, len(nodes), "准备中")
	}
	failAll := func(err error) []ProbeOutcome {
		cfg.Log("[probe] " + err.Error())
		for i := range outcomes {
			outcomes[i] = ProbeOutcome{NodeID: nodes[i].ID, Stage: "start", Err: err}
		}
		return outcomes
	}
	if cfg.Render == nil {
		return failAll(fmt.Errorf("Render 回调未设置"))
	}
	if cfg.CoreBin == "" {
		return failAll(fmt.Errorf("未定位到 mihomo.exe（CoreBin 为空）"))
	}
	if err := os.MkdirAll(cfg.WorkDir, 0o755); err != nil {
		return failAll(fmt.Errorf("创建隔离 WorkDir 失败: %w", err))
	}

	// 完成计数，供 UI 进度回调跨并发槽汇总。
	done := new(atomic.Int64)

	conc := cfg.Concurrency
	if conc > len(nodes) {
		conc = len(nodes)
	}
	var wg sync.WaitGroup
	idx := new(atomic.Int64)
	for slot := 0; slot < conc; slot++ {
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			for {
				i := int(idx.Add(1) - 1)
				if i >= len(nodes) {
					return
				}
				if ctx.Err() != nil {
					outcomes[i] = ProbeOutcome{NodeID: nodes[i].ID, Stage: "start", Err: ctx.Err()}
					continue
				}
				outcomes[i] = runOneProbe(ctx, cfg, nodes[i], i, slot)
				n := done.Add(1)
				if cfg.Progress != nil {
					cfg.Progress(int(n), len(nodes), nodes[i].ID)
				}
			}
		}(slot)
	}
	wg.Wait()
	return outcomes
}

// runOneProbe 完成单个节点：起独立内核 → 就绪 → 真实握手 → 回收。
// 任何失败路径都会通过 defer 保证 Stop() 内核并删除独立子目录。
func runOneProbe(ctx context.Context, cfg ProbeConfig, node ProbeNode, idx, slot int) ProbeOutcome {
	out := ProbeOutcome{NodeID: node.ID, Stage: "start"}

	// 单节点总超时覆盖启动与握手。
	nodeCtx, cancel := context.WithTimeout(ctx, cfg.PerNodeTimeout)
	defer cancel()

	// 每节点一个独立子目录 + 每 slot 一组独立端口，彻底与线上 7890/9090 隔离。
	subdir := filepath.Join(cfg.WorkDir, fmt.Sprintf("probe-%d", idx))
	mixedPort := cfg.MixedPort + slot
	apiPort := cfg.APIPort + slot

	if err := nodeCtx.Err(); err != nil {
		out.Err = err
		return out
	}
	// Cheap reachability gate first: no core, no config, no 30s budget. A relay
	// whose TCP port is silent cannot handshake, and most of a VPN Gate list is
	// exactly that from any given network.
	if !cfg.SkipReachCheck && node.Server != "" && node.Port > 0 && (node.Proto == "" || node.Proto == "tcp") {
		addr := net.JoinHostPort(node.Server, strconv.Itoa(node.Port))
		var derr error
		// Two attempts: a home router that is being hammered drops the odd SYN,
		// and one lost handshake must not disqualify a relay that would work.
		for attempt := 0; attempt < 2; attempt++ {
			var conn net.Conn
			d := net.Dialer{Timeout: probeReachTimeout}
			conn, derr = d.DialContext(nodeCtx, "tcp", addr)
			if derr == nil {
				_ = conn.Close()
				break
			}
		}
		if derr != nil {
			out.Err = fmt.Errorf("中继端口不可达（%s，%s 内无响应）: %w", addr, probeReachTimeout, derr)
			return out
		}
	}
	if err := os.MkdirAll(subdir, 0o755); err != nil {
		out.Err = fmt.Errorf("创建隔离目录失败: %w", err)
		return out
	}
	// defer 顺序：先删目录、后 Stop，LIFO 执行时先 Stop 再删目录，避免文件被占用。
	defer func() { _ = os.RemoveAll(subdir) }()

	cfg.Log(fmt.Sprintf("[probe] %s (%s) 开始：slot %d, mixed %d / api %d",
		node.ID, node.Region, slot, mixedPort, apiPort))

	// 1) 主代理渲染该节点的 config.yaml，再覆盖监听端口（见 rewriteProbePorts）。
	yamlBytes, err := cfg.Render(node.ID)
	if err != nil {
		out.Err = fmt.Errorf("渲染配置失败: %w", err)
		return out
	}
	yamlBytes = rewriteProbePorts(yamlBytes, mixedPort, apiPort)

	// 2) 另起一个完全独立的 mihomo 进程。TieCoreToClient / TUN 保持 false：
	//    不启健康守护、不改系统代理、不写 state.json，进程由本函数 Stop 回收。
	c, err := core.New(core.Config{
		BinaryPath: cfg.CoreBin,
		WorkDir:    subdir,
		MixedPort:  mixedPort,
		APIPort:    apiPort,
	})
	if err != nil {
		out.Err = fmt.Errorf("初始化内核失败: %w", err)
		return out
	}
	defer func() { _ = c.Stop() }()
	if err := c.WriteConfig(yamlBytes); err != nil {
		out.Err = fmt.Errorf("写入独立 config.yaml 失败: %w", err)
		return out
	}
	if err := c.Start(); err != nil {
		out.Err = fmt.Errorf("启动独立内核失败: %w", err)
		return out
	}
	if err := c.WaitReady(nodeCtx); err != nil {
		out.Err = fmt.Errorf("内核未就绪: %w", err)
		return out
	}
	// 「core 就绪」时刻，HandshakeMS 从这里起算。
	readyAt := time.Now()

	if err := nodeCtx.Err(); err != nil {
		out.Err = err
		return out
	}

	// 3) 真实连通性：请求经该独立 mixed 端口穿过 mihomo 的 openvpn 出站，
	//    反复 GET 直到 generate_204 首次返回 2xx/3xx，记录耗时。这就是这一栏
	//    要的「延迟」——它包含握手和一次真实往返，不做下载测速。
	out.Stage = "handshake"
	hsMS, err := probeHandshake(nodeCtx, mixedPort, readyAt)
	if err != nil {
		out.Err = fmt.Errorf("OpenVPN 握手未完成: %w", err)
		return out
	}
	out.HandshakeMS = hsMS
	out.Stage = "ok"
	out.Err = nil
	cfg.Log(fmt.Sprintf("[probe] %s 连通：%dms", node.ID, hsMS))
	return out
}

// probeHandshake 是 warmupOpenVPN 的无全局状态等价实现：所有 HTTP 都经该节点
// 专属的独立 mixed 端口，拿到 2xx/3xx 即视为 openvpn 出站已真正承载请求。
// 首个请求通常被 inbound 的 dial 超时丢弃、由出站继续握手，故短间隔重试直到
// nodeCtx（PerNodeTimeout / 取消）到期。进度不写 stageMsg，避免并发串扰。
func probeHandshake(ctx context.Context, mixedPort int, readyAt time.Time) (int64, error) {
	proxyURL, err := url.Parse("http://127.0.0.1:" + strconv.Itoa(mixedPort))
	if err != nil {
		return 0, err
	}
	// One attempt has to outlast the outbound's own handshake. mihomo's inbound
	// drops a dial after 5s while the openvpn outbound keeps handshaking for
	// handshake-timeout seconds, and a relay needs 2-8s to link (more when it
	// is carried by another tunnel). The old 4s timeout + 300ms retry aborted
	// every attempt mid-handshake AND restarted it on each retry, so a healthy
	// relay could never link: the whole list reported 0/N.
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		attempt := probeHandshakeAttempt
		if d, ok := ctx.Deadline(); ok {
			if left := time.Until(d); left < attempt {
				attempt = left
			}
		}
		if attempt <= 0 {
			return 0, ctx.Err()
		}
		client := &http.Client{
			Timeout: attempt,
			// A kept-alive connection would be reused by a *previous* attempt's
			// dial; a fresh one per attempt is what makes the retry meaningful.
			Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		}
		resp, err := client.Get(probeHandshakeURL)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 400 { // 含 204
				return time.Since(readyAt).Milliseconds(), nil
			}
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// rewriteProbePorts 把 Render 生成的 mihomo 配置里的监听端口改成本节点专属的
// 隔离端口。Render 只拿到 nodeID、并不知道该用哪一组端口，所以必须由这里覆盖：
//   - 强制写入 mixed-port / external-controller（原配置缺失也补上）。否则 mihomo
//     会退回默认 7890/9090，正好撞上线上内核，且 WaitReady 也找不到 controller。
//   - 把 port / socks-port / redir-port / tproxy-port 置 0，避免它们额外监听
//     7890 等端口或与本节点端口冲突。
//
// 代理链（proxies / proxy-groups / rules）保持不动，由 Render 负责保证
// generate_204 的流量经该 OpenVPN 出站转发（如 MATCH,<openvpn>），否则测到的
// 不是该节点。
func rewriteProbePorts(yamlBytes []byte, mixedPort, apiPort int) []byte {
	lines := strings.Split(string(yamlBytes), "\n")
	seenMixed, seenAPI, seenBind := false, false, false
	for i, ln := range lines {
		switch topLevelYAMLKey(ln) {
		case "mixed-port":
			lines[i] = fmt.Sprintf("mixed-port: %d", mixedPort)
			seenMixed = true
		case "external-controller":
			lines[i] = fmt.Sprintf("external-controller: 127.0.0.1:%d", apiPort)
			seenAPI = true
		case "port", "socks-port", "redir-port", "tproxy-port":
			lines[i] = topLevelYAMLKey(ln) + ": 0"
		case "bind-address":
			lines[i] = "bind-address: 127.0.0.1"
			seenBind = true
		}
	}
	header := make([]string, 0, 3)
	if !seenMixed {
		header = append(header, fmt.Sprintf("mixed-port: %d", mixedPort))
	}
	if !seenAPI {
		header = append(header, fmt.Sprintf("external-controller: 127.0.0.1:%d", apiPort))
	}
	if !seenBind {
		header = append(header, "bind-address: 127.0.0.1")
	}
	if len(header) > 0 {
		lines = append(header, lines...)
	}
	return []byte(strings.Join(lines, "\n"))
}

// topLevelYAMLKey 返回顶格（无缩进、非注释）YAML 行的键名；用于只改顶层监听
// 配置，绝不误伤 proxies 列表里缩进的同名字段。
func topLevelYAMLKey(ln string) string {
	if ln == "" || ln[0] == ' ' || ln[0] == '\t' {
		return ""
	}
	t := strings.TrimSpace(ln)
	if t == "" || strings.HasPrefix(t, "#") {
		return ""
	}
	idx := strings.IndexByte(t, ':')
	if idx < 0 {
		return ""
	}
	return strings.TrimSpace(t[:idx])
}
