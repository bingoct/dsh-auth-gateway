package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bingoct/dsh-auth-gateway/internal/config"
	"github.com/bingoct/dsh-auth-gateway/internal/web"
	"github.com/spf13/cobra"
)

// dshCtl 是"经由运行中的网关控制它托管的 dsh 实例"的客户端。
// CLI 与网关是两个进程，共享不了内存，因此统一走本机内部端点：
// 本机地址在 gateway 里免设备票，且管理端点本来就不对非本机暴露。
type dshCtl struct {
	cfg    *config.Config
	base   string
	asJSON bool
}

func newDshCtl(configPath, publicOrigin, addr string, asJSON bool) (*dshCtl, error) {
	cfg, err := config.LoadConfigWithPublicOrigin(configPath, publicOrigin)
	if err != nil {
		return nil, fmt.Errorf("[config] %w", err)
	}
	if cfg.Credentials == nil {
		return nil, fmt.Errorf("[config] gateway.toml has no [credentials]; run `dsh-auth-gateway init`")
	}

	hostPort := strings.TrimSpace(addr)
	if hostPort == "" {
		host := firstLoopback(cfg)
		if host == "" {
			return nil, fmt.Errorf("[config] no loopback listener in listen_host %q; pass --addr host:port", cfg.ListenHost)
		}
		hostPort = net.JoinHostPort(host, strconv.Itoa(cfg.ListenPort))
	}

	return &dshCtl{cfg: cfg, base: "http://" + hostPort, asJSON: asJSON}, nil
}

// firstLoopback 挑一个回环监听地址：内部端点只对本机开放，走回环最稳。
func firstLoopback(cfg *config.Config) string {
	candidates := append([]string{}, cfg.ListenAddrs...)
	candidates = append(candidates, strings.Split(cfg.ListenHost, ",")...)
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if ip := net.ParseIP(c); ip != nil && ip.IsLoopback() {
			return c
		}
	}
	return ""
}

// call 发一次内部端点请求。路径片段按 UTC 日期派生，跨零点时 CLI 与网关
// 可能各算一天，因此 404 时向前后各试一天——只影响跨天那一刻。
func (c *dshCtl) call(op, method string, timeout time.Duration) (int, []byte, error) {
	client := &http.Client{Timeout: timeout}
	now := time.Now()
	for _, day := range []time.Time{now, now.Add(-24 * time.Hour), now.Add(24 * time.Hour)} {
		p := web.InternalPath(c.cfg.Credentials.PasswordHash, op, day)
		req, err := http.NewRequest(method, c.base+p, nil)
		if err != nil {
			return 0, nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, fmt.Errorf("call %s: %w", c.base, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			continue
		}
		return resp.StatusCode, body, nil
	}
	return http.StatusNotFound, nil, fmt.Errorf("internal endpoint not found on %s (is the gateway running with the same config?)", c.base)
}

func (c *dshCtl) out(cmd *cobra.Command) io.Writer { return cmd.OutOrStdout() }

func (c *dshCtl) printRaw(cmd *cobra.Command, body []byte) {
	fmt.Fprintln(c.out(cmd), string(body))
}

type dshStatus struct {
	State     string `json:"state"`
	PID       int    `json:"pid"`
	Port      int    `json:"port"`
	UptimeSec int64  `json:"uptime_sec"`
	IdleSec   int64  `json:"idle_sec"`
	Active    int    `json:"active"`
	LastError string `json:"last_error"`
	Error     string `json:"error"`
}

func (c *dshCtl) printStatus(cmd *cobra.Command, body []byte) error {
	if c.asJSON {
		c.printRaw(cmd, body)
	} else {
		var s dshStatus
		if err := json.Unmarshal(body, &s); err != nil {
			return fmt.Errorf("unexpected response: %s", strings.TrimSpace(string(body)))
		}
		fmt.Fprintf(c.out(cmd), "state=%s", s.State)
		if s.PID != 0 {
			fmt.Fprintf(c.out(cmd), " pid=%d", s.PID)
		}
		if s.Port != 0 {
			fmt.Fprintf(c.out(cmd), " port=%d", s.Port)
		}
		if s.UptimeSec != 0 {
			fmt.Fprintf(c.out(cmd), " uptime=%s", time.Duration(s.UptimeSec)*time.Second)
		}
		fmt.Fprintf(c.out(cmd), " idle=%s active=%d\n", time.Duration(s.IdleSec)*time.Second, s.Active)
		if s.LastError != "" {
			fmt.Fprintf(c.out(cmd), "last_error=%s\n", s.LastError)
		}
		if s.Error != "" {
			return fmt.Errorf("%s", s.Error)
		}
	}
	return nil
}

func (c *dshCtl) printAction(cmd *cobra.Command, body []byte) error {
	if c.asJSON {
		c.printRaw(cmd, body)
		return nil
	}
	var m struct {
		Ok         bool   `json:"ok"`
		WasRunning bool   `json:"was_running"`
		State      string `json:"state"`
		Note       string `json:"note"`
		Raw        string `json:"error"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		return fmt.Errorf("unexpected response: %s", strings.TrimSpace(string(body)))
	}
	fmt.Fprintf(c.out(cmd), "ok=%v was_running=%v", m.Ok, m.WasRunning)
	if m.State != "" {
		fmt.Fprintf(c.out(cmd), " state=%s", m.State)
	}
	fmt.Fprintln(c.out(cmd))
	if m.Note != "" {
		fmt.Fprintln(c.out(cmd), m.Note)
	}
	if m.Raw != "" {
		return fmt.Errorf("%s", m.Raw)
	}
	return nil
}

func newDshCmd(configPath, publicOrigin *string) *cobra.Command {
	var addr string
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "dsh",
		Short: "control the dsh instance owned by the running gateway",
		Long: "Inspect and drive the dsh child process of a running gateway.\n\n" +
			"The gateway spawns dsh on demand; these commands go through its local-only\n" +
			"management endpoints, so they must run on the same machine.",
		Args: cobra.NoArgs,
	}
	cmd.PersistentFlags().StringVar(&addr, "addr", "", "gateway host:port (default: first loopback listener from config)")
	cmd.PersistentFlags().BoolVar(&asJSON, "json", false, "print the raw JSON response")

	cmd.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "print the dsh lifecycle state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := newDshCtl(*configPath, *publicOrigin, addr, asJSON)
			if err != nil {
				return err
			}
			code, body, err := c.call(web.OpStatus, http.MethodGet, 5*time.Second)
			if err != nil {
				return err
			}
			if code != http.StatusOK {
				return fmt.Errorf("status returned %d: %s", code, strings.TrimSpace(string(body)))
			}
			return c.printStatus(cmd, body)
		},
	})

	cmd.AddCommand(&cobra.Command{
		Use:   "start",
		Short: "ensure dsh is running (idempotent) and wait until ready",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := newDshCtl(*configPath, *publicOrigin, addr, asJSON)
			if err != nil {
				return err
			}
			timeout := time.Duration(c.cfg.DshReadyMS+c.cfg.EnsureWaitMS)*time.Millisecond + 10*time.Second
			code, body, err := c.call(web.OpEnsure, http.MethodPost, timeout)
			if err != nil {
				return err
			}
			if code == http.StatusConflict {
				return fmt.Errorf("%s", strings.TrimSpace(string(body)))
			}
			// 502 也带完整状态：先打印状态，再按 error 字段报错。
			if perr := c.printStatus(cmd, body); perr != nil {
				return perr
			}
			if code != http.StatusOK {
				return fmt.Errorf("start returned %d", code)
			}
			return nil
		},
	})

	cmd.AddCommand(&cobra.Command{
		Use:   "stop",
		Short: "terminate dsh without respawning (next request spawns again)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := newDshCtl(*configPath, *publicOrigin, addr, asJSON)
			if err != nil {
				return err
			}
			code, body, err := c.call(web.OpStop, http.MethodPost, 20*time.Second)
			if err != nil {
				return err
			}
			if code == http.StatusConflict {
				return fmt.Errorf("%s", strings.TrimSpace(string(body)))
			}
			if code != http.StatusOK {
				return fmt.Errorf("stop returned %d: %s", code, strings.TrimSpace(string(body)))
			}
			return c.printAction(cmd, body)
		},
	})

	cmd.AddCommand(&cobra.Command{
		Use:   "restart",
		Short: "terminate dsh; the next request spawns a fresh instance",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := newDshCtl(*configPath, *publicOrigin, addr, asJSON)
			if err != nil {
				return err
			}
			code, body, err := c.call(web.OpRestart, http.MethodPost, 20*time.Second)
			if err != nil {
				return err
			}
			if code == http.StatusConflict {
				return fmt.Errorf("%s", strings.TrimSpace(string(body)))
			}
			if code != http.StatusOK {
				return fmt.Errorf("restart returned %d: %s", code, strings.TrimSpace(string(body)))
			}
			return c.printAction(cmd, body)
		},
	})

	return cmd
}
