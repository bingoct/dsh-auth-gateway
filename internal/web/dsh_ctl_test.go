package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bingoct/dsh-auth-gateway/internal/auth"
	"github.com/bingoct/dsh-auth-gateway/internal/supervisor"
)

// 生命周期端点是本机管理面：直接调 ServeHTTP，避免真实网络影响判定。
func lifecycleRequest(gw *Gateway, method, path, remoteAddr string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = remoteAddr
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	return rec
}

func newLifecycleGateway(t *testing.T, attach bool) (*Gateway, *supervisor.Supervisor) {
	t.Helper()
	cfg := spawnCfg(t, 5000)
	cfg.DshAttach = attach
	logf := func(string, ...any) {}
	sup := supervisor.NewSupervisor(cfg, logf)
	t.Cleanup(sup.Shutdown)
	return NewGateway(cfg, auth.NewAuthenticator(cfg), sup, logf), sup
}

// ensure 必须真的拉起 dsh 并等到就绪，而不是只回 200。
func TestEnsureEndpointSpawnsDsh(t *testing.T) {
	gw, _ := newLifecycleGateway(t, false)

	rec := lifecycleRequest(gw, http.MethodPost, gw.paths.path(opEnsure), "127.0.0.1:50000")
	if rec.Code != http.StatusOK {
		t.Fatalf("ensure = %d body=%q, want 200", rec.Code, rec.Body.String())
	}
	var st struct {
		State string `json:"state"`
		Port  int    `json:"port"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode: %v body=%q", err, rec.Body.String())
	}
	if st.State != "running" || st.Port == 0 || st.Error != "" {
		t.Fatalf("status = %+v, want running with a port and no error", st)
	}

	// status 端点看到的必须是同一个实例。
	srec := lifecycleRequest(gw, http.MethodGet, gw.paths.path(opStatus), "127.0.0.1:50000")
	if srec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", srec.Code)
	}
	var ss supervisor.Status
	if err := json.Unmarshal(srec.Body.Bytes(), &ss); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if ss.State != "running" || ss.Port != st.Port {
		t.Fatalf("status = %+v, want running on port %d", ss, st.Port)
	}
}

// stop 必须杀掉进程且不重建：端口关闭，状态回到 stopped。
func TestStopEndpointTerminatesDsh(t *testing.T) {
	gw, _ := newLifecycleGateway(t, false)

	if rec := lifecycleRequest(gw, http.MethodPost, gw.paths.path(opEnsure), "127.0.0.1:50000"); rec.Code != http.StatusOK {
		t.Fatalf("ensure = %d, want 200", rec.Code)
	}
	rt := gw.supervisor.Runtime()
	if rt == nil {
		t.Fatal("runtime is nil after ensure")
	}

	rec := lifecycleRequest(gw, http.MethodPost, gw.paths.path(opStop), "127.0.0.1:50000")
	if rec.Code != http.StatusOK {
		t.Fatalf("stop = %d body=%q, want 200", rec.Code, rec.Body.String())
	}
	var out struct {
		Ok         bool   `json:"ok"`
		WasRunning bool   `json:"was_running"`
		State      string `json:"state"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !out.Ok || !out.WasRunning || out.State != "stopped" {
		t.Fatalf("stop = %+v, want ok/running→stopped", out)
	}
	if !waitPortClosed(t, rt.Port, 5*time.Second) {
		t.Fatalf("port %d still open after stop", rt.Port)
	}
}

// 管理端点只认本机：非本机一律 404（连端点存在都不暴露）。
func TestLifecycleEndpointsLocalOnly(t *testing.T) {
	gw, _ := newLifecycleGateway(t, false)

	for _, op := range []string{opEnsure, opStop} {
		rec := lifecycleRequest(gw, http.MethodPost, gw.paths.path(op), "10.9.9.9:1234")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s from remote = %d, want 404", op, rec.Code)
		}
	}
	// 本机也不许 GET：管理动作必须是 POST。
	for _, op := range []string{opEnsure, opStop} {
		rec := lifecycleRequest(gw, http.MethodGet, gw.paths.path(op), "127.0.0.1:50000")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s GET = %d, want 405", op, rec.Code)
		}
	}
}

// attach 模式下 dsh 不归网关所有，拉起/停止都必须 409。
func TestLifecycleEndpointsRejectAttach(t *testing.T) {
	gw, _ := newLifecycleGateway(t, true)

	for _, op := range []string{opEnsure, opStop} {
		rec := lifecycleRequest(gw, http.MethodPost, gw.paths.path(op), "127.0.0.1:50000")
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s in attach mode = %d, want 409", op, rec.Code)
		}
	}
}
