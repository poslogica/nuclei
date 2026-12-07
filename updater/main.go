// Authenticated host-side updater for the local Nuclei templates.
//
// It is the only privileged component in the template path: the nuclei-mcp
// container has no Docker socket. The updater runs scripts/update-templates.sh
// (fixed command, no caller input), which syncs poslogica/nuclei-templates,
// builds nuclei-templates:basewarden and recreates the volume loader.
package main

import (
	"context"
	"crypto/subtle"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	root   = envOr("NUCLEI_UPDATER_ROOT", "/Users/grimreaper/Documents/gitrepo/github/nuclei")
	port   = envOr("NUCLEI_UPDATER_PORT", "9011")
	mu     sync.Mutex
	update = filepath.Join(root, "scripts", "update-templates.sh")
)

func envOr(k, d string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return d
}

func token() string {
	for _, p := range []string{
		os.Getenv("NUCLEI_UPDATER_TOKEN_FILE"),
		filepath.Join(os.Getenv("HOME"), ".config", "nuclei-updater", "token"),
		filepath.Join(root, ".env"),
	} {
		if p == "" {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "NUCLEI_UPDATER_TOKEN=") {
				return strings.TrimPrefix(line, "NUCLEI_UPDATER_TOKEN=")
			}
			if p != filepath.Join(root, ".env") && line != "" {
				return line
			}
		}
	}
	return os.Getenv("NUCLEI_UPDATER_TOKEN")
}

func allowedSource(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, c := range []string{"127.0.0.0/8", "192.168.65.0/24", "172.31.250.0/24"} {
		if _, n, err := net.ParseCIDR(c); err == nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func runUpdate(ctx context.Context) (int, string) {
	if !mu.TryLock() {
		return http.StatusConflict, "an update is already running\n"
	}
	defer mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", update)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	text := string(out)
	if len(text) > 12000 {
		text = text[len(text)-12000:]
	}
	if ctx.Err() == context.DeadlineExceeded {
		return http.StatusGatewayTimeout, "template update timed out after 900s\n"
	}
	if err != nil {
		if text == "" {
			text = err.Error()
		}
		return http.StatusInternalServerError, text
	}
	return http.StatusOK, text
}

func main() {
	addr := "0.0.0.0:" + port
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/update", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !allowedSource(r.RemoteAddr) {
			http.Error(w, "source not allowed", http.StatusForbidden)
			return
		}
		want := "Bearer " + token()
		if token() == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(want)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		code, body := runUpdate(r.Context())
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("nuclei-updater listening on %s (root %s)", addr, root)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
