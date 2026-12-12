// nuclei-mcp exposes the Nuclei scanner as an MCP server for ARTEX.
//
// It replaces the Python stdio server for container use: nuclei runs locally in
// this image (no Docker socket), templates are mounted read-only from a
// basewarden-built data image, and every scan is scope-checked before exec.
package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	maxResponseChars = 12000
	topFindings      = 40
)

var (
	scanDir      = envOr("NUCLEI_MCP_SCAN_DIR", "/scans")
	scopeFile    = envOr("NUCLEI_MCP_SCOPE", "/app/scope.txt")
	templatesDir = envOr("NUCLEI_MCP_TEMPLATES", "/root/nuclei-templates")
	nucleiBin    = envOr("NUCLEI_MCP_BIN", "nuclei")
	updaterURL   = envOr("NUCLEI_MCP_UPDATER_URL", "")
	updaterToken = envOr("NUCLEI_MCP_UPDATER_TOKEN", "")
	allowAny     = os.Getenv("NUCLEI_MCP_ALLOW_ANY") == "1"
	taskScoped   = os.Getenv("NUCLEI_MCP_TASK_SCOPED") == "1"
)

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

type scanArgs struct {
	Target         string `json:"target" jsonschema:"one authorized URL/host, several separated by commas or newlines, or @/scans/list.txt"`
	Tags           string `json:"tags,omitempty" jsonschema:"comma-separated Nuclei tags"`
	Severity       string `json:"severity,omitempty" jsonschema:"comma-separated severities: info,low,medium,high,critical"`
	Templates      string `json:"templates,omitempty" jsonschema:"template path(s), e.g. http/miscellaneous/; relative paths resolve under the templates tree"`
	Workflows      string `json:"workflows,omitempty" jsonschema:"Nuclei workflow path"`
	ExcludeTags    string `json:"exclude_tags,omitempty" jsonschema:"comma-separated tags to exclude"`
	RateLimit      int    `json:"rate_limit,omitempty" jsonschema:"requests per second (default 50)"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty" jsonschema:"hard scan timeout in seconds (default 600)"`
}

type finding struct {
	TemplateID  string `json:"template-id"`
	MatcherName string `json:"matcher-name"`
	MatchedAt   string `json:"matched-at"`
	URL         string `json:"url"`
	Host        string `json:"host"`
	Info        struct {
		Severity string `json:"severity"`
	} `json:"info"`
}

func main() {
	addr := flag.String("addr", envOr("NUCLEI_MCP_ADDR", ":9020"), "listen address")
	stdio := flag.Bool("stdio", false, "serve MCP over stdin/stdout instead of streamable HTTP")
	flag.Parse()

	server := mcp.NewServer(&mcp.Implementation{Name: "nuclei", Version: "1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "nuclei_scan",
		Description: "Run an authorized Nuclei scan against in-scope targets. Evidence is written as JSONL; the reply carries counts, a deduplicated sample and the evidence path.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, a scanArgs) (*mcp.CallToolResult, any, error) {
		return textResult(runScan(ctx, a)), nil, nil
	})
	mcp.AddTool(server, &mcp.Tool{
		Name:        "nuclei_evidence",
		Description: "Read the JSONL evidence of one scan run (bounded), so an agent can save it with its task and cite a task-local copy. Pass the run_id nuclei_scan returned.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, a evidenceArgs) (*mcp.CallToolResult, any, error) {
		return textResult(readEvidence(a)), nil, nil
	})
	mcp.AddTool(server, &mcp.Tool{
		Name:        "nuclei_environment",
		Description: "Show the scope, Nuclei version, installed scanners and template count for an evidence appendix.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		return textResult(environment(ctx)), nil, nil
	})
	mcp.AddTool(server, &mcp.Tool{
		Name:        "nuclei_templates_status",
		Description: "Show the locally mounted template tree and its YAML count. Templates are supplied by the basewarden image; no network update is performed.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		return textResult(templatesStatus()), nil, nil
	})
	mcp.AddTool(server, &mcp.Tool{
		Name:        "nuclei_update_templates",
		Description: "Refresh templates from poslogica/nuclei-templates through the host updater, then recreate the shared volume. No online nuclei -update-templates call is made.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		return textResult(updateTemplates(ctx)), nil, nil
	})

	if *stdio {
		log.Printf("nuclei-mcp serving stdio (templates %s, task_scoped=%v)", templatesDir, taskScoped)
		if err := server.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
			log.Fatal(err)
		}
		return
	}

	mux := http.NewServeMux()
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	log.Printf("nuclei-mcp listening on %s (templates %s, scope %s)", *addr, templatesDir, scopeFile)
	if err := http.ListenAndServe(*addr, mux); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func textResult(s string) *mcp.CallToolResult {
	if len(s) > maxResponseChars {
		s = s[:maxResponseChars] + "\n... response truncated"
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}
}

func runScan(ctx context.Context, a scanArgs) string {
	target := strings.TrimSpace(a.Target)
	if target == "" {
		return "no target given"
	}
	hosts, targetArg, desc, err := resolveTargets(target)
	if err != nil {
		return err.Error()
	}
	if msg := scopeError(hosts); msg != "" {
		return msg
	}
	rate := a.RateLimit
	if rate <= 0 {
		rate = 50
	}
	timeout := a.TimeoutSeconds
	if timeout <= 0 {
		timeout = 600
	}
	args := []string{"-jsonl", "-silent", "-nc", "-duc", "-ni", "-omit-raw", "-rl", fmt.Sprint(rate)}
	if proxy := strings.TrimSpace(os.Getenv("NUCLEI_MCP_PROXY")); proxy != "" {
		args = append(args, "-proxy", proxy)
	} else if proxy := strings.TrimSpace(os.Getenv("HTTP_PROXY")); proxy != "" && !strings.Contains(proxy, "127.0.0.1") {
		// The task-scoped MCP container has HTTP_PROXY pointed at the task
		// recording proxy. Nuclei needs the explicit -proxy flag to use it.
		args = append(args, "-proxy", proxy)
	}
	args = append(args, targetArg...)
	if a.Tags != "" {
		args = append(args, "-tags", a.Tags)
	}
	if a.Severity != "" {
		args = append(args, "-severity", a.Severity)
	}
	if a.ExcludeTags != "" {
		args = append(args, "-etags", a.ExcludeTags)
	}
	if a.Workflows != "" {
		args = append(args, "-w", a.Workflows)
	}
	if a.Templates != "" {
		var resolved []string
		for _, t := range strings.Split(a.Templates, ",") {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			if !strings.HasPrefix(t, "/") {
				t = filepath.Join(templatesDir, t)
			}
			resolved = append(resolved, t)
		}
		args = append(args, "-t", strings.Join(resolved, ","))
	} else {
		args = append(args, "-as")
	}
	return executeScan(ctx, args, desc, timeout)
}

func resolveTargets(target string) (hosts []string, targetArg []string, desc string, err error) {
	if strings.HasPrefix(target, "@") {
		path := strings.TrimPrefix(target, "@")
		f, e := os.Open(path)
		if e != nil {
			return nil, nil, "", fmt.Errorf("target list %s is missing: %v", target, e)
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if h := strings.TrimSpace(sc.Text()); h != "" {
				hosts = append(hosts, h)
			}
		}
		if len(hosts) == 0 {
			return nil, nil, "", fmt.Errorf("target list %s is empty", target)
		}
		return hosts, []string{"-l", path}, fmt.Sprintf("%s (%d targets)", target, len(hosts)), nil
	}
	hosts = splitTargets(target)
	if len(hosts) == 0 {
		return nil, nil, "", fmt.Errorf("no target given")
	}
	if len(hosts) > 1 {
		path := filepath.Join(scanDir, fmt.Sprintf("targets-%d.txt", time.Now().UnixNano()))
		if e := os.MkdirAll(scanDir, 0o755); e != nil {
			return nil, nil, "", e
		}
		if e := os.WriteFile(path, []byte(strings.Join(hosts, "\n")+"\n"), 0o644); e != nil {
			return nil, nil, "", e
		}
		return hosts, []string{"-l", path}, strings.Join(hosts, ", "), nil
	}
	return hosts, []string{"-u", hosts[0]}, hosts[0], nil
}

func splitTargets(s string) []string {
	var out []string
	for _, line := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\n' }) {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func executeScan(ctx context.Context, args []string, desc string, timeout int) string {
	if err := os.MkdirAll(scanDir, 0o755); err != nil {
		return "cannot create evidence dir: " + err.Error()
	}
	runID := time.Now().UTC().Format("20060102T150405Z") + "-" + fmt.Sprintf("%06x", time.Now().UnixNano()&0xffffff)
	evidence := filepath.Join(scanDir, runID+".jsonl")
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()

	argv := append(append([]string{}, args...), "-o", evidence)
	cmd := exec.CommandContext(ctx, nucleiBin, argv...)
	cmd.Dir = "/"
	cmd.Env = scanEnv()
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	started := time.Now()
	err := cmd.Run()
	timedOut := ctx.Err() == context.DeadlineExceeded
	rc := 0
	if cmd.ProcessState != nil {
		rc = cmd.ProcessState.ExitCode()
	}
	findings := readFindings(evidence)
	counts, sample := summarise(findings)
	status := fmt.Sprintf("exit %d", rc)
	if timedOut {
		status = fmt.Sprintf("TIMEOUT after %ds (scan killed)", timeout)
	} else if err != nil && rc == 0 {
		status = "error: " + err.Error()
	}
	out := []string{
		fmt.Sprintf("run_id %s   targets: %s", runID, desc),
		"status: " + status,
		fmt.Sprintf("duration %.1fs   findings %d   %s", time.Since(started).Seconds(), len(findings), countString(counts)),
		"evidence (host): " + evidence,
		"templates: " + templatesDir,
	}
	if len(sample) > 0 {
		out = append(out, "", strings.Join(sample, "\n"))
	}
	if stderr.Len() > 0 && len(findings) == 0 {
		out = append(out, "", "stderr: "+lastBytes(stderr.String(), 2000))
	}
	appendAudit(map[string]any{
		"time": time.Now().UTC().Format(time.RFC3339), "run_id": runID, "targets": desc,
		"args": args, "exit": rc, "timed_out": timedOut, "findings": len(findings),
		"by_severity": counts, "output": evidence,
	})
	return strings.Join(out, "\n")
}

// scanEnv is the environment a scan runs nuclei with. It pins nuclei's template
// root to the directory this server serves: -automatic-scan (-as) always looks
// in the default templates directory under $HOME as well, even when -t names
// another path, so in this image and in a read-only sandbox (where $HOME is an
// empty tmpfs) every automatic scan died with
// "[FTL] Could not run nuclei: ... could not find file: open
// $HOME/.local/share/nuclei/nuclei-templates". NUCLEI_TEMPLATES_DIR moves that
// default root; an operator's own value is never overridden.
func scanEnv() []string {
	env := os.Environ()
	if templatesDir == "" || os.Getenv("NUCLEI_TEMPLATES_DIR") != "" {
		return env
	}
	return append(env, "NUCLEI_TEMPLATES_DIR="+templatesDir)
}

func readFindings(path string) []finding {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []finding
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var x finding
		if json.Unmarshal([]byte(line), &x) == nil {
			out = append(out, x)
		}
	}
	return out
}

func summarise(findings []finding) (map[string]int, []string) {
	counts := map[string]int{}
	unique := map[string]finding{}
	for _, f := range findings {
		sev := severityOf(f)
		counts[sev]++
		key := f.TemplateID + "|" + firstNonEmpty(f.MatchedAt, f.URL, f.Host)
		if _, ok := unique[key]; !ok {
			unique[key] = f
		}
	}
	var sample []string
	for _, sev := range []string{"critical", "high", "medium", "low", "info", "unknown"} {
		n := 0
		for _, f := range unique {
			if severityOf(f) != sev {
				continue
			}
			sample = append(sample, fmt.Sprintf("[%-8s] %s  %s", strings.ToUpper(sev), firstNonEmpty(f.TemplateID, f.MatcherName, "?"), firstNonEmpty(f.MatchedAt, f.URL, f.Host)))
			n++
			if n >= topFindings {
				break
			}
		}
	}
	sort.Strings(sample)
	return counts, sample
}

func severityOf(f finding) string {
	if s := strings.ToLower(f.Info.Severity); s != "" {
		return s
	}
	return "unknown"
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func countString(counts map[string]int) string {
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low", "info", "unknown"} {
		if counts[sev] > 0 {
			parts = append(parts, fmt.Sprintf("%s:%d", sev, counts[sev]))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "  ")
}

func lastBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func appendAudit(entry map[string]any) {
	_ = os.MkdirAll(scanDir, 0o755)
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(scanDir, "scans.log.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(line, '\n'))
}

// --- scope ---------------------------------------------------------------

func scopeRules() []string {
	b, err := os.ReadFile(scopeFile)
	if err != nil {
		return nil
	}
	var rules []string
	for _, line := range strings.Split(string(b), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if line = strings.TrimSpace(line); line != "" {
			rules = append(rules, line)
		}
	}
	return rules
}

func hostOf(target string) string {
	host := strings.TrimSpace(target)
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if i := strings.IndexAny(host, "/?"); i >= 0 {
		host = host[:i]
	}
	if strings.HasPrefix(host, "[") {
		if i := strings.IndexByte(host, ']'); i >= 0 {
			host = host[:i+1]
		}
	} else if strings.Count(host, ":") == 1 {
		if i := strings.LastIndexByte(host, ':'); i >= 0 {
			host = host[:i]
		}
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

func hostInScope(host string, rules []string) bool {
	for _, rule := range rules {
		r := strings.TrimSuffix(strings.ToLower(rule), ".")
		if strings.HasPrefix(r, "*.") || strings.HasPrefix(r, ".") {
			suffix := strings.TrimPrefix(r, "*")
			if host == strings.TrimPrefix(suffix, ".") || strings.HasSuffix(host, suffix) {
				return true
			}
			continue
		}
		if strings.Contains(r, "/") {
			if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
				if _, n, err := net.ParseCIDR(r); err == nil && n.Contains(ip) {
					return true
				}
			}
			continue
		}
		if host == r {
			return true
		}
	}
	return false
}

func scopeError(hosts []string) string {
	if taskScoped {
		// The task-scoped MCP container has no direct egress: the runner's
		// per-task egress proxy enforces the authorized scope.
		return ""
	}
	rules := scopeRules()
	if len(rules) == 0 && !allowAny {
		return fmt.Sprintf("SCOPE NOT DEFINED - refusing to scan. Put every authorized host in %s (hostname, *.wildcard, or CIDR, one per line), or set NUCLEI_MCP_ALLOW_ANY=1 for lab use only.", scopeFile)
	}
	if len(rules) == 0 {
		return ""
	}
	var bad []string
	seen := map[string]bool{}
	for _, h := range hosts {
		host := hostOf(h)
		if !hostInScope(host, rules) && !seen[host] {
			seen[host] = true
			bad = append(bad, host)
		}
	}
	if len(bad) == 0 {
		return ""
	}
	sort.Strings(bad)
	return "OUT OF SCOPE - refusing to scan: " + strings.Join(bad, ", ") + ". Authorized targets live in " + scopeFile + "."
}

// --- environment/templates ------------------------------------------------

func environment(ctx context.Context) string {
	rules := scopeRules()
	var b strings.Builder
	fmt.Fprintf(&b, "scope file: %s\n", scopeFile)
	if allowAny {
		b.WriteString("NUCLEI_MCP_ALLOW_ANY: on (lab only)\n")
	} else {
		b.WriteString("NUCLEI_MCP_ALLOW_ANY: off\n")
	}
	if len(rules) == 0 {
		b.WriteString("NO SCOPE DEFINED - every scan is refused.\n")
	} else {
		b.WriteString("authorized targets:\n")
		for _, r := range rules {
			fmt.Fprintf(&b, "  %s\n", r)
		}
	}
	b.WriteString("scan evidence dir: " + scanDir + "\n\n")
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(pctx, nucleiBin, "-version").CombinedOutput()
	if err != nil {
		b.WriteString("nuclei: " + err.Error() + "\n")
	} else {
		b.WriteString(string(out))
	}
	b.WriteString("scanners:\n")
	for _, tool := range []string{"nuclei", "subfinder", "httpx", "dnsx", "naabu", "katana", "nmap"} {
		if p, err := exec.LookPath(tool); err == nil {
			fmt.Fprintf(&b, "  %-9s %s\n", tool, p)
		} else {
			fmt.Fprintf(&b, "  %-9s MISSING\n", tool)
		}
	}
	fmt.Fprintf(&b, "templates: %s (%d .yaml)\n", templatesDir, countTemplates())
	return b.String()
}

func templatesStatus() string {
	return fmt.Sprintf("templates: %s\ncount: %d .yaml files\nmode: locally mounted, read-only; no network update", templatesDir, countTemplates())
}

// updateTemplates asks the host-side updater to refresh the pinned templates
// image and recreate the one-shot volume loader. The MCP container has no
// Docker socket; the updater is the only privileged component.
func updateTemplates(ctx context.Context) string {
	if updaterURL == "" || updaterToken == "" {
		return templatesStatus() + "\n\nNo host updater configured. Run scripts/update-templates.sh on the host: it merges upstream into the templates basewarden branch, builds nuclei-templates:basewarden, and recreates the shared volume."
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(updaterURL, "/")+"/update", strings.NewReader("{}"))
	if err != nil {
		return "updater request error: " + err.Error()
	}
	req.Header.Set("Authorization", "Bearer "+updaterToken)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 20 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return "updater unreachable: " + err.Error()
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	out := strings.TrimSpace(string(body))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Sprintf("updater failed (HTTP %d): %s", resp.StatusCode, out)
	}
	if out == "" {
		out = "templates refreshed from the local nuclei-templates:basewarden image"
	}
	return out
}

func countTemplates() int {
	n := 0
	_ = filepath.WalkDir(templatesDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() && (strings.HasSuffix(path, ".yaml") || strings.HasSuffix(path, ".yml")) {
			n++
		}
		return nil
	})
	return n
}

// --- evidence read-back ---

// evidenceArgs selects one scan's JSONL evidence. max_bytes bounds the reply
// (the MCP result budget is small); a larger file is truncated with a note.
type evidenceArgs struct {
	RunID    string `json:"run_id" jsonschema:"the run_id nuclei_scan returned, e.g. 20261210T234550Z-549b35"`
	MaxBytes int    `json:"max_bytes,omitempty" jsonschema:"maximum bytes of JSONL to return (default 262144, cap 2097152)"`
	Encoding string `json:"encoding,omitempty" jsonschema:"text (default) or base64; base64 preserves the exact bytes when the caller writes the file itself"`
}

// evidenceRunID matches a scan run id and nothing that could leave scanDir.
var evidenceRunID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

func readEvidence(a evidenceArgs) string {
	runID := strings.TrimSpace(a.RunID)
	if !evidenceRunID.MatchString(runID) {
		return "run_id must be a scan run id (letters, digits, '-' and '_'), got " + strconv.Quote(a.RunID)
	}
	limit := a.MaxBytes
	if limit <= 0 {
		limit = 256 << 10
	}
	if limit > 2<<20 {
		limit = 2 << 20
	}
	path := filepath.Join(scanDir, runID+".jsonl")
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "no evidence for run " + runID + " in " + scanDir + " (nuclei_scan writes <run_id>.jsonl there; local lab targets scanned through this server only)"
		}
		return "cannot read evidence " + path + ": " + err.Error()
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return "cannot read evidence " + path + ": " + err.Error()
	}
	truncated := len(data) > limit
	if truncated {
		data = data[:limit]
	}
	switch strings.ToLower(strings.TrimSpace(a.Encoding)) {
	case "", "text":
		var b strings.Builder
		b.WriteString("run " + runID + " evidence (" + path + ")\n")
		b.Write(data)
		if truncated {
			b.WriteString("\n... truncated at " + strconv.Itoa(limit) + " bytes; raise max_bytes or read the file on the host\n")
		}
		return b.String()
	case "base64":
		// Decode with `base64 -d` to keep the exact bytes: a model writing the
		// text form can normalise JSON escapes (\u003c -> <), which changes the
		// evidence digest.
		return "run " + runID + " evidence base64 (" + strconv.Itoa(len(data)) + " bytes; decode with `base64 -d`)\n" +
			base64.StdEncoding.EncodeToString(data) + "\n"
	default:
		return "encoding must be \"text\" or \"base64\", got " + strconv.Quote(a.Encoding)
	}
}
