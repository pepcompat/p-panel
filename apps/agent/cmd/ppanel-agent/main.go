// Command ppanel-agent is the pPanel managed-host agent.
//
//	ppanel-agent enroll --center https://center:4000 --token ppe_... [--state-dir DIR]
//	ppanel-agent run [--config /etc/ppanel-agent/config.yaml]
//	ppanel-agent check-config [--config FILE]
//	ppanel-agent version
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/ppanel/ppanel/apps/agent/internal/agent"
	"github.com/ppanel/ppanel/apps/agent/internal/backupops"
	"github.com/ppanel/ppanel/apps/agent/internal/buildops"
	"github.com/ppanel/ppanel/apps/agent/internal/config"
	"github.com/ppanel/ppanel/apps/agent/internal/connpath"
	"github.com/ppanel/ppanel/apps/agent/internal/containerops"
	"github.com/ppanel/ppanel/apps/agent/internal/docker"
	"github.com/ppanel/ppanel/apps/agent/internal/enroll"
	"github.com/ppanel/ppanel/apps/agent/internal/execx"
	"github.com/ppanel/ppanel/apps/agent/internal/facts"
	"github.com/ppanel/ppanel/apps/agent/internal/firewall"
	"github.com/ppanel/ppanel/apps/agent/internal/handlers"
	"github.com/ppanel/ppanel/apps/agent/internal/host"
	"github.com/ppanel/ppanel/apps/agent/internal/jobs"
	"github.com/ppanel/ppanel/apps/agent/internal/logship"
	"github.com/ppanel/ppanel/apps/agent/internal/metrics"
	"github.com/ppanel/ppanel/apps/agent/internal/nginxops"
	"github.com/ppanel/ppanel/apps/agent/internal/plugins"
	"github.com/ppanel/ppanel/apps/agent/internal/provider"
	"github.com/ppanel/ppanel/apps/agent/internal/redact"
	"github.com/ppanel/ppanel/apps/agent/internal/sshkeys"
	"github.com/ppanel/ppanel/apps/agent/internal/state"
	"github.com/ppanel/ppanel/apps/agent/internal/transient"
	"github.com/ppanel/ppanel/apps/agent/internal/transport"
	"github.com/ppanel/ppanel/apps/agent/internal/version"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func usage(w io.Writer) {
	fmt.Fprint(w, `usage: ppanel-agent <command> [flags]

commands:
  enroll        enroll this host with a pPanel Center (one-time token)
  run           run the agent (heartbeat, task polling)
  check-config  validate config file and state directory
  version       print version information
  firewall-watchdog --state-dir DIR --apply-id ID
                internal: the detached P11 firewall watchdog (started by firewall.apply)
  adapter-exec --params FILE
                internal: runs one P12 plugin / database operation from a 0600 params file written by
                the agent (started as the transient unit ppanel-plugin-<id> under systemd)
`)
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "ppanel-agent %s (commit %s, built %s, protocol %s, %s %s/%s)\n",
			version.Version, version.Commit, version.BuildDate, version.ProtocolVersion, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0
	case "enroll":
		return cmdEnroll(args[1:], stdout, stderr)
	case "run":
		return cmdRun(args[1:], stderr)
	case "check-config":
		return cmdCheck(args[1:], stdout, stderr)
	case "firewall-watchdog":
		return cmdFirewallWatchdog(args[1:], stderr)
	case "adapter-exec":
		return cmdAdapterExec(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		usage(stdout)
		return 0
	}
	fmt.Fprintf(stderr, "unknown command %q\n", args[0])
	usage(stderr)
	return 2
}

// NewLogger returns a structured JSON logger {level, message, timestamp, ...}.
func NewLogger(w io.Writer, level string) *slog.Logger {
	var lv slog.Level
	_ = lv.UnmarshalText([]byte(level))
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: lv, ReplaceAttr: replaceAttr}))
}

func replaceAttr(groups []string, a slog.Attr) slog.Attr {
	if len(groups) > 0 {
		return a
	}
	switch a.Key {
	case slog.TimeKey:
		a.Key = "timestamp"
		a.Value = slog.StringValue(a.Value.Time().UTC().Format(time.RFC3339Nano))
	case slog.MessageKey:
		a.Key = "message"
	case slog.LevelKey:
		a.Value = slog.StringValue(strings.ToLower(a.Value.String()))
	}
	return a
}

// secretValues lists the values of a job secrets payload (for redaction).
func secretValues(s *transport.JobSecrets) []string {
	var out []string
	for _, v := range s.Env {
		out = append(out, v)
	}
	if s.RegistryAuth != nil {
		out = append(out, s.RegistryAuth.Password)
	}
	if s.Restic != nil {
		out = append(out, s.Restic.RepoPassword, s.Restic.RestPassword)
	}
	if s.GitAuth != nil {
		out = append(out, s.GitAuth.Header)
		if _, cred, ok := strings.Cut(s.GitAuth.Header, " "); ok {
			if _, tok, ok := strings.Cut(strings.TrimSpace(cred), " "); ok {
				out = append(out, tok)
			}
		}
	}
	return out
}

func cmdEnroll(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	center := fs.String("center", "", "Center API base URL, e.g. https://center.example:4000")
	token := fs.String("token", "", "one-time enrollment token (or env PPANEL_ENROLL_TOKEN)")
	cfgPath := fs.String("config", config.DefaultPath, "config file (for stateDir/centerUrl defaults)")
	stateDir := fs.String("state-dir", "", "state directory (overrides config)")
	caFile := fs.String("ca-file", "", "PEM CA to trust for the Center API (default: system roots)")
	force := fs.Bool("force", false, "re-enroll even if an identity exists")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *stateDir != "" {
		cfg.StateDir = *stateDir
	}
	if *center == "" {
		*center = cfg.CenterURL
	}
	if *token == "" {
		*token = os.Getenv("PPANEL_ENROLL_TOKEN")
	}
	if *center == "" || *token == "" {
		fmt.Fprintln(stderr, "enroll: --center and --token are required")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	eo := enroll.Options{CenterURL: *center, Token: *token, StateDir: cfg.StateDir, CAFile: *caFile, Force: *force,
		Provider: providerFacts(cfg, nil), SSHFacts: sshFacts, FirewallFacts: firewallFacts(cfg)}
	if !cfg.Plugins.Disabled {
		pc := newPluginFacts(cfg.StateDir, nil)
		eo.PluginFacts = func(ctx context.Context) *plugins.Facts { f := pc.Now(ctx); return &f }
	}
	id, err := enroll.Run(ctx, eo)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "enrolled: serverId=%s gateway=%s stateDir=%s\n", id.ServerID, id.GatewayURL, cfg.StateDir)
	return 0
}

// firewallFacts returns the P11 backend detection for the enrollment facts (nil when disabled).
func firewallFacts(cfg *config.Config) func(ctx context.Context) any {
	if cfg.Firewall.Disabled {
		return nil
	}
	return func(ctx context.Context) any {
		h := &firewall.Host{Exec: execx.System{}}
		return h.Detect(ctx)
	}
}

// sshFacts reads the P10 `ssh` fact from /etc/ssh (public host keys only).
func sshFacts() *sshkeys.Facts { return sshkeys.CollectFacts(sshkeys.DefaultEtcDir) }

// providerFacts returns the P9 provider fact source (DigitalOcean metadata,
// link-local, 2 s, no redirects), or nil when disabled in the local config.
func providerFacts(cfg *config.Config, log *slog.Logger) func(ctx context.Context) *provider.Info {
	if cfg.Provider.MetadataDisabled {
		return nil
	}
	cl := provider.NewDO(cfg.Provider.MetadataURL)
	return func(ctx context.Context) *provider.Info {
		in, err := cl.Fetch(ctx)
		if err != nil {
			if log != nil {
				log.Debug("no provider metadata", "error", err.Error())
			}
			return nil
		}
		return in
	}
}

func loadCfg(args []string, name string, stderr io.Writer) (*config.Config, *flag.FlagSet, bool) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", config.DefaultPath, "config file (YAML or JSON)")
	stateDir := fs.String("state-dir", "", "state directory (overrides config)")
	if err := fs.Parse(args); err != nil {
		return nil, nil, false
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return nil, nil, false
	}
	if *stateDir != "" {
		cfg.StateDir = *stateDir
		if err := cfg.Validate(); err != nil {
			fmt.Fprintln(stderr, err)
			return nil, nil, false
		}
	}
	return cfg, fs, true
}

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	cfg, _, ok := loadCfg(args, "check-config", stderr)
	if !ok {
		return 1
	}
	units, err := cfg.OwnedUnitSet()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	dir := state.Dir{Path: cfg.StateDir}
	report := map[string]any{"config": "ok", "stateDir": cfg.StateDir, "enrolled": dir.Enrolled(), "ownedUnits": len(units)}
	if _, err := os.Stat(cfg.StateDir); err == nil {
		if err := dir.CheckPerms(); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	if dir.Enrolled() {
		if _, _, leaf, err := dir.LoadTLS(); err != nil {
			fmt.Fprintln(stderr, "identity:", err)
			return 1
		} else {
			report["certNotAfter"] = leaf.NotAfter.UTC().Format(time.RFC3339)
		}
	}
	b, _ := json.MarshalIndent(report, "", "  ")
	fmt.Fprintln(stdout, string(b))
	return 0
}

func cmdRun(args []string, stderr io.Writer) int {
	cfg, _, ok := loadCfg(args, "run", stderr)
	if !ok {
		return 1
	}
	log := NewLogger(stderr, cfg.LogLevel)
	// P5: redaction registry (job secret values) and the log pipeline. The
	// agent's own log is tee'd (≥ info) into the pipeline when enabled.
	red := redact.New()
	var pipe *logship.Pipeline
	if cfg.Logs.Enabled {
		sink := logship.NewAgentSink()
		log = slog.New(logship.NewTee(log.Handler(), sink, &slog.HandlerOptions{ReplaceAttr: replaceAttr}))
		var dcli *docker.Client
		if cfg.Logs.HasLogSource(config.LogSourceContainer) {
			dcli = docker.New(cfg.DockerSocket)
		}
		p, err := logship.New(logship.Options{Logs: cfg.Logs, StateDir: cfg.LogStateDir(), Docker: dcli, Redactor: red, Sink: sink,
			Log: log.With("component", "logship")})
		if err != nil {
			log.Error("log pipeline init failed; log shipping disabled", "error", err.Error())
		} else {
			pipe = p
			log.Info("log shipping enabled", "sources", len(cfg.Logs.Sources), "bufferCapBytes", cfg.Logs.BufferCapBytes)
		}
	}
	// secrets fetched for a job are registered for redaction (values stay in memory only)
	fetchSecrets := func(ctx context.Context, a *agent.Agent) (*transport.JobSecrets, error) {
		s, err := a.FetchJobSecrets(ctx)
		if err == nil && s != nil {
			release := red.Register(secretValues(s)...)
			go func() { <-ctx.Done(); release() }()
		}
		return s, err
	}
	if _, err := cfg.OwnedUnitSet(); err != nil {
		log.Error("owned units invalid", "error", err.Error())
		return 1
	}
	gitBin, _ := execx.Find("git", "")
	env := &host.Env{Exec: execx.System{}, Docker: docker.New(cfg.DockerSocket), NginxBinary: cfg.NginxBinary,
		SystemctlBinary: cfg.SystemctlBinary, PhpFpmPoolGlob: cfg.PhpFpmPoolGlob, BuildEnabled: cfg.Build.Enabled, GitBinary: gitBin}
	sampler := &metrics.Sampler{}
	reg := jobs.NewRegistry()
	ngx, err := nginxops.New(nginxops.Options{Root: cfg.Nginx.Root, AllowedRoots: cfg.Nginx.AllowedRoots,
		StateDir: cfg.StateDir, NginxBinary: cfg.NginxBinary, SystemctlBinary: cfg.SystemctlBinary,
		Prefix: cfg.Nginx.Prefix, ConfFile: cfg.Nginx.ConfFile, Exec: execx.System{}})
	if err != nil {
		log.Error("nginx operations config invalid", "error", err.Error())
		return 1
	}
	// F-3: roll back an nginx job the previous agent process did not finish
	// (journal left behind), before any job is accepted.
	rctx, rcancel := context.WithTimeout(context.Background(), 2*time.Minute)
	if rec, err := ngx.RecoverInterrupted(rctx); err != nil {
		log.Error("nginx interrupted-job recovery failed", "error", err.Error())
	} else if rec != nil {
		lvl := slog.LevelWarn
		if rec.Outcome != nginxops.RecoveryRestored {
			lvl = slog.LevelError
		}
		log.Log(rctx, lvl, "nginx job interrupted by an agent restart: recovery attempted", "outcome", rec.Outcome, "kind", rec.Kind,
			"revisionId", rec.RevisionID, "jobId", rec.JobID, "backupId", rec.BackupID, "reason", rec.Reason, "problems", rec.Problems)
	}
	rcancel()
	// container.* jobs: the ONLY user of the write-capable Engine client; the secrets
	// channel is wired once the agent (mTLS gateway client) exists.
	var a *agent.Agent
	ctr := containerops.New(containerops.Options{Engine: docker.NewEngine(cfg.DockerSocket), Log: log.With("component", "containers"),
		Secrets: func(ctx context.Context) (*transport.JobSecrets, error) { return fetchSecrets(ctx, a) }})
	deps := &handlers.Deps{Host: env, Sampler: sampler, OwnedUnits: cfg.OwnedUnitSet, Nginx: ngx, Containers: ctr,
		// P9 network.diagnose / http.probe: Center endpoints come from the agent's connection manager.
		// P10 ssh.keys.sync: the local ssh.* policy decides which accounts may be managed.
		SSH: &sshkeys.Syncer{AllowedUsers: cfg.SSH.AllowedUsers, AllowRoot: cfg.SSH.AllowRoot},
		Network: &handlers.NetworkDeps{
			Endpoints:   func() []connpath.Endpoint { return a.Conn().Endpoints() },
			ProbeCenter: func(ctx context.Context) []connpath.ProbeResult { return a.Conn().ProbeNow(ctx) },
		}}
	// image.build / source.inspect: only when the operator enabled builds in the LOCAL
	// config. Only then does the agent hold an Engine that may call /build and push.
	if cfg.Build.Enabled {
		deps.Builds = buildops.New(buildops.Options{Engine: docker.NewBuildEngine(cfg.DockerSocket), Exec: execx.System{},
			GitBinary: gitBin, WorkDir: cfg.BuildWorkDir(), AllowedHosts: cfg.Build.GitHostsAllowlist,
			Log:     log.With("component", "builds"),
			Secrets: func(ctx context.Context) (*transport.JobSecrets, error) { return fetchSecrets(ctx, a) }})
		log.Info("build node enabled", "gitHosts", cfg.Build.GitHostsAllowlist, "workDir", cfg.BuildWorkDir(), "git", gitBin != "")
	}
	// backup.* / restore.run: only when the operator enabled backups in the LOCAL config
	// and a host restic >= 0.17 is verified here (→ "backup" capability).
	if cfg.Backup.Enabled {
		bin, found := execx.Find("restic", cfg.Backup.ResticPath)
		ver := ""
		if found {
			vctx, vcancel := context.WithTimeout(context.Background(), 15*time.Second)
			v, verr := backupops.DetectRestic(vctx, execx.System{}, bin)
			vcancel()
			if verr != nil {
				log.Error("restic check failed; backups disabled", "binary", bin, "error", verr.Error())
			} else {
				ver = v
			}
		} else {
			log.Error("restic binary not found; backups disabled", "resticPath", cfg.Backup.ResticPath)
		}
		if ver != "" {
			deps.Backups = backupops.New(backupops.Options{Engine: docker.NewEngine(cfg.DockerSocket), Exec: execx.System{},
				ResticBin: bin, ResticVersion: ver, HelperImage: cfg.Backup.HelperImage, WorkDir: cfg.BackupWorkDir(),
				StateDir: cfg.StateDir, Hostname: facts.Hostname(), LockApp: ctr.LockApp, Log: log.With("component", "backups"),
				Secrets: func(ctx context.Context) (*transport.JobSecrets, error) { return fetchSecrets(ctx, a) }})
			env.BackupReady = true
			log.Info("backups enabled", "restic", ver, "helperImage", cfg.Backup.HelperImage != "", "workDir", cfg.BackupWorkDir())
		}
	}
	// P11 firewall.* jobs: on unless the LOCAL config disables them. Start-up reconciliation resolves
	// applies whose watchdog is gone (agent/host restart) before any job is accepted.
	if !cfg.Firewall.Disabled {
		fw := newFirewallManager(cfg.StateDir, log.With("component", "firewall"))
		fw.Probe = func(ctx context.Context, probeURL string) firewall.ProbeOutcome {
			r, ok := a.Conn().ProbeFor(ctx, probeURL)
			if !ok {
				return firewall.ProbeOutcome{Error: "NO_ENDPOINT"}
			}
			return firewall.ProbeOutcome{OK: r.OK, URL: r.URL, Path: r.Path, LatencyMs: r.LatencyMs, Error: r.Error}
		}
		fctx, fcancel := context.WithTimeout(context.Background(), 2*time.Minute)
		if acts := fw.Reconcile(fctx); len(acts) > 0 {
			log.Warn("firewall applies reconciled at start-up", "actions", acts)
		}
		fcancel()
		deps.Firewall = fw
	}
	// P12 plugin.* / db.postgres.* jobs: on unless the LOCAL config disables them.
	var pluginCache *plugins.Cache
	if !cfg.Plugins.Disabled {
		pr, err := newPluginRunner(cfg, log.With("component", "plugins"))
		if err != nil {
			log.Error("plugin jobs disabled: cannot resolve the agent binary", "error", err.Error())
		} else {
			pluginCache = newPluginFacts(cfg.StateDir, log.With("component", "plugin-facts"))
			deps.Plugins = &handlers.PluginDeps{Runner: pr, Facts: pluginCache, Redact: red.Register}
			mode := transient.ModeDirect
			if _, ok := transient.UnderSystemd(nil, nil); ok {
				mode = transient.ModeSystemd
			}
			log.Info("plugin jobs enabled", "adapters", plugins.AdapterIDs(), "execMode", mode,
				"environment", cfg.Plugins.Environment, "labForceVerifyFailure", cfg.Plugins.LabTestHooks.ForceVerifyFailure)
		}
	}
	handlers.RegisterAll(reg, deps)
	opts := agent.Options{Config: cfg, Registry: reg, Host: env, Sampler: sampler, Logger: log,
		Containers: &logship.Collector{Docker: docker.New(cfg.DockerSocket)}, Provider: providerFacts(cfg, log), SSHFacts: sshFacts}
	if pipe != nil {
		opts.Logs = pipe
	}
	if deps.Firewall != nil {
		opts.Firewall = deps.Firewall.Report
	}
	if pluginCache != nil {
		opts.Plugins = pluginCache.Get
	}
	a, err = agent.New(opts)
	if err != nil {
		log.Error("agent init failed", "error", err.Error())
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := a.Run(ctx); err != nil {
		log.Error("agent exited", "error", err.Error())
		return 1
	}
	return 0
}

// newFirewallManager builds the P11 firewall manager (agent and watchdog share it).
func newFirewallManager(stateDir string, log *slog.Logger) *firewall.Manager {
	return &firewall.Manager{StateDir: stateDir, Host: &firewall.Host{Exec: execx.System{}}, Log: log,
		SpawnWatchdog: spawnFirewallWatchdog}
}

// spawnFirewallWatchdog starts THIS binary as `firewall-watchdog` outside the agent's lifetime: as a
// transient systemd unit when the agent runs under systemd (survives a unit stop/restart/upgrade), else
// (or if systemd-run fails) in its own session via setsid (survives an agent crash/kill).
func spawnFirewallWatchdog(stateDir, applyID string) (firewall.WatchdogStart, error) {
	self, err := os.Executable()
	if err != nil {
		return firewall.WatchdogStart{}, err
	}
	if r, err := filepath.EvalSymlinks(self); err == nil {
		self = r
	}
	sp := &firewall.Spawner{Self: filepath.Clean(self), Exec: execx.System{}}
	return sp.Spawn(stateDir, applyID)
}

// selfBinary is this agent's resolved absolute path (adapter-exec / watchdog re-exec it).
func selfBinary() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(self); err == nil {
		self = r
	}
	return filepath.Clean(self), nil
}

func newPluginFacts(stateDir string, log *slog.Logger) *plugins.Cache {
	return &plugins.Cache{Env: plugins.SystemEnv(log), Store: plugins.NewStore(stateDir), TTL: 60 * time.Second}
}

func newPluginRunner(cfg *config.Config, log *slog.Logger) (*plugins.Runner, error) {
	self, err := selfBinary()
	if err != nil {
		return nil, err
	}
	hooks := cfg.Plugins.LabTestHooks.ForceVerifyFailure
	lab := cfg.Plugins.Environment == "lab"
	return &plugins.Runner{StateDir: cfg.StateDir, Log: log,
		Transient: &transient.Runner{Self: self, Exec: execx.System{}},
		HooksFor: func(adapter string) plugins.Hooks {
			// config validation already refuses hooks outside `environment: lab`; checked again here
			for _, a := range hooks {
				if lab && a == adapter {
					return plugins.Hooks{ForceVerifyFailure: true}
				}
			}
			return plugins.Hooks{}
		}}, nil
}

// cmdAdapterExec runs ONE plugin / database operation described by a 0600 params file the agent wrote
// (docs/AGENT_PROTOCOL.md P12). It prints exactly one JSON envelope line on stdout; logs go to stderr.
func cmdAdapterExec(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("adapter-exec", flag.ContinueOnError)
	fs.SetOutput(stderr)
	params := fs.String("params", "", "0600 params file written by the agent")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	log := NewLogger(stderr, "info").With("component", "adapter-exec")
	enc := json.NewEncoder(stdout)
	req, err := plugins.ReadParamsFile(*params)
	if err != nil {
		_ = enc.Encode(plugins.ExecEnvelope{Error: &plugins.ErrorInfo{Code: plugins.CodeAdapterExecFailed, Message: err.Error()}})
		return 1
	}
	log.Info("adapter-exec start", "kind", req.Kind, "invocation", os.Getenv("INVOCATION_ID") != "")
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	out := plugins.Execute(ctx, plugins.SystemEnv(log), req)
	if err := enc.Encode(out); err != nil {
		return 1
	}
	log.Info("adapter-exec done", "kind", req.Kind, "ok", out.OK)
	return 0
}

// cmdFirewallWatchdog is the detached watchdog process (docs/AGENT_PROTOCOL.md P11).
func cmdFirewallWatchdog(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("firewall-watchdog", flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", "", "agent state directory")
	applyID := fs.String("apply-id", "", "apply id")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *stateDir == "" || !filepath.IsAbs(*stateDir) || !firewall.ApplyIDRe.MatchString(*applyID) {
		fmt.Fprintln(stderr, "firewall-watchdog: --state-dir (absolute) and a valid --apply-id are required")
		return 2
	}
	log := NewLogger(stderr, "info").With("component", "firewall-watchdog")
	m := newFirewallManager(filepath.Clean(*stateDir), log)
	if err := m.RunWatchdog(context.Background(), *applyID); err != nil {
		log.Error("firewall-watchdog failed", "applyId", *applyID, "error", err.Error())
		return 1
	}
	return 0
}
