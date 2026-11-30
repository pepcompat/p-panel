// Package plugins implements the P12 built-in plugin adapters (docs/P12_PLUGINS_CONTRACT.md §1–§4):
// typed, allowlisted package/runtime installs with preflight, verification and rollback, the
// db.postgres.* jobs, and the `plugins` / `runtimes` / `databases` facts.
//
// Manifests are data, adapters are code: every package name, service, port, config template and check
// lives here. The Center only selects an adapter by id and passes typed options, which are validated
// again by the adapter. Every command is an exec argv through execx (no shell), with `--` before
// positional arguments and DEBIAN_FRONTEND=noninteractive. Host-changing work runs in
// `ppanel-agent adapter-exec` (a transient systemd unit when the agent runs under systemd).
package plugins

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/ppanel/ppanel/apps/agent/internal/jobs"
)

// Error codes (contract §5 + agent-side).
const (
	CodeInvalidOption     = "INVALID_OPTION"
	CodeUntrustedSource   = "UNTRUSTED_SOURCE"
	CodeAdapterMissing    = "ADAPTER_MISSING"
	CodeUnsupportedOS     = "UNSUPPORTED_OS"
	CodePackageConflict   = "PACKAGE_CONFLICT"
	CodePortInUse         = "PORT_IN_USE"
	CodeDiskLow           = "DISK_LOW"
	CodeDependencyMissing = "DEPENDENCY_MISSING"
	CodeAlreadyInstalled  = "ALREADY_INSTALLED"
	CodeServiceExists     = "SERVICE_EXISTS"
	CodePublicBind        = "PUBLIC_BIND"
	CodePreflightFailed   = "PREFLIGHT_FAILED"
	CodeVerifyFailed      = "VERIFY_FAILED"
	CodeManualRecovery    = "REQUIRES_MANUAL_RECOVERY"
	CodePluginsDisabled   = "PLUGINS_DISABLED"
	CodePluginBusy        = "PLUGIN_BUSY"
	CodeNotInstalled      = "PLUGIN_NOT_INSTALLED"
	CodeNotManaged        = "PLUGIN_NOT_MANAGED"
	CodeInstallFailed     = "INSTALL_FAILED"
	CodeOperationFailed   = "PLUGIN_OPERATION_FAILED"
	CodeAdapterExecFailed = "ADAPTER_EXEC_FAILED"
	CodeDBNotInstalled    = "DB_NOT_INSTALLED"
	CodeDBNotManaged      = "DB_NOT_MANAGED"
	CodeDBExists          = "DB_EXISTS"
	CodeDBRoleExists      = "DB_ROLE_EXISTS"
	CodeDBFailed          = "DB_OPERATION_FAILED"
)

// Severity of a preflight finding.
const (
	SevBlocking = "blocking"
	SevWarning  = "warning"
)

// Job kinds handled by adapter-exec.
const (
	KindPreflight = "plugin.preflight"
	KindInstall   = "plugin.install"
	KindVerify    = "plugin.verify"
	KindRestart   = "plugin.restart"
	KindUninstall = "plugin.uninstall"
	KindUpdate    = "plugin.update"
	KindDBStatus  = "db.postgres.status"
	KindDBCreate  = "db.postgres.create"
	KindDBRotate  = "db.postgres.rotate"
	KindDBDrop    = "db.postgres.drop"
)

// PluginKinds are the plugin.* job types.
var PluginKinds = []string{KindPreflight, KindInstall, KindVerify, KindRestart, KindUninstall, KindUpdate}

// DBKinds are the db.postgres.* job types.
var DBKinds = []string{KindDBStatus, KindDBCreate, KindDBRotate, KindDBDrop}

var (
	// OperationIDRe: the Center sends uuids; the id names a transient unit and a state directory.
	OperationIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	// PluginIDRe / AdapterIDRe: contract §1 manifest id syntax.
	PluginIDRe  = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)
	AdapterIDRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)
	// VersionIDRe: manifest version ids ("16", "8.3", "22.11.0", "archive").
	VersionIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)
	sha256Re    = regexp.MustCompile(`^[a-f0-9]{64}$`)
	optionKeyRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,40}$`)
	// nodeURLRe is the ONLY artifact URL shape accepted: an official nodejs.org/dist linux tarball.
	nodeURLRe = regexp.MustCompile(`^https://nodejs\.org/dist/v([0-9]{1,3}\.[0-9]{1,4}\.[0-9]{1,4})/node-v([0-9]{1,3}\.[0-9]{1,4}\.[0-9]{1,4})-linux-(x64|arm64)\.tar\.(gz|xz)$`)
)

// Artifact is one pinned download (signed manifest: versions[].artifacts[arch]).
type Artifact struct {
	URL    string `json:"url"`
	Sha256 string `json:"sha256"`
}

// Params are the plugin.* job params (contract §2).
type Params struct {
	OperationID string                     `json:"operationId,omitempty"`
	PluginID    string                     `json:"pluginId"`
	Adapter     string                     `json:"adapter"`
	VersionID   string                     `json:"versionId,omitempty"`
	Options     map[string]json.RawMessage `json:"options,omitempty"`
	// Artifacts: per-arch map ({"arm64": {url, sha256}}) or a single {url, sha256}.
	Artifacts json.RawMessage `json:"artifacts,omitempty"`
	// DependsOn: optional adapter ids (of the manifest's dependsOn plugins) that must already be installed.
	DependsOn []string `json:"dependsOn,omitempty"`
	// Center-side plan context (plugin.preflight; apps/api pluginPreflightParams). Informational ids, plus
	// the manifest's ports / conflicting packages / services / free-space floor, which the agent only ever
	// uses for READ-ONLY checks in addition to its own compiled-in lists (never for what it installs).
	PlanID       string          `json:"planId,omitempty"`
	TargetID     string          `json:"targetId,omitempty"`
	Action       string          `json:"action,omitempty"`
	Ports        []Port          `json:"ports,omitempty"`
	Conflicts    *ConflictsParam `json:"conflicts,omitempty"`
	Services     []string        `json:"services,omitempty"`
	MinFreeBytes *int64          `json:"minFreeBytes,omitempty"`
}

// ConflictsParam is the manifest's conflicts block as sent with plugin.preflight.
type ConflictsParam struct {
	Packages []string `json:"packages"`
}

var (
	uuidRe       = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	debPackageRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,63}$`)
	unitRe       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9@._-]{0,127}\.service$`)
	actionSet    = map[string]bool{"install": true, "verify": true, "restart": true, "uninstall": true, "update": true}
)

// Request is a fully validated plugin request (what adapter-exec receives).
type Request struct {
	OperationID string              `json:"operationId,omitempty"`
	PluginID    string              `json:"pluginId"`
	Adapter     string              `json:"adapter"`
	VersionID   string              `json:"versionId,omitempty"`
	Options     Options             `json:"options"`
	Artifacts   map[string]Artifact `json:"artifacts,omitempty"`
	DependsOn   []string            `json:"dependsOn,omitempty"`
	// AdapterKnown is false when the adapter id is not compiled into this agent (preflight only:
	// ADAPTER_MISSING finding; every mutating kind is refused before ack).
	AdapterKnown bool `json:"adapterKnown"`
	// Read-only preflight extras from the Center (validated syntax).
	Action         string   `json:"action,omitempty"`
	ExtraPorts     []Port   `json:"extraPorts,omitempty"`
	ExtraConflicts []string `json:"extraConflicts,omitempty"`
	ExtraServices  []string `json:"extraServices,omitempty"`
	MinFreeBytes   int64    `json:"minFreeBytes,omitempty"`
	// Raw is the strictly decoded params this request was validated from (handed to adapter-exec as is,
	// where it is validated again).
	Raw Params `json:"-"`
}

// Options are the typed, validated adapter options (canonical form; the union of all adapters).
type Options struct {
	// fail2ban
	SSHDJail    *bool `json:"sshdJail,omitempty"`
	BanTimeSec  int   `json:"banTimeSec,omitempty"`
	FindTimeSec int   `json:"findTimeSec,omitempty"`
	MaxRetry    int   `json:"maxRetry,omitempty"`
	// docker-engine
	Compose *bool `json:"compose,omitempty"`
	// php-fpm
	Extensions []string `json:"extensions,omitempty"`
	// postgresql
	Bind string `json:"bind,omitempty"`
	Port int    `json:"port,omitempty"`
}

func invalidOption(format string, a ...any) error {
	return jobs.Errorf(CodeInvalidOption, format, a...)
}

func invalid(format string, a ...any) error {
	return jobs.Errorf(jobs.RejectedInvalidParams, format, a...)
}

// DecodeParams strictly decodes and validates plugin.* params. kind decides whether an unknown adapter
// is a finding (preflight) or a refusal (everything else).
func DecodeParams(kind string, raw json.RawMessage) (Request, error) {
	var p Params
	if err := jobs.DecodeStrict(raw, &p); err != nil {
		return Request{}, invalid("plugin params: %v", sanitizeErr(err))
	}
	return ValidateParams(kind, p)
}

// ValidateParams validates already-decoded params (also used by adapter-exec on its params file).
func ValidateParams(kind string, p Params) (Request, error) {
	r := Request{OperationID: p.OperationID, PluginID: p.PluginID, Adapter: p.Adapter, VersionID: p.VersionID, Raw: p}
	if kind != KindPreflight || p.OperationID != "" {
		if !OperationIDRe.MatchString(p.OperationID) {
			return r, invalid("operationId must match %s", OperationIDRe.String())
		}
	}
	if !PluginIDRe.MatchString(p.PluginID) {
		return r, invalid("pluginId must match %s", PluginIDRe.String())
	}
	if !AdapterIDRe.MatchString(p.Adapter) {
		return r, invalid("adapter must match %s", AdapterIDRe.String())
	}
	if p.VersionID != "" && !VersionIDRe.MatchString(p.VersionID) {
		return r, invalidOption("versionId must match %s", VersionIDRe.String())
	}
	if len(p.DependsOn) > 16 {
		return r, invalid("dependsOn: at most 16 entries")
	}
	for _, d := range p.DependsOn {
		if !AdapterIDRe.MatchString(d) {
			return r, invalid("dependsOn entries must be adapter ids")
		}
	}
	r.DependsOn = append([]string(nil), p.DependsOn...)
	if err := validatePlanExtras(kind, p, &r); err != nil {
		return r, err
	}
	a, known := Lookup(p.Adapter)
	r.AdapterKnown = known
	if !known {
		if kind == KindPreflight {
			return r, nil // reported as the ADAPTER_MISSING finding
		}
		return r, jobs.Errorf(CodeAdapterMissing, "adapter %q is not built into this agent", p.Adapter)
	}
	opts, err := a.decodeOptions(p.Options)
	if err != nil {
		return r, err
	}
	r.Options = opts
	if err := a.checkVersion(p.VersionID); err != nil {
		return r, err
	}
	arts, err := decodeArtifacts(p.Artifacts)
	if err != nil {
		return r, err
	}
	if a.Scope == ScopeApp {
		if kind != KindVerify && kind != KindUninstall && kind != KindRestart && len(arts) == 0 {
			return r, invalidOption("adapter %s needs artifacts (url + sha256 from the signed manifest)", a.ID)
		}
		for _, art := range arts {
			if err := checkNodeArtifact(art, p.VersionID); err != nil {
				return r, err
			}
		}
		if (kind == KindVerify || kind == KindUninstall || kind == KindRestart) && len(arts) == 0 {
			if _, err := NodeVersionDir(p.VersionID); err != nil {
				return r, err
			}
		}
	} else if len(arts) > 0 {
		return r, invalidOption("adapter %s takes no artifacts (packages come from the Ubuntu archive)", a.ID)
	}
	r.Artifacts = arts
	return r, nil
}

func validatePlanExtras(kind string, p Params, r *Request) error {
	if kind != KindPreflight && (p.PlanID != "" || p.TargetID != "" || p.Action != "" || p.Ports != nil ||
		p.Conflicts != nil || p.MinFreeBytes != nil) {
		return invalid("planId/targetId/action/ports/conflicts/minFreeBytes are plugin.preflight fields")
	}
	for _, id := range []string{p.PlanID, p.TargetID} {
		if id != "" && !uuidRe.MatchString(id) {
			return invalid("planId/targetId must be uuids")
		}
	}
	if p.Action != "" && !actionSet[p.Action] {
		return invalid("action must be install|verify|restart|uninstall|update")
	}
	r.Action = p.Action
	if len(p.Ports) > 20 {
		return invalid("ports: at most 20")
	}
	for _, pt := range p.Ports {
		if pt.Port < 1 || pt.Port > 65535 || (pt.Proto != "tcp" && pt.Proto != "udp") {
			return invalid("ports entries must be {port 1..65535, proto tcp|udp}")
		}
		if pt.Proto == "tcp" {
			r.ExtraPorts = append(r.ExtraPorts, pt)
		}
	}
	if p.Conflicts != nil {
		if len(p.Conflicts.Packages) > 50 {
			return invalid("conflicts.packages: at most 50")
		}
		for _, c := range p.Conflicts.Packages {
			if !debPackageRe.MatchString(c) {
				return invalid("conflicts.packages entries must be Debian package names")
			}
		}
		r.ExtraConflicts = append([]string(nil), p.Conflicts.Packages...)
	}
	if len(p.Services) > 10 {
		return invalid("services: at most 10")
	}
	for _, u := range p.Services {
		if !unitRe.MatchString(u) {
			return invalid("services entries must be .service unit names")
		}
	}
	if kind == KindPreflight {
		r.ExtraServices = append([]string(nil), p.Services...)
	}
	if p.MinFreeBytes != nil {
		if *p.MinFreeBytes < 0 || *p.MinFreeBytes > 1<<50 {
			return invalid("minFreeBytes out of range")
		}
		r.MinFreeBytes = *p.MinFreeBytes
	}
	return nil
}

// sanitizeErr keeps json errors short and never echoes values (only types/fields).
func sanitizeErr(err error) string {
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

var archKeys = map[string]bool{"amd64": true, "arm64": true, "x64": true}

func decodeArtifacts(raw json.RawMessage) (map[string]Artifact, error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return nil, nil
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(t, &probe); err != nil {
		return nil, invalidOption("artifacts must be an object")
	}
	out := map[string]Artifact{}
	if _, single := probe["url"]; single {
		a, err := decodeArtifact(t)
		if err != nil {
			return nil, err
		}
		arch, err := artifactArch(a.URL)
		if err != nil {
			return nil, err
		}
		out[arch] = a
		return out, nil
	}
	if len(probe) > 4 {
		return nil, invalidOption("artifacts: at most 4 architectures")
	}
	for k, v := range probe {
		if !archKeys[k] {
			return nil, invalidOption("artifacts: unknown architecture key")
		}
		a, err := decodeArtifact(v)
		if err != nil {
			return nil, err
		}
		arch := k
		if arch == "x64" {
			arch = "amd64"
		}
		if ua, err := artifactArch(a.URL); err != nil {
			return nil, err
		} else if ua != arch {
			return nil, jobs.Errorf(CodeUntrustedSource, "artifact for %s points at a %s tarball", arch, ua)
		}
		out[arch] = a
	}
	return out, nil
}

func decodeArtifact(raw json.RawMessage) (Artifact, error) {
	var a Artifact
	if err := jobs.DecodeStrict(raw, &a); err != nil {
		return a, invalidOption("artifact must be {url, sha256}")
	}
	if !sha256Re.MatchString(a.Sha256) {
		return a, invalidOption("artifact sha256 must be 64 lowercase hex")
	}
	return a, nil
}

// artifactArch validates the URL against the trust list and returns its Go arch.
func artifactArch(u string) (string, error) {
	m := nodeURLRe.FindStringSubmatch(u)
	if len(u) > 300 || m == nil || m[1] != m[2] {
		return "", jobs.Errorf(CodeUntrustedSource, "artifact URL is not an official https://nodejs.org/dist/v<ver>/node-v<ver>-linux-<x64|arm64>.tar.gz tarball")
	}
	pu, err := url.Parse(u)
	if err != nil || pu.User != nil || pu.RawQuery != "" || pu.Fragment != "" || pu.Host != "nodejs.org" {
		return "", jobs.Errorf(CodeUntrustedSource, "artifact URL is off the trust list")
	}
	if m[3] == "x64" {
		return "amd64", nil
	}
	return "arm64", nil
}

// ArtifactVersion returns the exact Node.js version of a trusted artifact URL ("22.11.0").
func ArtifactVersion(u string) string {
	if m := nodeURLRe.FindStringSubmatch(u); m != nil {
		return m[1]
	}
	return ""
}

func checkNodeArtifact(a Artifact, versionID string) error {
	v := ArtifactVersion(a.URL)
	if versionID == "" {
		return nil
	}
	want := strings.TrimPrefix(strings.TrimSuffix(versionID, ".x"), "v")
	if v != want && !strings.HasPrefix(v, want+".") {
		return invalidOption("artifact version %s does not match versionId", v)
	}
	return nil
}

var nodeVersionRe = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,4}\.[0-9]{1,4}$`)

// NodeVersionDir validates an exact Node.js version used as a directory name.
func NodeVersionDir(v string) (string, error) {
	v = strings.TrimPrefix(v, "v")
	if !nodeVersionRe.MatchString(v) {
		return "", invalidOption("nodejs-app needs an exact version (x.y.z) as versionId or an artifact")
	}
	return v, nil
}

// ---------------- option decoding helpers ----------------

type optKind int

const (
	optBool optKind = iota
	optInt
	optEnum
	optList
	optDuration
)

type optSpec struct {
	kind     optKind
	min, max int
	values   []string // enum / list members
	maxItems int
}

func decodeOptionMap(raw map[string]json.RawMessage, specs map[string]optSpec) (map[string]any, error) {
	out := map[string]any{}
	if len(raw) > 32 {
		return nil, invalidOption("too many options")
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !optionKeyRe.MatchString(k) {
			return nil, invalidOption("option key is not a valid identifier")
		}
		sp, ok := specs[k]
		if !ok {
			return nil, invalidOption("unknown option %q for this adapter", k)
		}
		v, err := decodeOption(k, raw[k], sp)
		if err != nil {
			return nil, err
		}
		if v != nil {
			out[k] = v
		}
	}
	return out, nil
}

func decodeOption(k string, raw json.RawMessage, sp optSpec) (any, error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return nil, nil
	}
	switch sp.kind {
	case optBool:
		var b bool
		if err := json.Unmarshal(t, &b); err != nil {
			return nil, invalidOption("option %s must be a boolean", k)
		}
		return b, nil
	case optInt, optDuration:
		n, err := intValue(t, sp.kind == optDuration)
		if err != nil || n < sp.min || n > sp.max {
			return nil, invalidOption("option %s must be an integer %d..%d", k, sp.min, sp.max)
		}
		return n, nil
	case optEnum:
		var s string
		if err := json.Unmarshal(t, &s); err != nil || !contains(sp.values, s) {
			return nil, invalidOption("option %s must be one of %s", k, strings.Join(sp.values, "|"))
		}
		return s, nil
	case optList:
		var items []string
		if err := json.Unmarshal(t, &items); err != nil {
			var s string
			if err2 := json.Unmarshal(t, &s); err2 != nil {
				return nil, invalidOption("option %s must be a list of strings", k)
			}
			items = nil
			for _, x := range strings.Split(s, ",") {
				if x = strings.TrimSpace(x); x != "" {
					items = append(items, x)
				}
			}
		}
		if len(items) > sp.maxItems {
			return nil, invalidOption("option %s: at most %d entries", k, sp.maxItems)
		}
		seen := map[string]bool{}
		out := []string{}
		for _, x := range items {
			if !contains(sp.values, x) {
				return nil, invalidOption("option %s: value is not in the adapter's allowlist (%s)", k, strings.Join(sp.values, ","))
			}
			if !seen[x] {
				seen[x] = true
				out = append(out, x)
			}
		}
		sort.Strings(out)
		return out, nil
	}
	return nil, invalidOption("option %s: unsupported type", k)
}

var durationRe = regexp.MustCompile(`^([0-9]{1,6})([smhdw])$`)

// intValue accepts a JSON integer, or a string of digits; durations also accept "10m", "1h", "1d", "1w".
func intValue(t []byte, duration bool) (int, error) {
	var n json.Number
	dec := json.NewDecoder(bytes.NewReader(t))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return 0, err
	}
	switch x := v.(type) {
	case json.Number:
		n = x
	case string:
		if duration {
			if m := durationRe.FindStringSubmatch(x); m != nil {
				base, _ := strconv.Atoi(m[1])
				mult := map[string]int{"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m[2]]
				return base * mult, nil
			}
		}
		if len(x) == 0 || len(x) > 9 || strings.TrimLeft(x, "0123456789") != "" {
			return 0, fmt.Errorf("not an integer")
		}
		n = json.Number(x)
	default:
		return 0, fmt.Errorf("not an integer")
	}
	s := n.String()
	if strings.ContainsAny(s, ".eE+-") || len(s) > 9 {
		return 0, fmt.Errorf("not a plain integer")
	}
	return strconv.Atoi(s)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func boolPtr(b bool) *bool { return &b }
