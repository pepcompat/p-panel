package plugins

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ppanel/ppanel/apps/agent/internal/jobs"
)

// DB names (contract §4).
var DBNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// ManagedComment marks databases and roles created by pPanel (drop/rotate refuse anything else).
const ManagedComment = "ppanel:managed"

var reservedDBNames = map[string]bool{"postgres": true, "template0": true, "template1": true, "public": true}

// reservedPrefixes: pg_ (PostgreSQL) and ppanel_ (pPanel's own) names are never created for an app.
var reservedPrefixes = []string{"pg_", "ppanel_"}

// DBParams are the db.postgres.* params. The password is only ever in the 0600 params file and on
// psql's stdin as a SCRAM-SHA-256 verifier computed here — never in argv, never logged.
type DBParams struct {
	OperationID string `json:"operationId,omitempty"`
	// InstanceID is the Center's DatabaseInstance id (informational; the agent manages the 16/main cluster).
	InstanceID string `json:"instanceId,omitempty"`
	Database   string `json:"database,omitempty"`
	Role       string `json:"role,omitempty"`
	Password   string `json:"password,omitempty"`
	Port       int    `json:"port,omitempty"`
	DropRole   *bool  `json:"dropRole,omitempty"`
}

// Redacted returns a copy without the password (for logs / results).
func (p DBParams) Redacted() DBParams { p.Password = ""; return p }

func checkDBName(field, v string) error {
	reserved := reservedDBNames[v]
	for _, p := range reservedPrefixes {
		reserved = reserved || strings.HasPrefix(v, p)
	}
	if !DBNameRe.MatchString(v) || reserved {
		return jobs.Errorf(CodeInvalidOption, "%s must match %s and not be reserved (postgres, template0/1, pg_*, ppanel_*)", field, DBNameRe.String())
	}
	return nil
}

func checkPassword(pw string) error {
	if len(pw) < 16 || len(pw) > 256 {
		return jobs.Errorf(CodeInvalidOption, "password must be 16..256 characters")
	}
	for i := 0; i < len(pw); i++ {
		if pw[i] < 0x21 || pw[i] > 0x7e {
			return jobs.Errorf(CodeInvalidOption, "password must be printable ASCII without spaces")
		}
	}
	return nil
}

// DecodeDBParams strictly decodes and validates db.postgres.* params (errors never echo the password).
func DecodeDBParams(kind string, raw json.RawMessage) (DBParams, error) {
	var p DBParams
	if err := jobs.DecodeStrict(raw, &p); err != nil {
		msg := err.Error()
		if strings.Contains(msg, "password") || len(msg) > 160 {
			msg = "malformed params"
		}
		return DBParams{}, invalid("db params: %s", msg)
	}
	return p, ValidateDBParams(kind, p)
}

// ValidateDBParams validates decoded db params for kind.
func ValidateDBParams(kind string, p DBParams) error {
	if p.OperationID != "" && !OperationIDRe.MatchString(p.OperationID) {
		return invalid("operationId must match %s", OperationIDRe.String())
	}
	if p.InstanceID != "" && !uuidRe.MatchString(p.InstanceID) {
		return invalid("instanceId must be a uuid")
	}
	if p.Port != 0 && (p.Port < 1024 || p.Port > 65535) {
		return jobs.Errorf(CodeInvalidOption, "port must be 1024..65535")
	}
	switch kind {
	case KindDBStatus:
		if p.Database != "" || p.Role != "" || p.Password != "" || p.DropRole != nil {
			return invalid("db.postgres.status takes only instanceId / port")
		}
	case KindDBCreate:
		if err := checkDBName("database", p.Database); err != nil {
			return err
		}
		if err := checkDBName("role", p.Role); err != nil {
			return err
		}
		if err := checkPassword(p.Password); err != nil {
			return err
		}
		if p.DropRole != nil {
			return invalid("dropRole is only for db.postgres.drop")
		}
	case KindDBRotate:
		if err := checkDBName("role", p.Role); err != nil {
			return err
		}
		if err := checkPassword(p.Password); err != nil {
			return err
		}
		if p.Database != "" {
			if err := checkDBName("database", p.Database); err != nil {
				return err
			}
		}
		if p.DropRole != nil {
			return invalid("dropRole is only for db.postgres.drop")
		}
	case KindDBDrop:
		if err := checkDBName("database", p.Database); err != nil {
			return err
		}
		if p.Role != "" {
			if err := checkDBName("role", p.Role); err != nil {
				return err
			}
		}
		if p.Password != "" {
			return invalid("db.postgres.drop takes no password")
		}
	default:
		return invalid("unknown db job %s", kind)
	}
	return nil
}

// ScramVerifier computes a PostgreSQL SCRAM-SHA-256 verifier (RFC 7677 / pg's scram_build_secret) so the
// server never sees, logs or stores the plaintext. Passwords are printable ASCII (SASLprep = identity).
func ScramVerifier(password string, salt []byte, iterations int) (string, error) {
	if len(salt) == 0 {
		salt = make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return "", err
		}
	}
	salted, err := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
	if err != nil {
		return "", err
	}
	mac := func(key []byte, msg string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	clientKey := mac(salted, "Client Key")
	stored := sha256.Sum256(clientKey)
	serverKey := mac(salted, "Server Key")
	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iterations, b64(salt), b64(stored[:]), b64(serverKey)), nil
}

func qi(name string) string { return `"` + name + `"` } // names are validated against DBNameRe

// psqlArgs is the runuser + psql argv (SQL on stdin, unaligned tuples-only, stop at first error).
func psqlArgs(port int) []string {
	return []string{"-u", "postgres", "--", "psql", "-X", "-q", "-A", "-t", "-F", "|", "-v", "ON_ERROR_STOP=1",
		"-p", strconv.Itoa(port), "-d", "postgres", "-f", "-"}
}

func (e *Env) psql(ctx context.Context, port int, sql string) (string, error) {
	res, err := e.exec(ctx, runOpts{timeout: 2 * time.Minute, stdin: []byte(sql), maxOut: 4 << 20}, "runuser", psqlArgs(port)...)
	if err != nil {
		var xe *ExitError
		if asExit(err, &xe) {
			// psql may echo the failing statement ("LINE 1: ..."): drop those lines so a verifier never leaks
			return string(res.Stdout), fmt.Errorf("psql exited %d: %s", xe.Code, truncate(stripStatementEcho(xe.Stderr), 400))
		}
		return string(res.Stdout), err
	}
	return string(res.Stdout), nil
}

// clusterPort returns the port of the 16/main cluster (pg_lsclusters), defaulting to want or 5432.
func (e *Env) clusterPort(ctx context.Context, want int) (int, string, error) {
	out, err := e.out(ctx, "pg_lsclusters", "-h")
	if err != nil {
		return 0, "", jobs.Errorf(CodeDBNotInstalled, "PostgreSQL is not installed on this server (pg_lsclusters: %s)", truncate(err.Error(), 200))
	}
	for _, c := range ParseLsClusters(out) {
		if c.Version == PostgresMajor && c.Cluster == "main" {
			if want != 0 && want != c.Port {
				return 0, "", jobs.Errorf(CodeInvalidOption, "the PostgreSQL cluster listens on %d, not %d", c.Port, want)
			}
			return c.Port, c.Status, nil
		}
	}
	return 0, "", jobs.Errorf(CodeDBNotInstalled, "no PostgreSQL %s/main cluster on this server", PostgresMajor)
}

// Cluster is one `pg_lsclusters` row.
type Cluster struct {
	Version string `json:"version"`
	Cluster string `json:"cluster"`
	Port    int    `json:"port"`
	Status  string `json:"status"`
	Owner   string `json:"owner"`
}

// ParseLsClusters parses `pg_lsclusters -h`.
func ParseLsClusters(out string) []Cluster {
	var cs []Cluster
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 5 {
			continue
		}
		port, err := strconv.Atoi(f[2])
		if err != nil {
			continue
		}
		cs = append(cs, Cluster{Version: f[0], Cluster: f[1], Port: port, Status: f[3], Owner: f[4]})
	}
	return cs
}

// DBInfo / RoleInfo are db.postgres.status rows.
type DBInfo struct {
	Name    string `json:"name"`
	Owner   string `json:"owner"`
	Managed bool   `json:"managed"`
}

type RoleInfo struct {
	Name       string `json:"name"`
	Login      bool   `json:"login"`
	Superuser  bool   `json:"superuser"`
	CreateDB   bool   `json:"createdb"`
	CreateRole bool   `json:"createrole"`
	Managed    bool   `json:"managed"`
}

// DBResult is the output of every db.postgres.* job.
type DBResult struct {
	Kind   string `json:"kind"`
	Status string `json:"status"` // ok (status) | created | rotated | dropped | failed
	// Existed: db.postgres.create found the pPanel-managed database + role already there (re-delivery);
	// the role's password was set to the requested one.
	Existed bool   `json:"existed,omitempty"`
	Message string `json:"message,omitempty"`
	// Service / Listen: apps/api dbPostgresStatusResultSchema names.
	Service         *ServiceState `json:"service,omitempty"`
	Listen          []string      `json:"listen"`
	Version         string        `json:"version,omitempty"`
	Port            int           `json:"port,omitempty"`
	ServiceActive   bool          `json:"serviceActive"`
	ListenAddresses []string      `json:"listenAddresses,omitempty"`
	PublicListener  bool          `json:"publicListener"`
	Database        string        `json:"database,omitempty"`
	Role            string        `json:"role,omitempty"`
	Owner           string        `json:"owner,omitempty"`
	Grants          []string      `json:"grants,omitempty"`
	RoleDropped     *bool         `json:"roleDropped,omitempty"`
	Databases       []DBInfo      `json:"databases,omitempty"`
	Roles           []RoleInfo    `json:"roles,omitempty"`
	Error           *ErrorInfo    `json:"error,omitempty"`
	ExecMode        string        `json:"execMode,omitempty"`
	Unit            string        `json:"unit,omitempty"`
}

const listSQL = `SELECT 'D|' || d.datname || '|' || pg_get_userbyid(d.datdba) || '|' || coalesce(shobj_description(d.oid, 'pg_database'), '')
  FROM pg_database d WHERE NOT d.datistemplate ORDER BY d.datname;
SELECT 'R|' || r.rolname || '|' || r.rolcanlogin::text || '|' || r.rolsuper::text || '|' || r.rolcreatedb::text || '|' || r.rolcreaterole::text || '|' || coalesce(shobj_description(r.oid, 'pg_authid'), '')
  FROM pg_roles r WHERE r.rolname !~ '^pg_' ORDER BY r.rolname;
`

func parseList(out string) ([]DBInfo, []RoleInfo) {
	dbs, roles := []DBInfo{}, []RoleInfo{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimSpace(l), "|")
		switch {
		case len(f) >= 4 && f[0] == "D":
			dbs = append(dbs, DBInfo{Name: f[1], Owner: f[2], Managed: f[3] == ManagedComment})
		case len(f) >= 7 && f[0] == "R":
			roles = append(roles, RoleInfo{Name: f[1], Login: f[2] == "true", Superuser: f[3] == "true", CreateDB: f[4] == "true",
				CreateRole: f[5] == "true", Managed: f[6] == ManagedComment})
		}
	}
	return dbs, roles
}

func userDatabases(ctx context.Context, e *Env, port int) ([]string, error) {
	if port == 0 {
		port = 5432
	}
	out, err := e.psql(ctx, port, listSQL)
	if err != nil {
		return nil, err
	}
	dbs, _ := parseList(out)
	var n []string
	for _, d := range dbs {
		if d.Name != "postgres" {
			n = append(n, d.Name)
		}
	}
	return n, nil
}

// RunDB executes one db.postgres.* job (inside adapter-exec, as root; psql runs as the postgres user).
func RunDB(ctx context.Context, e *Env, kind string, p DBParams) *DBResult {
	r := &DBResult{Kind: kind, Database: p.Database, Role: p.Role, Listen: []string{}}
	failR := func(code, msg string) *DBResult {
		r.Status = "failed"
		r.Error = &ErrorInfo{Code: code, Message: msg}
		r.Message = msg
		return r
	}
	port, status, err := e.clusterPort(ctx, p.Port)
	if err != nil {
		je, _ := err.(*jobs.Error)
		if je != nil {
			return failR(je.Code, je.Message)
		}
		return failR(CodeDBNotInstalled, err.Error())
	}
	r.Port, r.Version = port, PostgresMajor
	r.ServiceActive = e.unitActive(ctx, PostgresUnit) && status == "online"
	r.Service = &ServiceState{Unit: PostgresUnit, Active: r.ServiceActive}
	if ls, err := e.listeners(ctx); err == nil {
		for _, l := range ls {
			if l.Port == port {
				r.ListenAddresses = append(r.ListenAddresses, l.Addr)
				r.Listen = append(r.Listen, l.Addr)
				r.PublicListener = r.PublicListener || IsPublicAddr(l.Addr)
			}
		}
	}
	list := func() ([]DBInfo, []RoleInfo, error) {
		out, err := e.psql(ctx, port, listSQL)
		if err != nil {
			return nil, nil, err
		}
		d, ro := parseList(out)
		return d, ro, nil
	}
	dbs, roles, err := list()
	if err != nil {
		return failR(CodeDBFailed, err.Error())
	}
	findDB := func(n string) *DBInfo {
		for i := range dbs {
			if dbs[i].Name == n {
				return &dbs[i]
			}
		}
		return nil
	}
	findRole := func(n string) *RoleInfo {
		for i := range roles {
			if roles[i].Name == n {
				return &roles[i]
			}
		}
		return nil
	}
	switch kind {
	case KindDBStatus:
		r.Status, r.Databases, r.Roles = "ok", dbs, roles
		return r
	case KindDBCreate:
		db, role := findDB(p.Database), findRole(p.Role)
		if db != nil && !db.Managed {
			return failR(CodeDBExists, "database "+p.Database+" exists and was not created by pPanel")
		}
		if role != nil && !role.Managed {
			return failR(CodeDBRoleExists, "role "+p.Role+" exists and was not created by pPanel")
		}
		if db != nil && db.Owner != p.Role {
			return failR(CodeDBExists, "database "+p.Database+" is owned by another role")
		}
		ver, err := ScramVerifier(p.Password, nil, 4096)
		if err != nil {
			return failR(CodeDBFailed, "scram: "+err.Error())
		}
		var sql strings.Builder
		sql.WriteString("SET log_statement = 'none';\nSET log_min_duration_statement = -1;\n")
		if role == nil {
			fmt.Fprintf(&sql, "CREATE ROLE %s LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT PASSWORD '%s';\n", qi(p.Role), ver)
			fmt.Fprintf(&sql, "COMMENT ON ROLE %s IS '%s';\n", qi(p.Role), ManagedComment)
		} else {
			// re-delivery of the same create: keep the role, make sure its password is the requested one
			fmt.Fprintf(&sql, "ALTER ROLE %s LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '%s';\n", qi(p.Role), ver)
		}
		if db == nil {
			fmt.Fprintf(&sql, "CREATE DATABASE %s OWNER %s TEMPLATE template0 ENCODING 'UTF8';\n", qi(p.Database), qi(p.Role))
			fmt.Fprintf(&sql, "COMMENT ON DATABASE %s IS '%s';\n", qi(p.Database), ManagedComment)
		}
		fmt.Fprintf(&sql, "REVOKE ALL ON DATABASE %s FROM PUBLIC;\n", qi(p.Database))
		fmt.Fprintf(&sql, "GRANT CONNECT, TEMPORARY ON DATABASE %s TO %s;\n", qi(p.Database), qi(p.Role))
		if _, err := e.psql(ctx, port, sql.String()); err != nil {
			return failR(CodeDBFailed, err.Error())
		}
		if dbs, roles, err = list(); err != nil {
			return failR(CodeDBFailed, err.Error())
		}
		db2, role2 := findDB(p.Database), findRole(p.Role)
		if db2 == nil || role2 == nil || role2.Superuser || role2.CreateDB || role2.CreateRole || db2.Owner != p.Role {
			return failR(CodeDBFailed, "post-create check failed (database/role missing or role has elevated attributes)")
		}
		r.Owner = db2.Owner
		r.Grants = []string{"OWNER of " + p.Database, "CONNECT, TEMPORARY on " + p.Database, "no SUPERUSER, CREATEDB, CREATEROLE, REPLICATION, BYPASSRLS"}
		r.Status = "created"
		r.Existed = db != nil && role != nil
		return r
	case KindDBRotate:
		role := findRole(p.Role)
		if role == nil {
			return failR(CodeDBNotManaged, "role "+p.Role+" does not exist")
		}
		if !role.Managed {
			return failR(CodeDBNotManaged, "role "+p.Role+" was not created by pPanel")
		}
		ver, err := ScramVerifier(p.Password, nil, 4096)
		if err != nil {
			return failR(CodeDBFailed, "scram: "+err.Error())
		}
		sql := fmt.Sprintf("SET log_statement = 'none';\nALTER ROLE %s PASSWORD '%s';\n", qi(p.Role), ver)
		if _, err := e.psql(ctx, port, sql); err != nil {
			return failR(CodeDBFailed, err.Error())
		}
		r.Status = "rotated"
		return r
	case KindDBDrop:
		db := findDB(p.Database)
		if db == nil {
			r.Status = "dropped" // idempotent: already gone
			f := false
			r.RoleDropped = &f
			return r
		}
		if !db.Managed {
			return failR(CodeDBNotManaged, "database "+p.Database+" was not created by pPanel; refusing to drop it")
		}
		roleName := p.Role
		if roleName == "" {
			roleName = db.Owner
		}
		if _, err := e.psql(ctx, port, fmt.Sprintf("DROP DATABASE %s WITH (FORCE);\n", qi(p.Database))); err != nil {
			return failR(CodeDBFailed, err.Error())
		}
		dropped := false
		if role := findRole(roleName); role != nil && role.Managed && (p.DropRole == nil || *p.DropRole) {
			// a role that still owns objects elsewhere is kept (DROP ROLE fails); reported, not an error
			if _, err := e.psql(ctx, port, fmt.Sprintf("DROP ROLE %s;\n", qi(roleName))); err == nil {
				dropped = true
			}
		}
		r.Role = roleName
		r.RoleDropped = &dropped
		r.Status = "dropped"
		return r
	}
	return failR(CodeDBFailed, "unknown kind")
}

func stripStatementEcho(s string) string {
	var keep []string
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "LINE ") || strings.HasPrefix(t, "^") || strings.Contains(t, "SCRAM-SHA-256$") ||
			strings.Contains(strings.ToUpper(t), "PASSWORD") {
			continue
		}
		keep = append(keep, t)
	}
	return strings.Join(keep, " ")
}

func asExit(err error, target **ExitError) bool {
	x, ok := err.(*ExitError)
	if ok {
		*target = x
	}
	return ok
}
