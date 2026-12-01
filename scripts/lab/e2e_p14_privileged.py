#!/usr/bin/env python3
"""pPanel P14-04 privileged-operations E2E (docs/P14_CERTIFICATION_CONTRACT.md §2). LAB ONLY.

ONE Center (apps/api/dist/main.js) with the P10 (SSH lab endpoints), P11 (Center source/destination CIDRs, fast
firewall sweeper, fake DigitalOcean), P12 (catalog signed at run time) and P13 (MCP resource URL + service secret)
environments, plus the real apps/mcp server and the official MCP SDK client:

  1. SSH (P10, lab-node-s): generated ed25519 key deployed by the agent, host key scanned + trusted (agentMatch),
     production grant -> awaiting approval -> second person approves -> session without step-up refused -> session
     with step-up -> terminal round-trip (`id -un` = ops, exit 0);
  2. a shared firewall policy on a production group (lab-node-f1 nftables / lab-node-f2 UFW) -> awaiting approval;
     start before approval and self-approval refused; second person approves -> canary f1 committed before f2 ->
     completed (P11);
  3. a plugin install with approval: fail2ban on production lab-node-p1 -> plan awaiting approval -> self-approval
     refused -> second person approves -> executed -> fail2ban active, `fail2ban-client ping` -> pong (P12);
  4. an AI client deploys to UAT over MCP (w3_deployment_create via the SDK client), then requests production ->
     awaiting approval (no AI approve path) -> a human approves with step-up -> the approved digest is deployed (P13).

Prereqs: dev compose up + prisma migrate deploy; scripts/lab/up.sh + scripts/lab/images.sh;
`pnpm --filter @ppanel/api build` + `pnpm --filter @ppanel/mcp build`. Nothing on :4000/:4443/:4200. The script
brings up p10 / p11 / p12 when they are down (p12 is RESET = fresh dpkg state unless --no-reset; packages come from
the live Ubuntu archive) and leaves them up (certify.sh takes profiles down).
Run: python3 -I scripts/lab/e2e_p14_privileged.py [--no-reset] [--out docs/evidence/<date>/certification/p14-privileged.json]
"""
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _p14 as L  # noqa: E402

S = L.Suite("privileged", "docs/P14_CERTIFICATION_CONTRACT.md §2 P14-04")
ctx = {}
SERVICE_SECRET = "ppmss_" + L.secrets.token_hex(24)
L.SENSITIVE.append(SERVICE_SECRET)
SSH_PORTS = {L.NODE_S: 52222, L.F1: 52231, L.F2: 52232}
P12 = os.path.join(L.LAB, "p12-plugins.sh")


def build_catalog():
    tmp = tempfile.mkdtemp(prefix="ppanel-p14-catalog-")
    S.cleanups.append(lambda: shutil.rmtree(tmp, ignore_errors=True))
    src, out, key = os.path.join(tmp, "src"), os.path.join(tmp, "catalog"), os.path.join(tmp, "lab.key")
    shutil.copytree(os.path.join(L.ROOT, "catalog/plugins"), src, ignore=shutil.ignore_patterns("README*", "*.md"))
    L.sh("node", os.path.join(L.ROOT, "scripts/catalog/sign.mjs"), "--gen-key", key)
    pub = open(key + ".pub").read().strip()
    L.sh("node", os.path.join(L.ROOT, "scripts/catalog/sign.mjs"), "--key", key, "--out", out, "--src", src)
    os.remove(key)  # the private key never outlives the signing step
    return out, pub


def setup():
    for c in (L.NODE_B, "ppanel-lab-dind", "ppanel-lab-registry"):
        if not L.running(c):
            raise SystemExit(f"{c} not running: scripts/lab/up.sh first")
    L.require_builds("apps/api/dist/main.js", "apps/mcp/dist/main.js", ".lab/images.env")
    L.require_free_ports(4000, 4443, 4200)
    L.p10_up()
    L.p11_up()
    if "--no-reset" in sys.argv and L.running(L.P1):
        pass
    else:
        L.sh(P12, "reset", timeout=2400)
    removed = L.node_b_reset()
    L.ssh_reset_target(L.NODE_S)
    L.reset_node_firewalls([L.Agent(L.F1, "/etc/ppanel-agent/config.yaml"),
                            L.Agent(L.F2, "/etc/ppanel-agent/config.yaml")])
    if not L.dx(L.F2, "ufw status 2>&1 || true", check=False).startswith("Status: active"):
        L.dx(L.F2, "ufw --force enable >/dev/null")
    catalog, pub = build_catalog()
    env = L.center_env(
        PPANEL_SSH_LAB_ENDPOINTS=",".join(f"127.0.0.1:{p}" for p in SSH_PORTS.values()),
        PPANEL_CENTER_SOURCE_CIDRS=f"{L.labnet_gateway()}/32",
        PPANEL_CENTER_DEST_CIDRS=f"{L.center_dest(L.F1)}/32",
        PPANEL_DO_API_BASE="http://127.0.0.1:58090",
        PPANEL_FIREWALL_SWEEP_INTERVAL_MS="2000",
        PPANEL_CATALOG_DIR=catalog, PPANEL_CATALOG_TRUSTED_KEYS=pub,
        PPANEL_BACKUP_REPORT_TOKEN=L.secrets.token_hex(24),
        PPANEL_MCP_RESOURCE_URL=L.MCP_URL, PPANEL_MCP_SERVICE_SECRET=SERVICE_SECRET)
    boot = L.start_center("privileged", env)
    L.start_mcp("privileged", SERVICE_SECRET)
    admin = L.owner()
    op = L.ops_admin(admin, "priv-operator")
    approver = L.ops_admin(admin, "priv-approver")
    owner = L.make_user(admin, "priv-ai-owner", [{"roleKey": "platform_owner", "scopeType": "global"}])
    retired = L.retire_servers(admin, op, ("p14-priv-",))
    _, ps = L.call("GET", "/firewall/policies?limit=100", admin, expect=200)
    for p in L.data_list(ps):
        if p["name"].startswith("p14-priv-") and not p.get("archivedAt"):
            L.call("POST", f"/firewall/policies/{p['id']}/archive", op, {}, expect=(200, 409, 422))
    ctx.update(admin=admin, op=op, approver=approver, owner=owner, img=L.images())
    S.meta["center"] = {"env": sorted(k for k in env if k.startswith("PPANEL_")), "bootSec": boot}
    S.step("setup: Center (SSH lab endpoints, firewall CIDRs, run-time signed catalog, MCP AS) + MCP server up; "
           "operator, approver, AI owner with TOTP; lab targets reset", True, retiredServers=retired,
           removedManagedContainers=removed, vmDiskPct=L.vm_disk_pct())


# ---------------------------------------------------------------- 1. SSH

def ssh():
    admin, op, approver = ctx["admin"], ctx["op"], ctx["approver"]
    ag = L.Agent(L.NODE_S, "/etc/ppanel-agent/config.yaml")
    S.cleanups.append(ag.stop)
    sid = ag.enroll(admin, f"p14-priv-node-s-{L.TAG}", "uat")
    L.wait_online(admin, sid)
    eng = L.make_user(admin, "priv-engineer", [{"roleKey": "ops_admin", "scopeType": "server", "scopeId": sid}])
    L.call("PUT", f"/servers/{sid}/ssh/endpoints", op,
           [{"path": "public", "host": "127.0.0.1", "port": 52222, "allowedUsers": [L.SSH_USER]}], expect=200)
    cred, dep = L.ssh_credential(admin, op, sid, f"p14-priv-{L.TAG}")
    ak = L.dx(L.NODE_S, f"cat /home/{L.SSH_USER}/.ssh/authorized_keys")
    fps = L.host_fps()
    trusted = L.ssh_scan_and_trust(op, sid, fps)
    leak = "PRIVATE KEY" in json.dumps(cred) or "privateKey" in json.dumps(cred)
    S.step("P14-04.1 SSH: ed25519 key generated (metadata only) and deployed to `ops` by the agent; host keys "
           "scanned and trusted with step-up (agentMatch true)",
           cred["algorithm"] == "ssh-ed25519" and not leak and cred["fingerprintSha256"] in ak
           and ak.splitlines()[0] == L.FOREIGN_LINE and trusted and all(k.get("agentMatch") for k in trusted),
           credential={k: cred.get(k) for k in ("id", "algorithm", "fingerprintSha256")},
           deployment=dep.get("status"), trusted=[k["fingerprintSha256"] for k in trusted])
    L.set_env(ctx["op"], sid, "production")
    _, g = L.ssh_grant(eng, sid, "p14 privileged production access")
    gid = g["data"]["id"]
    st_early, p_early = L.ssh_session(eng, gid, expect=None)
    st_self, p_self = L.call("POST", f"/ssh/grants/{gid}/approve", eng, {"grantHash": g["data"].get("grantHash")},
                             step_up=True)
    _, ap = L.call("POST", f"/ssh/grants/{gid}/approve", approver, {"grantHash": g["data"].get("grantHash")},
                   expect=200, step_up=True)
    st_ns, p_ns = L.ssh_session(eng, gid, expect=None)
    _, s = L.ssh_session(eng, gid, step_up=True)
    r = L.ws_run(s["data"], [{"waitMessage": "ready"}, {"stdin": f"echo p14-{L.TAG}; id -un\n"},
                             {"waitOutput": f"p14-{L.TAG}\\r?\\n(\\x1b\\[[0-9;?]*[A-Za-z])*{L.SSH_USER}"},
                             {"stdin": "exit 0\n"}, {"waitClose": 15000}])
    ex = L.ws_msg(r, "exit") or {}
    S.step("P14-04.1 SSH production grant: awaiting approval (session refused), requester cannot approve, second "
           "person approves with step-up; session without step-up refused; with step-up -> terminal: `id -un` = ops, "
           "exit 0",
           g["data"]["status"] == "awaiting_approval" and st_early == 403 and st_self == 403
           and ap["data"]["status"] == "active" and st_ns == 403 and L.ws_msg(r, "ready") is not None
           and r.get("error") is None and ex.get("code") == 0,
           grant=g["data"]["status"], sessionBeforeApproval=(st_early, L.err(p_early)),
           selfApproval=(st_self, L.err(p_self)), sessionWithoutStepUp=(st_ns, L.err(p_ns)), ws=L.ws_summary(r))


# ---------------------------------------------------------------- 2. firewall

def firewall():
    admin, op, approver = ctx["admin"], ctx["op"], ctx["approver"]
    a1, a2 = L.Agent(L.F1, "/etc/ppanel-agent/config.yaml"), L.Agent(L.F2, "/etc/ppanel-agent/config.yaml")
    S.cleanups += [a1.stop, a2.stop]
    s1 = a1.enroll(admin, f"p14-priv-node-f1-{L.TAG}", "uat")
    s2 = a2.enroll(admin, f"p14-priv-node-f2-{L.TAG}", "uat")
    for sid in (s1, s2):
        L.wait_online(admin, sid)
    for sid, c in ((s1, L.F1), (s2, L.F2)):
        L.call("PUT", f"/servers/{sid}/ssh/endpoints", op,
               [{"path": "public", "host": "127.0.0.1", "port": SSH_PORTS[c], "allowedUsers": [L.SSH_USER]}],
               expect=200)

    def detected(sid, kind):
        v = L.get(f"/firewall/servers/{sid}", admin)
        return v if (v.get("backend") or {}).get("kind") == kind and v.get("observation") else None
    for sid, kind in ((s1, "nftables"), (s2, "ufw")):
        try:
            L.poll(lambda: detected(sid, kind), 90, 3, f"{kind} detected")
        except SystemExit:
            L.call("POST", f"/firewall/servers/{sid}/inspect", op, {}, expect=202)
            L.poll(lambda: detected(sid, kind), 90, 3, f"{kind} detected after inspect")
    for sid in (s1, s2):
        L.call("PATCH", f"/servers/{sid}", op, {"environment": "production"}, expect=200, step_up=True)
    _, g = L.call("POST", "/server-groups", op, {"name": f"p14-priv-grp-{L.TAG}", "environment": "production"},
                  expect=201)
    gid = g["data"]["id"]
    for sid in (s1, s2):
        L.call("PATCH", f"/servers/{sid}", op, {"groupId": gid}, expect=200, step_up=True)
    rules = [L.fw_ssh_rule("22,52231,52232"), L.FW_WEB,
             {"id": "deny-telnet", "direction": "in", "action": "deny", "protocol": "tcp", "ports": "23"}]
    pid, ver = L.fw_policy(op, f"p14-priv-shared-{L.TAG}", rules, L.FW_ACCEPT)
    L.fw_assign(op, pid, "group", gid)
    _, cr = L.fw_rollout(op, pid, ver["id"], expect=201, canaryServerIds=[s1])
    r = cr["data"]
    st_early, early = L.fw_start(op, r["id"], r.get("requiredAcknowledgements"), expect=None)
    st_self, self_ap = L.call("POST", f"/firewall/rollouts/{r['id']}/approve", op, {"planHash": r.get("planHash")},
                              step_up=True)
    st_ap, _ = L.call("POST", f"/firewall/rollouts/{r['id']}/approve", approver, {"planHash": r.get("planHash")},
                      step_up=True)
    S.step("P14-04.2 shared firewall policy on a production group (f1 nftables + f2 UFW) -> awaiting_approval; start "
           "before approval refused; self-approval 403; second person approves with step-up",
           r["status"] == "awaiting_approval" and st_early in (403, 409, 422) and st_self == 403 and st_ap == 200,
           created=r["status"], earlyStart=(st_early, L.err(early)), selfApproval=(st_self, L.err(self_ap)),
           approve=st_ap)
    L.fw_start(op, r["id"], r.get("requiredAcknowledgements"))
    order_ok, seen = [True], []

    def progress():
        x = L.fw_get(op, r["id"])
        c, o = L.fw_target(x, s1), L.fw_target(x, s2)
        seen.append(((c or {}).get("status"), (o or {}).get("status")))
        if (o or {}).get("status") not in ("pending", None) and (c or {}).get("status") != "committed":
            order_ok[0] = False
        return x if x["status"] in ("completed", "partially_applied", "failed") else None
    fin = L.poll(progress, 360, 1, "firewall rollout terminal")
    c, o = L.fw_target(fin, s1), L.fw_target(fin, s2)
    S.step("P14-04.2 canary f1 committed before f2 started -> completed; per-target verification; f1 `inet ppanel` "
           "and f2 tagged UFW rules hold the policy; SSH still reachable",
           fin["status"] == "completed" and order_ok[0] and (c or {}).get("stage") == "canary"
           and all((t or {}).get("status") == "committed" and (t or {}).get("verification") for t in (c, o))
           and L.nft_rule_ids(L.F1) == ["deny-telnet", "ssh-center", "web"]
           and L.ufw_tagged_ids(L.F2) == ["deny-telnet", "ssh-center", "web"]
           and L.ssh_banner(52231) and L.ssh_banner(52232),
           rollout=fin["status"], canary=L.fw_tsum(c), other=L.fw_tsum(o), transitions=sorted(set(map(str, seen)))[:10])


# ---------------------------------------------------------------- 3. plugin

def plugin():
    admin, op, approver = ctx["admin"], ctx["op"], ctx["approver"]
    name = f"p14-priv-node-p1-{L.TAG}"
    _, e = L.call("POST", "/enrollments", admin, {"name": name, "environment": "production", "ttlMinutes": 10},
                  expect=201)
    L.SENSITIVE.append(e["data"]["token"])
    L.sh(P12, "enroll", "p1", timeout=240, env=dict(os.environ, PPANEL_ENROLL_TOKEN=e["data"]["token"]))
    S.cleanups.append(lambda: L.sh(P12, "stop-agents", check=False))
    sid = next(s["id"] for s in L.data_list(L.call("GET", "/servers?limit=100", admin, expect=200)[1])
               if s["name"] == name)
    L.wait_online(admin, sid)
    _, cat = L.call("GET", "/plugins?limit=100", op, expect=200)
    f2b = next((x for x in L.data_list(cat) if x["id"] == "fail2ban"), {})
    _, p = L.call("POST", "/plugins/fail2ban/plans", op, {"serverIds": [sid], "action": "install",
                                                         "options": {"sshJail": True, "banTime": "1h",
                                                                     "maxRetry": "5"}}, expect=201)
    plan = L.poll_get(f"/plugin-plans/{p['data']['planId']}", op, lambda x: x["status"] != "preflighting", 300)
    st_early, early = L.call("POST", f"/plugin-plans/{plan['planId']}/execute", op, {"planHash": plan["planHash"]},
                             step_up=True)
    st_self, self_ap = L.call("POST", f"/plugin-plans/{plan['planId']}/approve", op, {"planHash": plan["planHash"]},
                              step_up=True)
    st_ap, _ = L.call("POST", f"/plugin-plans/{plan['planId']}/approve", approver, {"planHash": plan["planHash"]},
                      step_up=True)
    S.step("P14-04.3 fail2ban on production p1: catalog entry trusted + installable; plan preflight ok -> "
           "awaiting_approval; execute before approval and self-approval refused; second person approves (step-up)",
           f2b.get("trust") == "trusted" and f2b.get("installable") is True and plan["status"] == "awaiting_approval"
           and st_early in (403, 409, 422) and st_self == 403 and st_ap == 200,
           plan=plan["status"], earlyExecute=(st_early, L.err(early)), selfApproval=(st_self, L.err(self_ap)),
           approve=st_ap)
    plan = L.get(f"/plugin-plans/{plan['planId']}", op)
    _, ex = L.call("POST", f"/plugin-plans/{plan['planId']}/execute", op, {"planHash": plan["planHash"]},
                   expect=202, step_up=True)
    op_id = next((t.get("operationId") for t in (ex["data"].get("targets") or []) if t.get("operationId")), None)
    if not op_id:
        op_id = next((t.get("operationId") for t in (L.get(f"/plugin-plans/{plan['planId']}", op).get("targets") or [])
                      if t.get("operationId")), None)
    opr = L.poll_get(f"/plugin-operations/{op_id}", op,
                     lambda o: o["status"] in ("succeeded", "failed", "rolled_back", "requires_manual_recovery"), 1500, 3)
    pong = L.dx(L.P1, "fail2ban-client ping 2>&1", check=False)
    active = L.dx(L.P1, "systemctl is-active fail2ban", check=False)
    S.step("P14-04.3 approved plan executed: operation succeeded, fail2ban installed + active, "
           "`fail2ban-client ping` -> pong",
           opr["status"] == "succeeded" and (opr.get("result") or {}).get("status") == "installed"
           and active == "active" and "pong" in pong,
           operation=opr["status"], result=(opr.get("result") or {}).get("status"), service=active, ping=pong[:40])


# ---------------------------------------------------------------- 4. AI deploy over MCP

def ai_deploy():
    admin, owner, approver, img = ctx["admin"], ctx["owner"], ctx["approver"], ctx["img"]
    ag = L.Agent(L.NODE_B)
    S.cleanups.append(ag.stop)
    sid = ag.enroll(admin, f"p14-priv-node-b-{L.TAG}", "uat")
    L.wait_online(admin, sid, caps=("docker",))
    mr = L.enable_managed_routing(admin, approver, sid)
    uat = f"p14priv-uat-{L.TAG}"
    _, a = L.call("POST", "/applications", admin, {"serverId": sid, "name": uat, "environment": "uat",
                                                   "domains": [f"{uat}.lab.test"], "containerPort": 8080,
                                                   "healthcheck": {"path": "/healthz"}}, expect=201)
    uat_app = a["data"]["id"]
    c_uat = L.make_mcp_client(owner, "p14-priv-uat", ["fleet:read", "deploy:read", "deploy:uat", "jobs:read"],
                              ["uat", "production"])
    c_prod = L.make_mcp_client(owner, "p14-priv-prod", ["deploy:read", "deploy:production:request",
                                                        "approvals:request"], ["uat", "production"])
    L.mcp_policy(owner, c_uat, "uat")
    L.mcp_policy(owner, c_prod, "production")
    rep = L.sdk({"scope": " ".join(c_uat["scopes"]), "steps": [
        {"op": "call", "name": "w3_deployment_create",
         "args": {"applicationId": uat_app, "image": img["PPANEL_LAB_IMAGE_WEB_V1"], "reason": "P14 AI UAT deploy",
                  "idempotencyKey": f"p14-uat-{L.TAG}"}}]}, c_uat)
    created = (rep.get("steps") or [{}])[0].get("result") or {}
    dep_id = created.get("resourceId")

    def done():
        r = L.sdk_call(c_uat, "w3_deployment_status", {"deploymentId": dep_id}).get("result") or {}
        return r if (r.get("data") or {}).get("done") else None
    final = L.poll(done, 300, 6, "UAT deployment via w3_deployment_status") if dep_id else {}
    code, body = L.site(L.NODE_B, f"{uat}.lab.test")
    S.step("P14-04.4 AI client (deploy:uat) over MCP with the official SDK: w3_deployment_create accepted without "
           "approval; w3_deployment_status -> succeeded; route serves v1",
           rep.get("ok") and mr["enabled"] and created.get("ok") and dep_id and not created.get("requiredApproval")
           and final.get("status") == "succeeded" and "v1" in body,
           protocol=rep.get("protocolVersion"), created=created.get("status"), error=created.get("error"),
           final=final.get("status"), site=(code, body[:40]))

    L.set_env(ctx["op"], sid, "production")
    prod = f"p14priv-prod-{L.TAG}"
    _, p = L.call("POST", "/applications", admin, {"serverId": sid, "name": prod, "environment": "production",
                                                   "domains": [f"{prod}.lab.test"], "containerPort": 8080,
                                                   "healthcheck": {"path": "/healthz"}}, expect=201)
    prod_app = p["data"]["id"]
    refused = L.sdk_call(c_uat, "w3_deployment_create",
                         {"applicationId": prod_app, "image": img["PPANEL_LAB_IMAGE_WEB_V2"], "reason": "x",
                          "idempotencyKey": f"p14-uat-prod-{L.TAG}"}).get("result") or {}
    req = L.sdk_call(c_prod, "w3_deployment_create",
                     {"applicationId": prod_app, "image": img["PPANEL_LAB_IMAGE_WEB_V2"],
                      "reason": "P14 AI production request", "idempotencyKey": f"p14-prod-{L.TAG}"}).get("result") or {}
    appr_id = (req.get("requiredApproval") or {}).get("approvalId")
    ap = L.get(f"/approvals/{appr_id}", admin) if appr_id else {}
    st_own, p_own = L.call("POST", f"/approvals/{appr_id}/approve", owner, {"planHash": ap.get("planHash")},
                           step_up=True)
    S.step("P14-04.4 production: the uat-scoped client is refused (forbidden); the deploy:production:request client "
           "gets awaiting_approval + requiredApproval (no approve tool); the client's owner cannot approve",
           (refused.get("error") or {}).get("category") == "forbidden" and req.get("status") == "awaiting_approval"
           and appr_id and st_own == 403,
           uatClientOnProd=(refused.get("error") or {}).get("code"), request=req.get("status"), approval=appr_id,
           ownerApprove=(st_own, L.err(p_own)))
    st_ok, _ = L.call("POST", f"/approvals/{appr_id}/approve", approver, {"planHash": ap.get("planHash")},
                      step_up=True)
    dep = L.poll_get(f"/deployments/{req['resourceId']}", admin, lambda d: d["status"] in L.DEPLOY_DONE, 300)
    ap2 = L.get(f"/approvals/{appr_id}", admin)
    code, body = L.site(L.NODE_B, f"{prod}.lab.test")
    S.step("P14-04.4 a human approves with step-up -> the exact approved digest is deployed to production "
           "(approval consumed)",
           st_ok in (200, 202) and dep["status"] == "succeeded" and dep["image"] == (ap.get("artifact") or {}).get("image")
           and "v2" in body and ap2["status"] == "consumed",
           approve=st_ok, status=dep["status"], image=dep["image"], approval=ap2["status"], site=(code, body[:40]))


def main(_):
    S.section("setup", setup)
    S.section("ssh", ssh, needs=("setup",), blocked_steps=["P14-04.1 SSH key, host key, grant, terminal"])
    S.section("firewall", firewall, needs=("setup",), blocked_steps=["P14-04.2 shared firewall policy canary"])
    S.section("plugin", plugin, needs=("setup",), blocked_steps=["P14-04.3 plugin install with approval"])
    S.section("ai", ai_deploy, needs=("setup",), blocked_steps=["P14-04.4 AI UAT + production deploy over MCP"])


if __name__ == "__main__":
    L.run(S, main)
