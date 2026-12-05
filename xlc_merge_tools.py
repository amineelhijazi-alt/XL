#!/usr/bin/env python3
"""
xlc_merge_tools.py - XLC CLD -> ENT merge helpers (Panorama)
READ-ONLY: never changes the config. Every sub-command only PRINTS the Panorama
CLI commands to paste (configure mode) + writes them to a .txt file.

Sub-commands
  tag     Add a tag: a reference rule + every rule above (or below) it,
          or a list of rules (names or UUIDs).
  zones   Zone calculation (ENT routing AFTER the merge) -> commands that ADD
          the missing zones (never replace).
  nat224  For rules allowing a real XL host (10.224/10.225/10.227/10.228) that
          is NATed on XL EU1/EU2, ADD the matching NAT IP 10.38.34.x (+ zone
          Internal if missing). Extra hosts: --nat-map file "real_ip,nat_ip".
  extract Export selected rules + every object they use (address, groups,
          services, tags, app-groups): set commands for another Panorama,
          a readable CSV with resolved IPs, and the raw XML.

Config source (one of):
  --panorama <host> [--insecure] [--user <login>]
                                  XML API, candidate config. Auth: --user (password asked,
                                  hidden), else env PAN_API_KEY, else API key prompt
  --xml-file <file>               exported Panorama config

Rule selection (zones / nat224): --tag <tag> and/or --uuid-file <file> (one rule
UUID per line, e.g. from the traffic log "rule_uuid"), or --all.

Examples
  python3 xlc_merge_tools.py tag    --panorama P --insecure --dg DG_CLD --ref-rule "RULE-X" --tag FR-XLC-CLD-PR
  python3 xlc_merge_tools.py tag    --panorama P --insecure --dg DG_CLD --ref-rule "RULE-X" --direction below --tag FR-XLC-CLD-PR
  python3 xlc_merge_tools.py tag    --panorama P --insecure --dg DG_CLD --rules-file my_rules.txt --tag FR-XLC-CLD-PR
  python3 xlc_merge_tools.py zones  --panorama P --insecure --dg DG_ENT --tag FR-XLC-CLD-PR
  python3 xlc_merge_tools.py zones  --panorama P --insecure --dg DG_ENT --uuid-file gwan_uuids.txt
  python3 xlc_merge_tools.py nat224 --panorama P --insecure --dg DG_ENT --uuid-file uuids_10224.txt
  python3 xlc_merge_tools.py nat224 --panorama P --insecure --dg DG_ENT --tag FR-XLC-CLD-PR --nat-map extra_nat.txt
  python3 xlc_merge_tools.py extract --panorama P --insecure --dg DG_ENT --uuid-file gwan_uuids.txt --out-dir extract_gwan
"""
import argparse, csv, getpass, ipaddress, os, re, ssl, sys
import urllib.parse, urllib.request
import xml.etree.ElementTree as ET

BASE = "devices/entry[@name='localhost.localdomain']"

# ---------------- ENT VR AFTER the merge: route -> zone ----------------------
def ent_routes(zone_srv):
    r = [("0.0.0.0/0", "External"), ("10.247.7.144/29", "External")]   # default Intranet
    for p in ["172.18.250.16/29", "10.38.34.0/23", "10.38.40.0/22", "10.73.0.0/17",
              "10.73.94.152/29", "10.73.128.0/17", "10.76.0.0/16", "10.76.0.0/19",
              "10.76.104.0/21", "10.76.148.0/22", "10.76.160.0/22", "10.77.152.0/22",
              "10.107.3.0/24", "10.118.0.0/15", "10.118.128.0/20", "10.118.192.0/18",
              "10.119.128.0/20", "10.119.192.0/18", "10.224.56.66/32", "10.224.56.67/32"]:
        r.append((p, "Internal"))                                       # ae1.3075 XLC_AXA
    for p in ["10.36.250.120/29", "10.37.250.0/23", "10.107.60.80/28"]:
        r.append((p, "DMZ"))                                            # ae2.2075 / ae2.2130
    for p in ["10.38.44.40/29", "10.107.60.0/26", "10.38.45.0/24",      # ae2.1343
              "10.227.53.48/29", "10.39.216.0/24", "10.143.0.0/20",     # ae1.3933
              "10.143.192.0/23", "10.205.16.0/20", "10.205.32.0/20",
              "10.107.60.192/26"]:                                      # ae2.1349
        r.append((p, zone_srv))
    # 10.224.240.0/20: no static anymore -> default -> External (Intranet)
    return [(ipaddress.ip_network(p), z) for p, z in r]

# Real XL ranges that CLD sent to .66 (VRF XLC): after the merge -> Intranet default
XL_REAL = [ipaddress.ip_network(p) for p in [
    "172.17.0.0/16", "172.18.128.0/20", "172.23.128.0/20", "172.23.192.0/20",
    "172.24.0.0/16", "172.25.128.0/20", "172.28.124.0/24", "172.28.128.0/20",
    "172.28.192.0/20", "172.29.56.0/23", "172.29.88.0/23", "172.29.116.0/23",
    "172.29.136.0/23", "193.195.180.206/32", "209.201.128.0/17", "10.224.0.0/13",
    "10.80.0.0/16"]]

# XL host (real) -> NAT IP on XL EU1/EU2 (static bidirectional)
NAT_224 = {
    "10.224.56.66": "10.38.34.225", "10.224.100.111": "10.38.34.226",
    "10.225.40.185": "10.38.34.227", "10.225.40.182": "10.38.34.228",
    "10.225.40.183": "10.38.34.229", "10.225.40.178": "10.38.34.230",
    "10.225.56.5": "10.38.34.231", "10.228.49.34": "10.38.34.232",
    "10.228.49.114": "10.38.34.233", "10.228.49.113": "10.38.34.234",
    "10.228.48.91": "10.38.34.235", "10.228.49.112": "10.38.34.236",
    "10.227.13.230": "10.38.34.237", "10.225.40.86": "10.38.34.238",
    "10.224.40.103": "10.38.34.239", "10.224.40.53": "10.38.34.240",
    "10.224.65.175": "10.38.34.241", "10.228.49.65": "10.38.34.242",
    "10.224.24.10": "10.38.34.243", "10.224.40.9": "10.38.34.244",
    "10.228.49.8": "10.38.34.245", "10.224.65.45": "10.38.34.246",
    "10.225.48.139": "10.38.34.247", "10.224.10.31": "10.38.34.248"}

# ---------------------------- config access ----------------------------------
class Source:
    def __init__(self, a):
        self.a = a
        if a.xml_file:
            self.root = ET.parse(a.xml_file).getroot()
            if self.root.tag != "config":
                c = self.root.find(".//config")
                if c is None:
                    sys.exit("ERROR: no <config> element in the XML file")
                self.root = c
        else:
            self.ctx = ssl._create_unverified_context() if a.insecure else ssl.create_default_context()
            if a.user:
                self.key = self.keygen(a.user, getpass.getpass(f"Password for {a.user}: "))
            else:
                self.key = os.environ.get("PAN_API_KEY") or getpass.getpass("Panorama API key: ")

    def keygen(self, user, pwd):
        """login/password -> API key (POST: password never in the URL)"""
        data = urllib.parse.urlencode({"type": "keygen", "user": user, "password": pwd}).encode()
        try:
            with urllib.request.urlopen(f"https://{self.a.panorama}/api/", data=data,
                                        context=self.ctx, timeout=60) as resp:
                r = ET.fromstring(resp.read())
        except Exception as e:
            sys.exit(f"ERROR keygen: {e}")
        key = r.findtext("result/key")
        if r.get("status") != "success" or not key:
            sys.exit("ERROR keygen: login refused (" + "".join(r.itertext()).strip() + ")")
        return key

    def get(self, rel):
        if self.a.xml_file:
            return self.root.find(rel)
        q = urllib.parse.urlencode({"type": "config", "action": "get",
                                    "xpath": "/config/" + rel, "key": self.key})
        with urllib.request.urlopen(f"https://{self.a.panorama}/api/?{q}",
                                    context=self.ctx, timeout=60) as resp:
            r = ET.fromstring(resp.read())
        if r.get("status") != "success":
            sys.exit(f"ERROR API on {rel}: {''.join(r.itertext()).strip()}")
        res = r.find("result")
        return res[0] if res is not None and len(res) else None

def dg_path(dg):
    return f"{BASE}/device-group/entry[@name='{dg}']"

def auto_parents(src, dg):
    """DG hierarchy (nearest parent first) from Panorama readonly config"""
    chain, cur = [], dg
    for _ in range(10):
        n = src.get(f"readonly/{BASE}/device-group/entry[@name='{cur}']/parent-dg")
        p = (n.text or "").strip() if n is not None else ""
        if not p or p in chain:
            break
        chain.append(p); cur = p
    return chain

def load_objects(src, dg, parents):
    addrs, groups = {}, {}
    for sc in ["shared"] + [dg_path(p) for p in reversed(parents)] + [dg_path(dg)]:
        for kind, store in (("address", addrs), ("address-group", groups)):
            n = src.get(f"{sc}/{kind}")
            if n is not None:
                for e in n.findall("entry"):
                    store[e.get("name")] = e
    return addrs, groups

def literal(v):
    try:
        if "-" in v:
            s, e = v.split("-", 1)
            return list(ipaddress.summarize_address_range(ipaddress.ip_address(s.strip()),
                                                          ipaddress.ip_address(e.strip())))
        return [ipaddress.ip_network(v, strict=False)]
    except ValueError:
        return None

def resolve(name, addrs, groups, seen=None):
    """-> (networks or None for any, notes)"""
    if name == "any":
        return None, []
    seen = seen or set()
    if name in seen:
        return [], [f"{name}:loop"]
    seen.add(name)
    if name in addrs:
        e = addrs[name]
        for t in ("ip-netmask", "ip-range"):
            v = e.findtext(t)
            if v:
                n = literal(v.strip())
                return (n, []) if n else ([], [f"{name}:bad {t}"])
        return [], [f"{name}:{'fqdn' if e.findtext('fqdn') else 'unsupported'}"]
    if name in groups:
        g = groups[name]
        if g.find("dynamic") is not None:
            return [], [f"{name}:dynamic group"]
        nets, notes = [], []
        for m in g.findall("static/member"):
            n, no = resolve(m.text, addrs, groups, seen)
            if n is None:
                return None, []
            nets += n; notes += no
        return nets, notes
    n = literal(name)
    return (n, []) if n else ([], [f"{name}:not found"])

def resolve_list(members, addrs, groups):
    nets, notes = [], []
    for m in members:
        n, no = resolve(m, addrs, groups)
        if n is None:
            return None, []
        nets += n; notes += no
    return nets, notes

def members(r, path):
    return [m.text for m in r.findall(f"{path}/member")]

def q(name):
    return '"' + name.replace('"', '\\"') + '"'

def rules_of(src, dg, rulebase, kind="security"):
    n = src.get(f"{dg_path(dg)}/{rulebase}/{kind}/rules")
    return [] if n is None else n.findall("entry")

def select(rules, a):
    if a.all:
        return rules
    uuids = set()
    if a.uuid_file:
        with open(a.uuid_file, encoding="utf-8") as f:
            uuids = {l.strip().lower() for l in f if l.strip()}
    a._uuids = uuids
    a._found = getattr(a, "_found", set())
    out = []
    for r in rules:
        u = (r.get("uuid") or "").lower()
        nm = (r.get("name") or "").lower()
        if (a.tag and a.tag in members(r, "tag")) or (u and u in uuids) or nm in uuids:
            out.append(r); a._found.add(u); a._found.add(nm)
    return out

def warn_missing(a):
    for u in sorted(getattr(a, "_uuids", set()) - getattr(a, "_found", set())):
        print(f"# WARNING: {u} not found in {a.dg} as rule UUID or rule name (other DG, typo?)")

def write_out(cmds, path, header):
    with open(path, "w", encoding="utf-8") as f:
        f.write(header + "\n" + "\n".join(cmds) + "\n")
    print("\n".join(cmds))
    print(f"\n# {len([c for c in cmds if c.startswith('set ')])} commands written to {path}")

# ---------------------------- sub-command: tag -------------------------------
def cmd_tag(a, src):
    rules = rules_of(src, a.dg, a.rulebase, a.type)
    names = [r.get("name") for r in rules]
    if a.rules_file:
        with open(a.rules_file, encoding="utf-8") as f:
            wanted = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        wl = {w.lower() for w in wanted}
        chosen = [r for r in rules if r.get("name") in wanted or (r.get("uuid") or "").lower() in wl]
        found = {r.get("name") for r in chosen} | {(r.get("uuid") or "").lower() for r in chosen}
        for w in wanted:
            if w not in found and w.lower() not in found:
                print(f"# WARNING: rule '{w}' not found in {a.dg} {a.rulebase} {a.type}")
        what = f"rules listed in {a.rules_file}"
    else:
        if a.ref_rule not in names:
            sys.exit(f"ERROR: rule '{a.ref_rule}' not found in {a.dg} {a.rulebase} {a.type}")
        idx = names.index(a.ref_rule)
        chosen = rules[:idx + 1] if a.direction == "above" else rules[idx:]
        what = f"'{a.ref_rule}' and every rule {a.direction} it"
    cmds = [f"set device-group {a.dg} tag {q(a.tag)} color {a.color}"]
    skipped = 0
    for r in chosen:
        if a.tag in members(r, "tag"):
            skipped += 1
            continue
        cmds.append(f"set device-group {a.dg} {a.rulebase} {a.type} rules {q(r.get('name'))} tag {q(a.tag)}")
    cmds.append(f"# {len(chosen)} rules selected: {what} ({skipped} already tagged)")
    write_out(cmds, a.out or f"cmd_tag_{a.dg}.txt", f"# tag '{a.tag}' on {a.dg} {a.rulebase} {a.type} (configure mode)")

# ---------------------------- sub-command: zones -----------------------------
def zones_for(net, routes):
    z = set()
    cover = [(r, zn) for r, zn in routes if r.version == net.version and net.subnet_of(r)]
    if cover:
        z.add(max(cover, key=lambda x: x[0].prefixlen)[1])
    for r, zn in routes:
        if r.version == net.version and r != net and r.subnet_of(net):
            z.add(zn)
    return z

def xl_real(nets):
    return sorted({str(x) for n in nets for x in XL_REAL
                   if n.version == x.version and (n.subnet_of(x) or x.subnet_of(n))})

def cmd_zones(a, src):
    routes = ent_routes(a.zone_srv)
    addrs, groups = load_objects(src, a.dg, a.parent_dg)
    cmds, report = [], []
    for rb in ("pre-rulebase", "post-rulebase"):
        for r in select(rules_of(src, a.dg, rb), a):
            name = r.get("name")
            notes = []
            for field, zfield in (("source", "from"), ("destination", "to")):
                cfg = members(r, zfield)
                nets, unres = resolve_list(members(r, field), addrs, groups)
                if unres:
                    notes.append(f"{field} unresolved: {' '.join(unres)}")
                if nets is None:
                    continue                       # address any -> nothing to compute
                exp = set()
                for n in nets:
                    exp |= zones_for(n, routes)
                hits = xl_real(nets)
                if hits:
                    notes.append(f"{field} real XL range {' '.join(hits)} -> now via Intranet (NAT or GWAN?)")
                if "any" in cfg:
                    continue
                for z in sorted(exp - set(cfg)):
                    cmds.append(f"set device-group {a.dg} {rb} security rules {q(name)} {zfield} {z}")
                    notes.append(f"ADD {zfield} {z}")
            if r.findtext("negate-source") == "yes" or r.findtext("negate-destination") == "yes":
                notes.append("negate used: check manually")
            report.append({"rulebase": rb, "rule": name, "uuid": r.get("uuid") or "",
                           "from": ",".join(members(r, "from")), "to": ",".join(members(r, "to")),
                           "notes": " | ".join(notes) or "OK"})
    for rb in ("pre-rulebase", "post-rulebase"):
        for r in select(rules_of(src, a.dg, rb, "nat"), a):
            cmds.append(f"# NAT rule {r.get('name')}: zones not changed by script (single 'to' zone) - check by hand")
    out = a.out or f"cmd_zones_{a.dg}.txt"
    with open(out.replace(".txt", "_report.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["rulebase", "rule", "uuid", "from", "to", "notes"], delimiter=";")
        w.writeheader(); w.writerows(report)
    write_out(cmds, out, f"# zones to ADD on {a.dg} (ENT routing after merge, server zone {a.zone_srv})")
    print(f"# report: {out.replace('.txt', '_report.csv')}")

# ---------------------------- sub-command: nat224 ----------------------------
def cmd_nat224(a, src):
    addrs, groups = load_objects(src, a.dg, a.parent_dg)
    mapping = dict(NAT_224)
    if a.nat_map:                        # extra "real_ip,nat_ip" lines (e.g. 10.245.48.104,10.38.34.249)
        with open(a.nat_map, encoding="utf-8") as f:
            for l in f:
                l = l.strip()
                if l and not l.startswith("#"):
                    k, v = [x.strip() for x in l.replace(";", ",").split(",")[:2]]
                    mapping[k] = v
    hosts = {ipaddress.ip_address(k): ipaddress.ip_address(v) for k, v in mapping.items()}
    objs, cmds, nsel = set(), [], 0
    for rb in ("pre-rulebase", "post-rulebase"):
        for r in select(rules_of(src, a.dg, rb), a):
            name = r.get("name"); nsel += 1
            for field, zfield in (("source", "from"), ("destination", "to")):
                nets, unres = resolve_list(members(r, field), addrs, groups)
                if unres:
                    print(f"# WARNING {name} ({field}): unresolved {' '.join(unres)}")
                if a.debug:
                    print(f"# DEBUG {name} ({field}): {members(r, field)} -> "
                          + ("any" if nets is None else " ".join(str(n) for n in nets)))
                if nets is None:
                    continue                       # any: already covers NAT IPs
                # one-to-one: a /32 that is a NATed host -> its own NAT IP
                # subnet/range containing NATed host(s) -> the whole NAT range
                rng = [min(hosts.values()), max(hosts.values())]
                has_full = any(rng[0] in n and rng[1] in n for n in nets)
                single, need_full, why = [], False, []
                for n in nets:
                    inside = [h for h in hosts if h in n]
                    if not inside:
                        continue
                    if n.prefixlen == 32:
                        single.append(inside[0])
                    else:
                        need_full = True
                        why.append(str(n))
                todo = []
                if need_full and not has_full:
                    todo.append((f"XL-NAT-{rng[0]}-{str(rng[1]).split('.')[-1]}",
                                 f"ip-range {rng[0]}-{rng[1]}",
                                 "XL EU1/EU2 NAT range (subnet " + " ".join(sorted(set(why))) + ")"))
                if not need_full:
                    for h in sorted(set(single)):
                        n_ip = hosts[h]
                        if not any(n_ip in n for n in nets):
                            todo.append((f"XL-NAT-{n_ip}", f"ip-netmask {n_ip}/32", f"XL EU1/EU2 NAT of {h}"))
                if not todo:
                    continue
                cmds.append(f"# {name} ({field}): " + ("whole NAT range, subnet " + " ".join(sorted(set(why)))
                                                       if need_full else
                                                       "one-to-one " + ", ".join(f"{h}->{hosts[h]}" for h in sorted(set(single)))))
                for obj, val, desc in todo:
                    if obj not in objs and obj not in addrs:
                        clean = re.sub(r"[^A-Za-z0-9 ._-]", " ", desc)[:250]
                        cmds.insert(0, f'set device-group {a.dg} address {obj} description "{clean}"')
                        cmds.insert(0, f"set device-group {a.dg} address {obj} {val}")
                        objs.add(obj)
                    cmds.append(f"set device-group {a.dg} {rb} security rules {q(name)} {field} {obj}")
                z = members(r, zfield)
                if "any" not in z and "Internal" not in z:
                    cmds.append(f"set device-group {a.dg} {rb} security rules {q(name)} {zfield} Internal")
    print(f"# {nsel} rules selected in {a.dg} (objects from: {', '.join(['shared'] + a.parent_dg[::-1] + [a.dg])})")
    if not nsel:
        print("# -> no rule selected: check the tag name / DG (pre and post-rulebase checked)")
        return
    if not cmds:
        print("# nothing to add: no selected rule allows a NATed XL host without its NAT IP")
        print("# (use --debug to see what each source/destination resolves to)")
        return
    write_out(cmds, a.out or f"cmd_nat224_{a.dg}.txt",
              f"# add NAT IPs 10.38.34.x next to the real XL hosts on {a.dg} (configure mode)")


# ---------------------------- sub-command: extract ---------------------------
OBJ_KINDS = ["tag", "address", "address-group", "service", "service-group", "application-group"]
PREDEF = {"any", "application-default", "service-http", "service-https"}

def load_all(src, dg, parents):
    objs = {k: {} for k in OBJ_KINDS}
    for sc_name, sc in [("shared", "shared")] + [(p, dg_path(p)) for p in reversed(parents)] + [(dg, dg_path(dg))]:
        for k in OBJ_KINDS:
            n = src.get(f"{sc}/{k}")
            if n is not None:
                for e in n.findall("entry"):
                    objs[k][e.get("name")] = (sc_name, e)
    return objs

def obj_set(kind, e, tdg):
    n, base = q(e.get("name")), f"set device-group {tdg} {kind}"
    out = []
    if kind == "tag":
        out.append(f"{base} {n}" + (f" color {e.findtext('color')}" if e.findtext("color") else ""))
    elif kind == "address":
        for t in ("ip-netmask", "ip-range", "fqdn", "ip-wildcard"):
            if e.findtext(t):
                out.append(f"{base} {n} {t} {e.findtext(t)}")
    elif kind == "address-group":
        st = [m.text for m in e.findall("static/member")]
        if st:
            out.append(f"{base} {n} static [ {' '.join(q(m) for m in st)} ]")
        elif e.findtext("dynamic/filter"):
            out.append(f"{base} {n} dynamic filter {q(e.findtext('dynamic/filter'))}")
    elif kind == "service":
        for proto in ("tcp", "udp"):
            pr = e.find(f"protocol/{proto}")
            if pr is not None:
                line = f"{base} {n} protocol {proto} port {pr.findtext('port')}"
                if pr.findtext("source-port"):
                    line += f" source-port {pr.findtext('source-port')}"
                out.append(line)
    elif kind in ("service-group", "application-group"):
        mem = [m.text for m in e.findall("members/member")]
        out.append(f"{base} {n} members [ {' '.join(q(m) for m in mem)} ]")
    if e.findtext("description"):
        out.append(f"{base} {n} description {q(e.findtext('description'))}")
    tags = [m.text for m in e.findall("tag/member")]
    if tags and kind != "tag":
        out.append(f"{base} {n} tag [ {' '.join(q(t) for t in tags)} ]")
    return out

def cmd_extract(a, src):
    objs = load_all(src, a.dg, a.parent_dg)
    addrs = {k: v[1] for k, v in objs["address"].items()}
    groups = {k: v[1] for k, v in objs["address-group"].items()}
    need = {k: [] for k in OBJ_KINDS}
    def want(kind, name, depth=0):
        if name in PREDEF or name is None or depth > 20:
            return
        kinds = {"addr": ["address", "address-group"], "svc": ["service", "service-group"]}.get(kind, [kind])
        for k in kinds:
            if name in objs[k]:
                if name not in need[k]:
                    e = objs[k][name][1]
                    if k == "address-group":
                        for m in e.findall("static/member"):
                            want("addr", m.text, depth + 1)
                    if k == "service-group":
                        for m in e.findall("members/member"):
                            want("svc", m.text, depth + 1)
                    for t in e.findall("tag/member"):
                        want("tag", t.text, depth + 1)
                    need[k].append(name)
                return
    tdg, rules_cmd, rows, raw = a.target_dg, [], [], []
    for rb in ("pre-rulebase", "post-rulebase"):
        for kind in (["security", "nat"] if a.with_nat else ["security"]):
            for r in select(rules_of(src, a.dg, rb, kind), a):
                name = r.get("name")
                raw.append(ET.tostring(r, encoding="unicode"))
                for f in ("source", "destination"):
                    for m in members(r, f):
                        want("addr", m)
                for m in members(r, "service"):
                    want("svc", m)
                for m in members(r, "application"):
                    want("application-group", m)
                for m in members(r, "tag"):
                    want("tag", m)
                base = f"set device-group {tdg} {rb} {kind} rules {q(name)}"
                for f in ("from", "to", "source", "destination") + (("source-user", "application", "service", "category", "tag") if kind == "security" else ("service", "tag")):
                    mem = members(r, f)
                    if f == "service" and kind == "nat":
                        mem = [r.findtext("service")] if r.findtext("service") else []
                    if mem:
                        rules_cmd.append(f"{base} {f} [ {' '.join(q(m) for m in mem)} ]")
                for f in ("action", "disabled", "negate-source", "negate-destination", "log-start",
                          "log-end", "log-setting", "rule-type", "to-interface"):
                    if r.findtext(f):
                        rules_cmd.append(f"{base} {f} {q(r.findtext(f)) if f == 'log-setting' else r.findtext(f)}")
                if r.findtext("description"):
                    rules_cmd.append(f"{base} description {q(r.findtext('description'))}")
                if r.findtext("profile-setting/group/member"):
                    rules_cmd.append(f"{base} profile-setting group {q(r.findtext('profile-setting/group/member'))}")
                elif r.find("profile-setting/profiles") is not None:
                    rules_cmd.append(f"# {name}: individual security profiles - set them by hand")
                if kind == "nat":
                    rules_cmd.append(f"# {name}: NAT translation not converted - see raw XML")
                srcn, _ = resolve_list(members(r, "source"), addrs, groups)
                dstn, _ = resolve_list(members(r, "destination"), addrs, groups)
                rows.append({"rulebase": rb, "type": kind, "rule": name, "uuid": r.get("uuid") or "",
                             "disabled": r.findtext("disabled") or "no",
                             "from": ",".join(members(r, "from")), "to": ",".join(members(r, "to")),
                             "source": " ".join(members(r, "source")),
                             "source_ips": "any" if srcn is None else " ".join(str(n) for n in srcn),
                             "destination": " ".join(members(r, "destination")),
                             "destination_ips": "any" if dstn is None else " ".join(str(n) for n in dstn),
                             "application": " ".join(members(r, "application")),
                             "service": " ".join(members(r, "service")),
                             "action": r.findtext("action") or "",
                             "tags": " ".join(members(r, "tag")),
                             "description": r.findtext("description") or ""})
    os.makedirs(a.out_dir, exist_ok=True)
    lines = [f"# extract of {len(rows)} rules from {a.dg} - replace {tdg} by the target DG", "# ---- objects (dependency order)"]
    for k in OBJ_KINDS:
        for n in need[k]:
            scope, e = objs[k][n]
            lines += [f"# from {scope}"] + obj_set(k, e, tdg)
    lines += ["# ---- rules (appended at the bottom of the target rulebase: move them after)"] + rules_cmd
    with open(os.path.join(a.out_dir, "set_commands.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    with open(os.path.join(a.out_dir, "rules.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()) if rows else ["rule"], delimiter=";")
        w.writeheader(); w.writerows(rows)
    with open(os.path.join(a.out_dir, "raw.xml"), "w", encoding="utf-8") as f:
        f.write("<extract>\n<rules>\n" + "\n".join(raw) + "\n</rules>\n")
        for k in OBJ_KINDS:
            f.write(f"<{k}>\n" + "\n".join(ET.tostring(objs[k][n][1], encoding="unicode") for n in need[k]) + f"\n</{k}>\n")
        f.write("</extract>\n")
    print(f"# {len(rows)} rules, " + ", ".join(f"{len(need[k])} {k}" for k in OBJ_KINDS))
    print(f"# written: {a.out_dir}/set_commands.txt, rules.csv, raw.xml")

# ---------------------------- main -------------------------------------------
def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for n in ("tag", "zones", "nat224", "extract"):
        s = sub.add_parser(n)
        g = s.add_mutually_exclusive_group(required=True)
        g.add_argument("--panorama"); g.add_argument("--xml-file")
        s.add_argument("--insecure", action="store_true")
        s.add_argument("--user", help="Panorama login: password is asked (hidden) and an API key generated")
        s.add_argument("--dg", required=True)
        s.add_argument("--out")
        s.add_argument("--parent-dg", action="append", default=[],
                       help="parent DG holding objects (auto-detected if omitted)")
        s.add_argument("--debug", action="store_true", help="show how each object resolves")
        if n == "tag":
            sel = s.add_mutually_exclusive_group(required=True)
            sel.add_argument("--ref-rule", help="reference rule")
            sel.add_argument("--rules-file", help="rule names or UUIDs, one per line")
            s.add_argument("--direction", default="above", choices=["above", "below"])
            s.add_argument("--tag", required=True)
            s.add_argument("--rulebase", default="pre-rulebase", choices=["pre-rulebase", "post-rulebase"])
            s.add_argument("--type", default="security", choices=["security", "nat"])
            s.add_argument("--color", default="color5")
        else:
            s.add_argument("--tag"); s.add_argument("--uuid-file")
            s.add_argument("--all", action="store_true")
        if n == "zones":
            s.add_argument("--zone-srv", default="DMZ")
        if n == "nat224":
            s.add_argument("--nat-map", help="extra 'real_ip,nat_ip' lines")
        if n == "extract":
            s.add_argument("--out-dir", default="extract")
            s.add_argument("--target-dg", default="TARGET_DG")
            s.add_argument("--with-nat", action="store_true")
    a = p.parse_args()
    if a.cmd != "tag" and not (a.tag or a.uuid_file or a.all):
        p.error("give --tag and/or --uuid-file, or --all")
    src = Source(a)
    if not a.parent_dg:
        a.parent_dg = auto_parents(src, a.dg)
        if a.parent_dg:
            print(f"# parent DGs detected: {' > '.join(a.parent_dg)}")
    {"tag": cmd_tag, "zones": cmd_zones, "nat224": cmd_nat224, "extract": cmd_extract}[a.cmd](a, src)
    if a.cmd != "tag":
        warn_missing(a)

if __name__ == "__main__":
    main()
