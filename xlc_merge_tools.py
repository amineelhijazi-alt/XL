#!/usr/bin/env python3
"""
gwan_tool.py - recreate the GWAN rules (ENT DMZ servers <-> 10.80.0.0/16 AMERDC + 10.119.0.0/19) on another
firewall, with tightened addresses and zones FOUND from the target firewall routing.
Prints commands only: nothing is changed on any Panorama (read-only API calls).

What it does
  1. reads the GWAN rules in the source DG (tag GWAN-XL, or --uuid-file names/UUIDs)
  2. tightens source/destination to the touched subnets only:
       GWAN side -> what is inside 10.80.0.0/16 / 10.119.0.0/19 (any / 10.0.0.0/8 -> those)
       ENT side  -> only the ENT DMZ server subnets (wide objects/any -> server subnets)
  3. reads the target template(s) + VR (legacy virtual-router or advanced logical-router):
       interfaces, connected + static routes, interface -> zone
     and finds, by longest match, the zone of every source/destination subnet
  4. reuses target objects with the same IP (target DG + parents + shared), creates the rest
  5. writes gwan_<TARGET_DG>.txt (set commands) + gwan_<TARGET_DG>_report.csv

Limits
  - only connected + static routes are in a template: a subnet learned by BGP/OSPF falls on
    the static default route (if any). Force it with --zone-for 10.80.0.0/16=ZONE
  - IPs/destinations written as template variables ($var) are skipped (warning printed)

Needs xlc_merge_tools.py in the same folder.

Run
  python3 gwan_tool.py --user aelhijazi --target-dg <DG> --template <TEMPLATE> --vr <VR> --chg CHG1817626 --auto
  # target on another Panorama, template stack in 2 templates, 10.80 learned by BGP:
  python3 gwan_tool.py --user aelhijazi --target-panorama panorama-amer.mgmt.axa-tech.intraxa \\
      --target-dg <DG> --template <TPL-NET> --template <TPL-ZONES> --vr <VR> \\
      --zone-for 10.80.0.0/16=<ZONE> --chg CHG1817626
"""
import argparse, csv, getpass, ipaddress, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xlc_merge_tools as t

GWAN_SCOPE = [ipaddress.ip_network(x) for x in t.GWAN_NETS]   # 10.80.0.0/16 + 10.119.0.0/19

# ----------------------------------------------------------------- target routing
def tpl_base(src, tpl):
    for b in (f"{t.BASE}/template/entry[@name='{tpl}']/config/devices/entry[@name='localhost.localdomain']",
              f"{t.BASE}/template/entry[@name='{tpl}']/config"):
        if src.get(f"{b}/network") is not None or src.get(f"{b}/vsys") is not None:
            return b
    return None

def target_routes(src, templates, vr, overrides):
    """-> list of (network, zone, origin) from connected + static routes of the VR/LR"""
    zmap, iface_ip, vr_ifaces, statics, notes, kind = {}, [], set(), [], [], None
    bases = []
    for tpl in templates:
        b = tpl_base(src, tpl)
        if b is None:
            sys.exit(f"ERROR: template {tpl} not found on the target Panorama")
        bases.append((tpl, b))
    for tpl, b in bases:
        vs = src.get(f"{b}/vsys")
        if vs is not None:
            for v in vs.findall("entry"):
                for z in v.findall("zone/entry"):
                    for m in z.findall("network/layer3/member"):
                        zmap.setdefault(m.text, z.get("name"))
        netif = src.get(f"{b}/network/interface")
        if netif is not None:
            for e in netif.iter("entry"):
                for ipe in e.findall("ip/entry") + e.findall("layer3/ip/entry"):
                    try:
                        iface_ip.append((ipaddress.ip_interface(ipe.get("name")).network, e.get("name")))
                    except ValueError:
                        notes.append(f"{e.get('name')}: ip '{ipe.get('name')}' is not literal - skipped")
        vrn = src.get(f"{b}/network/virtual-router/entry[@name='{vr}']")
        if vrn is not None:
            kind = "virtual-router"
            vr_ifaces |= set(t.members(vrn, "interface"))
            statics += vrn.findall("routing-table/ip/static-route/entry")
        lrn = src.get(f"{b}/network/logical-router/entry[@name='{vr}']")
        if lrn is not None:
            kind = "logical-router"
            for vrf in lrn.findall("vrf/entry"):
                vr_ifaces |= set(t.members(vrf, "interface"))
                statics += vrf.findall("routing-table/ip/static-route/entry")
    if kind is None:
        sys.exit(f"ERROR: virtual-router / logical-router '{vr}' not found in {' '.join(templates)}")
    routes = [(ipaddress.ip_network(p, strict=False), z, "--zone-for") for p, z in overrides]
    connected = [(n, i) for n, i in iface_ip if i in vr_ifaces]
    for n, i in connected:
        routes.append((n, zmap.get(i, f"?{i}"), f"connected {i}"))
    for e in statics:
        dst, itf, nh = e.findtext("destination"), e.findtext("interface"), e.findtext("nexthop/ip-address")
        try:
            net = ipaddress.ip_network(dst, strict=False)
        except (ValueError, TypeError):
            notes.append(f"static {e.get('name')}: destination '{dst}' not literal - skipped")
            continue
        if not itf and nh:
            try:
                hit = [i for n, i in connected if ipaddress.ip_address(nh) in n]
            except ValueError:
                hit = []
            itf = hit[0] if hit else None
        if not itf:
            notes.append(f"static {e.get('name')} {dst}: next-vr/no interface - skipped")
            continue
        routes.append((net, zmap.get(itf, f"?{itf}"), f"static {e.get('name')} via {itf}"))
    for n in notes:
        print(f"# WARNING routing: {n}")
    print(f"# target {kind} {vr}: {len(routes)} routes ({len(connected)} connected), "
          f"zones: {' '.join(sorted({z for _, z, _ in routes}))}")
    if not any(n.prefixlen == 0 for n, _, _ in routes):
        print("# WARNING routing: no static default route - subnets learned dynamically will be unknown")
    return routes

def zones_of(nets, routes):
    """longest match of every subnet -> (set of zones, list of unknown subnets)"""
    zs, unknown = [], []
    for n in nets:
        best = None
        for rn, z, o in routes:
            if rn.version == n.version and n.subnet_of(rn) and (best is None or rn.prefixlen > best[0].prefixlen):
                best = (rn, z, o)
        if best is None:
            unknown.append(str(n))
        elif best[0].prefixlen == 0 and best[2] != "--zone-for":
            zs.append(best[1])
        else:
            zs.append(best[1])
    return list(dict.fromkeys(zs)), unknown

# ----------------------------------------------------------------- main
def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--panorama", default="panorama-se.mgmt.axa-tech.intraxa", help="source Panorama")
    p.add_argument("--dg", default="FR-XLC-ENT-PR", help="source DG")
    p.add_argument("--tag", default="GWAN-XL", help="tag of the GWAN rules in the SOURCE DG")
    p.add_argument("--target-tag", help="tag put on the new rules on the target (default: same as --tag)")
    p.add_argument("--uuid-file", help="rule names/UUIDs instead of the tag")
    p.add_argument("--auto", action="store_true",
                   help="ALSO take every rule of the DG with an explicit GWAN-scope address (10.80/16, 10.119/19)"
                        " on one side and ENT servers on the other (any is not enough)")
    p.add_argument("--skip-disabled", action="store_true", help="ignore disabled rules")
    p.add_argument("--target-panorama", help="target Panorama (default: same as source)")
    p.add_argument("--target-dg", required=True)
    p.add_argument("--template", action="append", required=True,
                   help="target template holding the VR / interfaces / zones (repeatable for a stack)")
    p.add_argument("--vr", required=True, help="target virtual-router or logical-router name")
    p.add_argument("--zone-for", action="append", default=[], metavar="PREFIX=ZONE",
                   help="force the zone of a prefix (e.g. learned by BGP), repeatable")
    p.add_argument("--scope", action="append", default=[], help="GWAN prefixes (default 10.80.0.0/16 + 10.119.0.0/19)")
    p.add_argument("--chg", default="CHG_NUMBER")
    p.add_argument("--name-prefix", default="GWAN-")
    p.add_argument("--rulebase", default="pre-rulebase", choices=["pre-rulebase", "post-rulebase"])
    p.add_argument("--user", help="login on both Panoramas (password asked, hidden)")
    p.add_argument("--target-user", help="other login on the target Panorama (own password asked)")
    p.add_argument("--insecure", action="store_true", default=True)
    p.add_argument("--src-xml", help="offline: source config XML")
    p.add_argument("--dst-xml", help="offline: target config XML")
    g = p.parse_args()

    scope = [ipaddress.ip_network(x, strict=False) for x in g.scope] or GWAN_SCOPE
    overrides = []
    for zf in g.zone_for:
        if "=" not in zf:
            p.error(f"--zone-for '{zf}': expected PREFIX=ZONE")
        overrides.append(tuple(zf.split("=", 1)))

    # ---- sources (one password if both Panoramas are the same)
    def ns(host, xml):
        return argparse.Namespace(panorama=host, xml_file=xml, insecure=g.insecure, user=None,
                                  tag=g.tag if not g.uuid_file else None, uuid_file=g.uuid_file,
                                  all=False, dg=g.dg)
    sa = ns(g.panorama, g.src_xml)
    src = t.Source(sa) if g.src_xml else None
    pwd = None
    if not g.src_xml:
        if g.user:
            pwd = getpass.getpass(f"Password for {g.user}: ")
            src = t.Source.__new__(t.Source); src.a = sa
            src.ctx = t.ssl._create_unverified_context() if g.insecure else t.ssl.create_default_context()
            src.key = src.keygen(g.user, pwd)
        else:
            src = t.Source(sa)
    thost = g.target_panorama or g.panorama
    if g.dst_xml:
        dst = t.Source(ns(thost, g.dst_xml))
    elif thost == g.panorama and not g.src_xml:
        dst = src
    else:
        da = ns(thost, None)
        dst = t.Source.__new__(t.Source); dst.a = da
        dst.ctx = t.ssl._create_unverified_context() if g.insecure else t.ssl.create_default_context()
        if g.target_user and g.target_user != g.user:
            dst.key = dst.keygen(g.target_user, getpass.getpass(f"Password for {g.target_user} on {thost}: "))
        else:
            dst.key = dst.keygen(g.user, pwd) if g.user else (os.environ.get("PAN_API_KEY") or getpass.getpass("Target API key: "))

    # ---- source objects / rules
    sparents = t.auto_parents(src, g.dg)
    sobjs = t.load_all(src, g.dg, sparents)
    addrs = {k: v[1] for k, v in sobjs["address"].items()}
    groups = {k: v[1] for k, v in sobjs["address-group"].items()}
    allr = t.rules_of(src, g.dg, "pre-rulebase", "security") + t.rules_of(src, g.dg, "post-rulebase", "security")
    rules = t.select(allr, sa) if (g.tag or g.uuid_file) else []
    if g.auto:
        def explicit_scope(nets):
            return nets is not None and any(n.overlaps(s) for n in nets for s in scope if n.version == s.version)
        def touches_ent(nets):
            return nets is None or any(n.overlaps(e) for n in nets for e in t.ENT_SIDE if n.version == e.version)
        have = {id(r) for r in rules}
        added = []
        for r in allr:
            if id(r) in have:
                continue
            sn, _ = t.resolve_list(t.members(r, "source"), addrs, groups)
            dn, _ = t.resolve_list(t.members(r, "destination"), addrs, groups)
            if (explicit_scope(sn) and touches_ent(dn)) or (explicit_scope(dn) and touches_ent(sn)):
                rules.append(r); added.append(r.get("name"))
        print(f"# --auto: {len(added)} more rules with explicit 10.80/10.119 addresses")
    if g.skip_disabled:
        rules = [r for r in rules if r.findtext("disabled") != "yes"]
    print(f"# source {g.panorama} DG {g.dg} (parents: {' > '.join(sparents) or 'none'}): {len(rules)} GWAN rules")

    # ---- target objects + routing
    tparents = t.auto_parents(dst, g.target_dg)
    tobjs = t.load_all(dst, g.target_dg, tparents)
    print(f"# target {thost} DG {g.target_dg} (parents: {' > '.join(tparents) or 'none'})")
    routes = target_routes(dst, g.template, g.vr, overrides)
    t_by_val = {}
    for nm, (_, e) in tobjs["address"].items():
        v = e.findtext("ip-netmask")
        if v:
            try:
                t_by_val.setdefault(str(ipaddress.ip_network(v, strict=False)), nm)
            except ValueError:
                pass

    new_addr, need_copy, cmds, rows = {}, {k: [] for k in t.OBJ_KINDS}, [], []
    def addr_obj(net, pfx):
        nm = t_by_val.get(str(net))
        if nm:
            return nm
        nm = f"{pfx}_{net.network_address}-{net.prefixlen}"
        if nm in tobjs["address"] or nm in tobjs["address-group"]:
            nm += "_XLC"
        new_addr[nm] = net
        return nm
    def copy_obj(kind, name, depth=0):
        """service / service-group / application-group / tag: copy only if missing on target"""
        if name in t.PREDEF or depth > 20:
            return
        kinds = {"svc": ["service", "service-group"]}.get(kind, [kind])
        for k in kinds:
            if name in sobjs[k]:
                if name in tobjs[k] or name in need_copy[k]:
                    return
                e = sobjs[k][name][1]
                for m in e.findall("members/member"):
                    copy_obj("svc", m.text, depth + 1)
                need_copy[k].append(name)
                return

    t_rules = {x.get("name") for rb in ("pre-rulebase", "post-rulebase")
               for x in t.rules_of(dst, g.target_dg, rb, "security")}
    ent = t.ENT_SIDE
    for r in rules:
        name = r.get("name")
        f = {x: t.members(r, x) for x in ("source", "destination", "service", "application")}
        notes = []
        if r.findtext("negate-source") == "yes" or r.findtext("negate-destination") == "yes":
            rows.append({"rule": name, "new_rule": "", "from": "", "to": "", "source": "", "destination": "",
                         "service": " ".join(f["service"]), "notes": "negate-source/destination - do it by hand"})
            print(f"# SKIPPED {name}: negate-source/destination - do it by hand")
            continue
        su = [m for m in t.members(r, "source-user") if m != "any"]
        if su:
            notes.append(f"source-user {' '.join(su)} not copied - CHECK")
        srcn, _ = t.resolve_list(f["source"], addrs, groups)
        dstn, _ = t.resolve_list(f["destination"], addrs, groups)
        def touch(nets):
            if nets is None:
                return "both"
            te = any(n.overlaps(e) for n in nets for e in ent if n.version == e.version)
            ts = any(n.overlaps(s) for n in nets for s in scope if n.version == s.version)
            return "both" if te and ts else "ent" if te else "gwan" if ts else "none"
        ts_, td_ = touch(srcn), touch(dstn)
        def role(mine, other):
            if mine in ("ent", "gwan"):
                return mine
            if mine == "both":
                return {"ent": "gwan", "gwan": "ent"}.get(other, "both")
            return "none"
        roles = {"source": role(ts_, td_), "destination": role(td_, ts_)}
        final, finalnets = {}, {}
        for side in ("source", "destination"):
            rl = roles[side]
            if rl == "none":
                notes.append(f"{side}: touches neither ENT servers nor GWAN scope - CHECK, rule skipped")
                continue
            allowed = {"ent": ent, "gwan": scope, "both": ent + scope}[rl]
            pfx = {"ent": "XLC-ENT", "gwan": "GWAN", "both": "XLC-GWAN"}[rl]
            kept, nets, tn = t.tighten(f[side], allowed, addrs, groups)
            allnets = list(nets)
            for m in kept:                               # flatten kept members to IPs for the target
                mn, _ = t.resolve(m, addrs, groups)
                if not mn:
                    notes.append(f"{side}: '{m}' not resolvable to IP (fqdn/dynamic?) - not copied, CHECK")
                    continue
                allnets += t.intersect(mn, allowed)
            allnets = sorted(set(allnets), key=lambda x: (x.network_address, x.prefixlen))
            if tn:
                notes.append(f"{side} tightened: {'; '.join(tn)}")
            if rl == "both":
                notes.append(f"{side}: touches ENT and GWAN - CHECK")
            final[side] = [addr_obj(n, pfx) for n in allnets]
            finalnets[side] = allnets
        if len(final) < 2 or not final["source"] or not final["destination"]:
            rows.append({"rule": name, "new_rule": "", "from": "", "to": "", "source": "", "destination": "",
                         "service": " ".join(f["service"]), "notes": " | ".join(notes) or "empty side - skipped"})
            print(f"# SKIPPED {name}: {' | '.join(notes)}")
            continue
        zf, uf = zones_of(finalnets["source"], routes)
        zt, ut = zones_of(finalnets["destination"], routes)
        if uf:
            notes.append(f"from: no route for {' '.join(uf)} - CHECK")
        if ut:
            notes.append(f"to: no route for {' '.join(ut)} - CHECK")
        if any(z.startswith("?") for z in zf + zt):
            notes.append("interface without zone in the template - CHECK")
        if set(zf) & set(zt):
            notes.append(f"intrazone {' '.join(set(zf) & set(zt))} (same zone both sides)")
        zf, zt = zf or ["ZONE_UNKNOWN"], zt or ["ZONE_UNKNOWN"]
        new = (g.name_prefix + name)[:63]
        if new in t_rules:
            notes.append("rule name already exists on target (already pasted?) - the set will overwrite it")
        base = f"set device-group {g.target_dg} {g.rulebase} security rules {t.q(new)}"
        for nt in notes:
            cmds.append(f"# {new}: {nt}")
        cmds.append(f"{base} from [ {' '.join(t.q(z) for z in zf)} ]")
        cmds.append(f"{base} to [ {' '.join(t.q(z) for z in zt)} ]")
        cmds.append(f"{base} source [ {' '.join(t.q(m) for m in final['source'])} ]")
        cmds.append(f"{base} destination [ {' '.join(t.q(m) for m in final['destination'])} ]")
        for m in f["application"]:
            copy_obj("application-group", m)
        for m in f["service"]:
            copy_obj("svc", m)
        cmds.append(f"{base} application [ {' '.join(t.q(m) for m in f['application']) or 'any'} ]")
        cmds.append(f"{base} service [ {' '.join(t.q(m) for m in f['service']) or 'application-default'} ]")
        cmds.append(f"{base} action {r.findtext('action') or 'allow'}")
        if r.findtext("disabled") == "yes":
            cmds.append(f"{base} disabled yes")
        cmds.append(f"{base} tag [ {t.q(g.target_tag or g.tag)} ]")
        orig = re.sub(r'["\n\r]', " ", r.findtext("description") or "").strip()
        sfx = f" - {g.chg}" if orig else g.chg               # original description kept, CHG at the end
        desc = orig[:1000 - len(sfx)] + sfx
        cmds.append(f"{base} description {t.q(desc)}")
        if r.findtext("log-setting"):
            cmds.append(f"# {new}: source log-setting '{r.findtext('log-setting')}' - set the target one by hand")
        pg = r.findtext("profile-setting/group/member")
        if pg:
            cmds.append(f"# {new}: source profile group '{pg}' - set the target one by hand")
        rows.append({"rule": name, "new_rule": new, "from": ",".join(zf), "to": ",".join(zt),
                     "source": " ".join(map(str, finalnets["source"])),
                     "destination": " ".join(map(str, finalnets["destination"])),
                     "service": " ".join(f["service"]), "notes": " | ".join(notes)})

    # ---- output
    out = [f"# GWAN rules {g.dg} -> {g.target_dg} ({thost}), {g.chg}",
           f"# zones from template {' + '.join(g.template)} / {g.vr}",
           f"set device-group {g.target_dg} tag {t.q(g.target_tag or g.tag)} color color5",
           "# ---- objects copied from the source (missing on target)"]
    for k in t.OBJ_KINDS:
        for n in need_copy[k]:
            out += t.obj_set(k, sobjs[k][n][1], g.target_dg)
    out.append("# ---- new address objects (tightened, not existing on target with the same IP)")
    chg_d = re.sub(r"[^A-Za-z0-9 ._-]", " ", g.chg)
    for nm, net in new_addr.items():
        out.append(f"set device-group {g.target_dg} address {t.q(nm)} ip-netmask {net}")
        out.append(f"set device-group {g.target_dg} address {t.q(nm)} description {t.q(chg_d)}")
    out += ["# ---- rules (added at the bottom of the rulebase: move them above the deny after)"] + cmds
    done_names = [x["new_rule"] for x in rows if x["new_rule"]]
    out += ["", "# ---- optional: move the new rules to the top of the DG rulebase (before any deny)"]
    out += [f"# move device-group {g.target_dg} {g.rulebase} security rules {t.q(n)} top" for n in reversed(done_names)]
    rb_lines = [f"# ROLLBACK {g.chg} - {g.target_dg} ({thost})"]
    rb_lines += [f"delete device-group {g.target_dg} {g.rulebase} security rules {t.q(n)}" for n in done_names]
    rb_lines += [f"delete device-group {g.target_dg} address {t.q(n)}" for n in new_addr]
    for k in ("application-group", "service-group", "service"):
        rb_lines += [f"delete device-group {g.target_dg} {k} {t.q(n)}" for n in need_copy[k]]
    rb_lines.append(f"# tag {g.target_tag or g.tag}: delete only if it did not exist before: "
                    f"delete device-group {g.target_dg} tag {t.q(g.target_tag or g.tag)}")
    with open(f"gwan_{g.target_dg}_rollback.txt", "w", encoding="utf-8") as fh:
        fh.write("\n".join(rb_lines) + "\n")
    fn = f"gwan_{g.target_dg}.txt"
    with open(fn, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")
    with open(f"gwan_{g.target_dg}_report.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["rule", "new_rule", "from", "to", "source", "destination",
                                           "service", "notes"], delimiter=";")
        w.writeheader(); w.writerows(rows)
    done = [x for x in rows if x["new_rule"]]
    print(f"# {len(done)} rules generated, {len(rows) - len(done)} skipped, "
          f"{len(new_addr)} new address objects, "
          + ", ".join(f"{len(need_copy[k])} {k} copied" for k in ("service", "service-group", "application-group") ))
    for x in done:
        print(f"# {x['new_rule']}: {x['from']} -> {x['to']}" + (f" | {x['notes']}" if x["notes"] else ""))
    print(f"# written: {fn}, gwan_{g.target_dg}_report.csv, gwan_{g.target_dg}_rollback.txt")
    t.warn_missing(sa)

if __name__ == "__main__":
    main()
