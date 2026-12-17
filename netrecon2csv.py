#!/usr/bin/env python3
"""
netrecon2csv.py - turn netrecon.sh JSON results into report-ready CSVs.

    python3 netrecon2csv.py results/                 # every *.json in a folder
    python3 netrecon2csv.py vm01.json vm02.json -o networking-results.csv

Writes two files:
    networking-results.csv        the 12-column report table (cells with several values use line breaks)
    networking-results-full.csv   every field, for an appendix or your own working copy

Each JSON starts with "environment": "INSERT_HERE". Put the subscription / tenancy / account name
there first, e.g. on macOS:   sed -i '' 's/INSERT_HERE/Prod-Payments/' vm07.json
Python 3.6+ and the standard library only.
"""
import argparse
import csv
import glob
import ipaddress
import json
import os
import re
import sys

PLACEHOLDER = "INSERT_HERE"

REPORT_COLUMNS = [
    "Environment", "Cloud", "VM", "Source subnet", "Public IP",
    "Egress verdict", "Egress paths open", "External DNS",
    "Local subnet reachability", "Other subnets reachability",
    "Blackhole checks", "Reachable from",
]

# egress test id -> short label for table cells, in display order
EGRESS_LABELS = [
    ("dns_sys", "External DNS via platform resolver"),
    ("dns_udp", "DNS to public resolvers (UDP 53)"),
    ("dns_tcp", "DNS to public resolvers (TCP 53)"),
    ("dot", "DNS-over-TLS (853)"),
    ("doh", "DNS-over-HTTPS"),
    ("http_ip", "HTTP to raw IP"),
    ("https_ip", "HTTPS to raw IP"),
    ("http_arb", "HTTP to any site"),
    ("https_arb", "HTTPS to any site"),
    ("https_ggl", "HTTPS to google.com"),
    ("https_gh", "HTTPS to github.com"),
    ("ssh22", "SSH (22)"),
    ("ssh443", "SSH over 443"),
    ("http22", "HTTP over 22"),
    ("smtp25", "SMTP (25)"),
    ("smtp587", "SMTP submission (587)"),
    ("ports", "Arbitrary TCP ports"),
    ("own", "Raw TCP to your listener"),
    ("icmp", "ICMP"),
    ("ntp", "NTP (UDP 123)"),
    ("ipv6", "IPv6"),
    ("az_login", "Entra ID sign-in"),
    ("az_arm", "Azure Resource Manager"),
    ("az_blob", "Azure Storage (any account)"),
    ("aws_sts", "AWS STS"),
    ("aws_s3", "AWS S3"),
    ("aws_ssm", "AWS SSM"),
    ("apt", "Ubuntu package mirror"),
    ("proxy_arb", "Any site via proxy"),
    ("proxy_ms", "Microsoft via proxy"),
]
SHORT = dict(EGRESS_LABELS)
VERDICTS = {
    "NO EGRESS": "No egress",
    "SOME EGRESS, LOCKED DOWN WELL": "Some, locked down",
    "EXCESSIVE EGRESS": "Excessive",
    "FULL EGRESS": "Full",
}
BLACKHOLE_WORDS = {
    "KERNEL": "dropped by a kernel route on the VM",
    "SILENT": "silent drop",
    "REJECT": "actively rejected, not silent",
    "LEAKS": "LEAKS",
}
REACH_EVIDENCE = {"ICMP", "TCP"}   # DNS/ARP prove a host exists, not that you can reach it


# ─────────────────────────────────────────────────────────────── helpers
def get(d, *path, default=None):
    for key in path:
        if isinstance(d, dict):
            d = d.get(key)
        elif isinstance(d, list) and isinstance(key, int) and -len(d) <= key < len(d):
            d = d[key]
        else:
            return default
        if d is None:
            return default
    return d


def lines(items):
    return "\n".join(str(i) for i in items if i not in (None, ""))


def dedupe(items):
    """Collapse repeated lines into one line with a xN count, keeping first-seen order."""
    counts = {}
    for i in items:
        counts[i] = counts.get(i, 0) + 1
    return [i if n == 1 else "%s x%d" % (i, n) for i, n in counts.items()]


def plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def safe(value):
    """Stop Excel treating attacker-supplied text (banners, hostnames) as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def ip_key(ip):
    try:
        return (0, int(ipaddress.ip_address(ip)))
    except ValueError:
        return (1, ip)


def load(paths):
    files = []
    for p in paths:
        if os.path.isdir(p):
            files += sorted(glob.glob(os.path.join(p, "*.json")))
        else:
            files += sorted(glob.glob(p)) or [p]
    runs, seen = [], set()
    for f in files:
        if os.path.abspath(f) in seen:
            continue
        seen.add(os.path.abspath(f))
        try:
            with open(f, encoding="utf-8") as fh:
                doc = json.load(fh)
        except (OSError, ValueError) as e:
            print("skipping %s: %s" % (f, e), file=sys.stderr)
            continue
        if not str(doc.get("schema", "")).startswith("netrecon/"):
            print("skipping %s: not a netrecon.sh results file" % f, file=sys.stderr)
            continue
        doc["_file"] = f
        runs.append(doc)
    return runs


# ─────────────────────────────────────────────────────────────── per-run facts
def environment(r):
    return str(r.get("environment") or PLACEHOLDER)


def provider(r):
    return get(r, "cloud", "provider", default="none")


def cloud_name(r):
    return {"azure": "Azure", "aws": "AWS"}.get(provider(r), "Not detected")


def vm_name(r):
    if provider(r) == "azure":
        return get(r, "cloud", "azure", "vm_name") or get(r, "run", "hostname", default="?")
    if provider(r) == "aws":
        iid = get(r, "cloud", "aws", "instance_id", default="?")
        name = get(r, "cloud", "aws", "name_tag")
        return "%s (%s)" % (iid, name) if name else iid
    return get(r, "run", "hostname", default="?")


def nics(r):
    """[(subnet, [ips])] - cloud metadata first, the OS view if there's no cloud."""
    out = []
    if provider(r) == "azure":
        for n in get(r, "cloud", "azure", "nics", default=[]):
            out.append((n.get("subnet") or "?", n.get("private_ips") or []))
    elif provider(r) == "aws":
        for e in get(r, "cloud", "aws", "enis", default=[]):
            out.append((e.get("subnet_cidr") or "?", e.get("ips") or []))
    if not out:
        for i in get(r, "network", "interfaces", default=[]):
            for a in i.get("ipv4") or []:
                try:
                    iface = ipaddress.ip_interface(a)
                except ValueError:
                    continue
                if not iface.ip.is_loopback:
                    out.append((str(iface.network), [str(iface.ip)]))
    return out


def own_ips(r):
    ips = set()
    for _, addrs in nics(r):
        ips.update(addrs)
    for i in get(r, "network", "interfaces", default=[]):
        for a in i.get("ipv4") or []:
            ip = a.split("/")[0]
            if not ip.startswith("127."):
                ips.add(ip)
    return {ip for ip in ips if ip_key(ip)[0] == 0}


def source_subnet(r):
    return lines("%s (VM %s)" % (s, ", ".join(ips)) if ips else s for s, ips in nics(r)) or "?"


def public_ip(r):
    ips = []
    if provider(r) == "azure":
        for n in get(r, "cloud", "azure", "nics", default=[]):
            ips += n.get("public_ips") or []
    elif provider(r) == "aws" and get(r, "cloud", "aws", "public_ip"):
        ips.append(get(r, "cloud", "aws", "public_ip"))
    return lines(ips) or "None"


def tests(r):
    return {t.get("id"): t for t in get(r, "egress", "tests", default=[])}


def egress_verdict(r):
    v = get(r, "egress", "verdict", default="")
    return VERDICTS.get(v, v.capitalize() if v else "Not run")


def egress_paths(r):
    out = []
    for cls in ("strong", "soft", "cloud"):
        for tid, t in tests(r).items():
            if t.get("class") != cls or t.get("result") not in ("OPEN", "INTERCEPT"):
                continue
            label = SHORT.get(tid, t.get("label") or tid)
            if tid == "ports":
                label += " (%s/%s)" % (get(r, "egress", "ports_open", default="?"), get(r, "egress", "ports_tested", default="?"))
            if cls == "cloud":
                label += " (platform)"
            if t.get("result") == "INTERCEPT":
                label += " (TLS intercepted)"
            out.append(label)
    return lines(out) or "None"


def external_dns(r):
    res = tests(r).get("dns_sys", {}).get("result")
    return {"OPEN": "Resolves", "FILTERED": "Sinkholed (private answers)", "BLOCKED": "Blocked"}.get(res, "Not tested")


def scan_hosts(r):
    return {h.get("ip"): h for h in get(r, "scan", "hosts", default=[])}


def discovered_hosts(r):
    return {h.get("ip"): h for rg in get(r, "discovery", "ranges", default=[]) for h in rg.get("hosts") or []}


def reachable(host):
    return bool(host) and bool(REACH_EVIDENCE & set(host.get("evidence") or []))


def open_ports(r, ip, scan=None, disc=None):
    scan = scan_hosts(r) if scan is None else scan
    disc = discovered_hosts(r) if disc is None else disc
    if get(r, "scan", "performed") and ip in scan:
        return sorted({o.get("port") for o in scan[ip].get("open") or [] if o.get("port") is not None})
    return sorted(set((disc.get(ip) or {}).get("open") or []))


def range_reachability(r, kind):
    out, scanned = [], bool(get(r, "scan", "performed"))
    scan, disc = scan_hosts(r), discovered_hosts(r)
    for rg in get(r, "discovery", "ranges", default=[]):
        if rg.get("kind") != kind:
            continue
        hosts = [h for h in rg.get("hosts") or [] if not h.get("reserved")]
        reach = [h for h in hosts if reachable(h)]
        others = len(hosts) - len(reach)
        if reach:
            nports = sum(len(open_ports(r, h.get("ip"), scan, disc)) for h in reach)
            text = "%s: %s reachable, %s" % (rg.get("range"), plural(len(reach), "host"), plural(nports, "open port"))
            if not scanned:
                text += " (discovery probe only)"
        else:
            text = "%s: nothing reachable" % rg.get("range")
        if others:
            text += " (+%d seen via DNS/ARP only)" % others
        out.append(text)
    for s in get(r, "discovery", "skipped", default=[]):
        is_local = "local subnet" in (s.get("reason") or "")
        if is_local == (kind == "local"):
            m = re.search(r"bigger than (/\d+)", s.get("reason") or "")
            out.append("%s: not swept (larger than the %s sweep limit)" % (s.get("range"), m.group(1) if m else "configured"))
    return lines(out) or ("Not swept" if kind == "local" else "None (no -t ranges)")


def blackholes(r):
    out = []
    for b in get(r, "routing", "blackhole_checks", default=[]):
        verdict = b.get("verdict", "?")
        text = BLACKHOLE_WORDS.get(verdict, verdict)
        if verdict == "LEAKS":
            tcp_open, rst, icmp = b.get("tcp_open") or [], b.get("tcp_rst") or [], b.get("icmp_replies") or []
            answered = {x.rsplit(":", 1)[0] for x in tcp_open + rst} | {x.split()[0] for x in icmp if x}
            text += " - %d/%d sampled IPs answered" % (len(answered), len(b.get("samples") or []) or len(answered))
            ports = sorted({int(x.rsplit(":", 1)[1]) for x in tcp_open if x.rsplit(":", 1)[-1].isdigit()})
            if ports:
                text += " (open: %s)" % ", ".join(str(p) for p in ports)
            if icmp:
                text += " (ICMP replies)"
            if b.get("middlebox"):
                text += " - looks like a proxy/NVA answering for the whole range"
        elif verdict == "REJECT":
            who = sorted({m.group(1) for m in (re.search(r"From (\S+)", x) for x in b.get("rejected") or []) if m})
            if who:
                text = "actively rejected by %s, not silent" % ", ".join(who)
        out.append("%s: %s" % (b.get("prefix", "?"), text))
    for rt in get(r, "routing", "cloud_route_table", "routes", default=[]):
        if rt.get("state") == "blackhole":
            out.append("Route table: %s -> %s (blackhole)" % (rt.get("dest"), rt.get("target")))
    return lines(out) or "Not tested"


def swept_networks(r):
    nets = []
    for rg in get(r, "discovery", "ranges", default=[]):
        try:
            nets.append(ipaddress.ip_network(rg.get("range"), strict=False))
        except (TypeError, ValueError):
            pass
    return nets


def reachable_from(r, runs):
    """Flip the other runs around: which of them swept this VM's IPs, and what did they get?"""
    mine = own_ips(r)
    if not mine:
        return "Unknown (no IPs recorded)"
    out = []
    for other in runs:
        if other is r or own_ips(other) & mine:      # skip itself and re-runs of the same VM
            continue
        nets = swept_networks(other)
        covered = sorted((ip for ip in mine if any(ipaddress.ip_address(ip) in n for n in nets)), key=ip_key)
        if not covered:
            continue
        scan, disc = scan_hosts(other), discovered_hosts(other)
        parts = []
        for ip in covered:
            prefix = ip + " " if len(covered) > 1 else ""
            if not reachable(disc.get(ip)):
                parts.append(prefix + "no answer")
                continue
            ports = open_ports(other, ip, scan, disc)
            parts.append(prefix + (", ".join(str(p) for p in ports) if ports else "reachable, no open ports"))
        out.append("%s (%s): %s" % (environment(other), vm_name(other), "; ".join(parts)))
    return lines(out) or "Not covered by other runs"


def report_row(r, runs):
    return {
        "Environment": environment(r),
        "Cloud": cloud_name(r),
        "VM": vm_name(r),
        "Source subnet": source_subnet(r),
        "Public IP": public_ip(r),
        "Egress verdict": egress_verdict(r),
        "Egress paths open": egress_paths(r),
        "External DNS": external_dns(r),
        "Local subnet reachability": range_reachability(r, "local"),
        "Other subnets reachability": range_reachability(r, "target"),
        "Blackhole checks": blackholes(r),
        "Reachable from": reachable_from(r, runs),
    }


# ─────────────────────────────────────────────────────────────── full CSV
def egress_ids(runs):
    present = []
    for r in runs:
        for tid in tests(r):
            if tid not in present:
                present.append(tid)
    order = [tid for tid, _ in EGRESS_LABELS if tid in present]
    return order + [tid for tid in present if tid not in order]


def full_row(r, runs, egress_columns):
    a = get(r, "cloud", "azure", default={}) or {}
    w = get(r, "cloud", "aws", default={}) or {}
    scan, disc = scan_hosts(r), discovered_hosts(r)
    row = report_row(r, runs)
    host_lines, port_lines, rst_only = [], [], []
    for ip in sorted(disc, key=ip_key):
        h = disc[ip]
        tags = " ".join(h.get("evidence") or [])
        note = " (cloud-reserved)" if h.get("reserved") else ""
        host_lines.append(" ".join(x for x in (ip, "[%s]" % tags, h.get("ptr") or "", note.strip()) if x))
        sh = scan.get(ip) or {}
        for o in sh.get("open") or []:
            banner = (o.get("banner") or "")[:70]
            port_lines.append("%s:%s/%s%s" % (ip, o.get("port"), o.get("service") or "?", "  " + banner if banner else ""))
        if sh.get("rst") and not sh.get("open"):
            rst_only.append("%s (%d ports RST)" % (ip, len(sh.get("rst"))))
    rt = get(r, "routing", "cloud_route_table", default={}) or {}
    rt_lines = ["%s -> %s (%s)" % (x.get("dest"), x.get("target"), x.get("state")) for x in rt.get("routes") or []]
    row.update({
        "Environment hint": r.get("environment_hint", ""),
        "Hostname": get(r, "run", "hostname", default=""),
        "OS": get(r, "run", "os", default=""),
        "Run started": get(r, "run", "started", default=""),
        "Ran as root": "Yes" if get(r, "run", "root") else "No",
        "Script version": r.get("script_version", ""),
        "Arguments": ("netrecon.sh " + get(r, "run", "args", default="")).strip(),
        "Tenant / account ID": a.get("tenant_id") or w.get("account_id") or "",
        "Subscription ID": a.get("subscription_id", ""),
        "Resource group": a.get("resource_group", ""),
        "Region": a.get("location") or w.get("region") or "",
        "Zone / AZ": a.get("zone") or w.get("az") or "",
        "VPC ID": w.get("vpc_id", ""),
        "Subnet ID": w.get("subnet_id", ""),
        "Security groups": lines(sorted({sg for e in w.get("enis") or [] for sg in e.get("security_groups") or []})),
        "VM / instance ID": a.get("vm_id") or w.get("instance_id") or "",
        "VM size / type": a.get("vm_size") or w.get("instance_type") or "",
        "Image / AMI": a.get("image") or w.get("ami") or "",
        "Default gateway": "%s (%s)" % (get(r, "network", "default_gateway", default="none"), get(r, "network", "default_dev", default="?")),
        "DNS servers": lines("%s (%s%s)" % (d.get("ip"), d.get("type"), ", answers" if d.get("answers") else ", no answer")
                             for d in get(r, "network", "dns_servers", default=[])),
        "Search domains": lines(get(r, "network", "search_domains", default=[])),
        "Proxy": get(r, "network", "proxy", default="") or "None",
        "IP forwarding": "Enabled" if get(r, "network", "ip_forwarding") else "Disabled",
        "IPv6": get(r, "network", "ipv6", default="") or "None",
    })
    t = tests(r)
    for tid in egress_columns:
        x = t.get(tid)
        row["Egress: " + SHORT.get(tid, tid)] = ("%s - %s" % (x.get("result"), x.get("detail"))) if x else ""
    row.update({
        "Egress caveats": lines(get(r, "egress", "caveats", default=[])),
        "TLS interception": "Yes" if any(x.get("result") == "INTERCEPT" for x in t.values()) else "No",
        "Hosts found": lines(host_lines) or "None",
        "Open ports": lines(port_lines) or "None",
        "RST-only hosts": lines(rst_only) or "None",
        "Kernel null routes": lines(get(r, "routing", "kernel_null_routes", default=[])) or "None",
        "Cloud route table": lines(rt_lines) or rt.get("status") or "",
        "Blackhole detail": lines("%s: %s · path %s" % (b.get("prefix"), b.get("verdict"), b.get("path"))
                                  for b in get(r, "routing", "blackhole_checks", default=[])) or "Not tested",
        "Identities": lines(get(r, "identity", "summary", default=[])),
        "IMDSv1": ("Enabled" if w.get("imdsv1") else "Disabled") if provider(r) == "aws" else "n/a",
        "Credentials on disk": lines("%s: %s%s" % (d.get("location"), d.get("type"), " - " + d["details"] if d.get("details") else "")
                                     for d in get(r, "identity", "disk_credentials", default=[])) or "None",
        "User-data secrets": lines(get(r, "identity", "userdata_secrets", default=[])) or "None found",
        "Listening on all interfaces": lines(("%s %s %s" % (x.get("proto"), x.get("port"), x.get("process") or "")).strip()
                                             for x in get(r, "local", "listening", default=[])
                                             if x.get("exposure") == "all interfaces") or "None",
        "Connections to other networks": lines(dedupe(["%s:%s (%s, %s)" % (x.get("peer"), x.get("port"), x.get("where"), x.get("process") or "?")
                                                      for x in get(r, "local", "established", default=[])
                                                      if x.get("where") in ("other private network", "internet")])) or "None",
        "Seen elsewhere": lines("%s (%s)" % (x.get("ip"), x.get("why")) for x in get(r, "local", "seen_elsewhere", default=[])),
        "Findings": lines("%s: %s" % (f.get("severity"), f.get("text")) for f in get(r, "findings", default=[])),
        "Source file": os.path.basename(r["_file"]),
    })
    return row


def write_csv(path, columns, rows):
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:    # BOM so Excel reads UTF-8 properly
        out = csv.writer(fh, quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")
        out.writerow(columns)
        for row in rows:
            out.writerow([safe(row.get(c, "")) for c in columns])


def main():
    ap = argparse.ArgumentParser(description="Turn netrecon.sh JSON results into report CSVs.")
    ap.add_argument("inputs", nargs="+", help="JSON files and/or folders containing them")
    ap.add_argument("-o", "--output", default="networking-results.csv", help="report CSV (default: %(default)s)")
    args = ap.parse_args()

    runs = load(args.inputs)
    if not runs:
        sys.exit("No netrecon JSON files found.")
    runs.sort(key=lambda r: (environment(r).lower(), cloud_name(r), vm_name(r)))

    todo = [os.path.basename(r["_file"]) for r in runs if environment(r) == PLACEHOLDER]
    if todo:
        print("WARNING: %d file(s) still have environment = %s:\n  %s" % (len(todo), PLACEHOLDER, "\n  ".join(todo)), file=sys.stderr)

    seen = {}
    for r in runs:
        seen.setdefault((cloud_name(r), vm_name(r)), []).append(os.path.basename(r["_file"]))
    for (cloud, vm), files in seen.items():
        if len(files) > 1:
            print("NOTE: VM %s has %d runs (%s) - each gets its own row; delete the stale JSON if you re-ran it"
                  % (vm, len(files), ", ".join(files)), file=sys.stderr)

    report = [report_row(r, runs) for r in runs]
    write_csv(args.output, REPORT_COLUMNS, report)

    egress_columns = egress_ids(runs)
    full = [full_row(r, runs, egress_columns) for r in runs]
    full_columns = list(full[0].keys())
    for row in full[1:]:
        full_columns += [c for c in row if c not in full_columns]
    base, ext = os.path.splitext(args.output)
    full_path = base + "-full" + (ext or ".csv")
    write_csv(full_path, full_columns, full)

    print("%d run(s) -> %s (%d columns) and %s (%d columns)" % (len(runs), args.output, len(REPORT_COLUMNS), full_path, len(full_columns)))


if __name__ == "__main__":
    main()
