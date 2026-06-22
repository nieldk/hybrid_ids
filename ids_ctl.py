#!/usr/bin/env python3
"""
ids-ctl — management CLI for the hybrid IDS allowlist and blocklist.

This tool only edits the shared state files (blocked_ips.json, allowlist.txt).
The running IDS process is the one that actually applies/removes iptables
rules; it polls these files every few seconds, so changes here take effect
within ~5s on a running IDS.

Usage:
    ids-ctl block list
    ids-ctl block add <ip> [--minutes N]
    ids-ctl block remove <ip>
    ids-ctl block clear

    ids-ctl allow list
    ids-ctl allow add <ip-or-cidr>
    ids-ctl allow remove <ip-or-cidr>

    ids-ctl status
"""
import argparse
import ipaddress
import json
import os
import sys
import time

BLOCKLIST_FILE = "blocked_ips.json"
ALLOWLIST_FILE = "allowlist.txt"

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def valid_ip_or_cidr(value, cidr_ok=False):
    try:
        if cidr_ok:
            ipaddress.ip_network(value, strict=False)
        else:
            ipaddress.ip_address(value)
        return True
    except ValueError:
        return False

def load_blocklist():
    if not os.path.exists(BLOCKLIST_FILE):
        return {}
    try:
        with open(BLOCKLIST_FILE) as f:
            return json.load(f)
    except json.JSONDecodeError:
        print(f"warning: {BLOCKLIST_FILE} is corrupt, treating as empty", file=sys.stderr)
        return {}

def save_blocklist(data):
    tmp = BLOCKLIST_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, BLOCKLIST_FILE)

def load_allowlist_lines():
    if not os.path.exists(ALLOWLIST_FILE):
        return []
    with open(ALLOWLIST_FILE) as f:
        return f.readlines()

def save_allowlist_lines(lines):
    with open(ALLOWLIST_FILE, "w") as f:
        f.writelines(lines)

def fmt_remaining(unblock_at):
    remaining = unblock_at - time.time()
    if remaining <= 0:
        return "expired (pending cleanup)"
    mins, secs = divmod(int(remaining), 60)
    return f"{mins}m {secs}s remaining"

# ---------------------------------------------------------------------------
# block subcommands
# ---------------------------------------------------------------------------
def cmd_block_list(args):
    data = load_blocklist()
    if not data:
        print("No IPs currently blocked.")
        return
    print(f"{'IP':<20} {'Unblocks at':<22} {'Remaining'}")
    print("-" * 60)
    for ip, ts in sorted(data.items()):
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))
        print(f"{ip:<20} {when:<22} {fmt_remaining(ts)}")

def cmd_block_add(args):
    if not valid_ip_or_cidr(args.ip):
        print(f"error: '{args.ip}' is not a valid IP address", file=sys.stderr)
        sys.exit(1)
    data = load_blocklist()
    unblock_at = time.time() + args.minutes * 60
    data[args.ip] = unblock_at
    save_blocklist(data)
    print(f"Added {args.ip} to blocklist (the running IDS will apply the iptables "
          f"rule within ~5s if it's running; unblocks in {args.minutes}m).")

def cmd_block_remove(args):
    data = load_blocklist()
    if args.ip not in data:
        print(f"'{args.ip}' is not currently in the blocklist.")
        return
    del data[args.ip]
    save_blocklist(data)
    print(f"Removed {args.ip} from blocklist (the running IDS will remove the "
          f"iptables rule within ~5s if it's running).")

def cmd_block_clear(args):
    data = load_blocklist()
    if not data:
        print("Blocklist is already empty.")
        return
    if not args.yes:
        confirm = input(f"This will unblock all {len(data)} IP(s). Continue? [y/N] ")
        if confirm.lower() != "y":
            print("Aborted.")
            return
    save_blocklist({})
    print(f"Cleared {len(data)} entr(ies). The running IDS will remove the "
          f"corresponding iptables rules within ~5s if it's running.")

# ---------------------------------------------------------------------------
# allow subcommands
# ---------------------------------------------------------------------------
def cmd_allow_list(args):
    lines = load_allowlist_lines()
    entries = [l.strip() for l in lines if l.strip() and not l.strip().startswith("#")]
    if not entries:
        print("No allowlist entries (besides hardcoded defaults in the IDS script).")
        return
    print("Allowlisted IPs / networks:")
    for e in entries:
        print(f"  {e}")

def cmd_allow_add(args):
    if not valid_ip_or_cidr(args.entry, cidr_ok=True):
        print(f"error: '{args.entry}' is not a valid IP or CIDR network", file=sys.stderr)
        sys.exit(1)
    lines = load_allowlist_lines()
    existing = {l.strip() for l in lines if l.strip() and not l.strip().startswith("#")}
    if args.entry in existing:
        print(f"'{args.entry}' is already allowlisted.")
        return
    lines.append(args.entry + "\n")
    save_allowlist_lines(lines)
    print(f"Added '{args.entry}' to allowlist. The running IDS will pick this up "
          f"within ~5s if it's running.")

def cmd_allow_remove(args):
    lines = load_allowlist_lines()
    new_lines = [l for l in lines if l.strip() != args.entry]
    if len(new_lines) == len(lines):
        print(f"'{args.entry}' was not found in the allowlist.")
        return
    save_allowlist_lines(new_lines)
    print(f"Removed '{args.entry}' from allowlist. The running IDS will pick this "
          f"up within ~5s if it's running.")

# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------
def cmd_status(args):
    blocked = load_blocklist()
    allow_lines = load_allowlist_lines()
    allow_entries = [l.strip() for l in allow_lines if l.strip() and not l.strip().startswith("#")]
    print(f"Blocked IPs:    {len(blocked)}")
    print(f"Allowlist file: {ALLOWLIST_FILE} ({len(allow_entries)} entries)")
    print(f"Blocklist file: {BLOCKLIST_FILE}")
    if blocked:
        print("\nCurrently blocked:")
        for ip, ts in sorted(blocked.items()):
            print(f"  {ip} — {fmt_remaining(ts)}")

# ---------------------------------------------------------------------------
# argument parsing
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(prog="ids-ctl", description="Manage hybrid IDS block/allow lists")
    sub = parser.add_subparsers(dest="command", required=True)

    block_p = sub.add_parser("block", help="manage the blocklist")
    block_sub = block_p.add_subparsers(dest="block_cmd", required=True)

    p = block_sub.add_parser("list", help="show currently blocked IPs")
    p.set_defaults(func=cmd_block_list)

    p = block_sub.add_parser("add", help="manually block an IP")
    p.add_argument("ip")
    p.add_argument("--minutes", type=int, default=15, help="block duration in minutes (default: 15)")
    p.set_defaults(func=cmd_block_add)

    p = block_sub.add_parser("remove", help="unblock an IP")
    p.add_argument("ip")
    p.set_defaults(func=cmd_block_remove)

    p = block_sub.add_parser("clear", help="unblock all IPs")
    p.add_argument("-y", "--yes", action="store_true", help="skip confirmation")
    p.set_defaults(func=cmd_block_clear)

    allow_p = sub.add_parser("allow", help="manage the allowlist")
    allow_sub = allow_p.add_subparsers(dest="allow_cmd", required=True)

    p = allow_sub.add_parser("list", help="show allowlist entries")
    p.set_defaults(func=cmd_allow_list)

    p = allow_sub.add_parser("add", help="add an IP or CIDR to the allowlist")
    p.add_argument("entry")
    p.set_defaults(func=cmd_allow_add)

    p = allow_sub.add_parser("remove", help="remove an IP or CIDR from the allowlist")
    p.add_argument("entry")
    p.set_defaults(func=cmd_allow_remove)

    p = sub.add_parser("status", help="overview of current state")
    p.set_defaults(func=cmd_status)

    args = parser.parse_args()
    args.func(args)

if __name__ == "__main__":
    main()
