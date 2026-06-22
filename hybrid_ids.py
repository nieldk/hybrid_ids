import warnings
from cryptography.utils import CryptographyDeprecationWarning
with warnings.catch_warnings(action="ignore", category=CryptographyDeprecationWarning):
    from scapy.all import sniff, IP, TCP, UDP

from sklearn.ensemble import IsolationForest
import pandas as pd
import numpy as np
import time
import os
import json
import logging
import subprocess
import ipaddress
import threading
from collections import deque, defaultdict
from colorama import Fore, Style
import string

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
TRAIN_WINDOW = 200          # initial training size
RETRAIN_EVERY = 500         # retrain after this many *clean* packets seen since last train
MAX_HISTORY = 2000          # rolling window of feature rows kept for retraining
FLOW_WINDOW_SEC = 10        # window for per-source rate/port features
BLOCK_DURATION_SEC = 15 * 60  # auto-unblock after 15 minutes
LOG_FILE = "ids_alerts.log"
INTERFACE = "eth0"
ALLOWLIST_FILE = "allowlist.txt"   # one IP or CIDR per line, '#' for comments
BLOCKLIST_FILE = "blocked_ips.json"  # shared state file with the management CLI
YARA_RULES_DIR = "yara_rules"       # directory of .yar/.yara files matched against payloads
YARA_MAX_PAYLOAD_BYTES = 4096       # only scan up to this many bytes of payload per packet

# Always-trusted, hardcoded as a safety net even if the file is missing/empty.
# Fill in your gateway, DNS, NTP, management IPs, etc.
DEFAULT_ALLOWLIST = {
    "127.0.0.1",
}

# ---------------------------------------------------------------------------
# Logging (disk + console)
# ---------------------------------------------------------------------------
logger = logging.getLogger("hybrid_ids")
logger.setLevel(logging.INFO)
fh = logging.FileHandler(LOG_FILE)
fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
logger.addHandler(fh)

# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------
packet_history = deque(maxlen=MAX_HISTORY)   # rolling feature rows for (re)training
model = IsolationForest(n_estimators=100, contamination=0.01, random_state=42)
trained = False
packets_since_train = 0

blocked_ips = {}          # ip -> unblock_timestamp
block_lock = threading.Lock()

# ---------------------------------------------------------------------------
# Blocklist persistence (shared with the management CLI)
# ---------------------------------------------------------------------------
def save_blocklist():
    """Must be called while holding block_lock, or with data that's already safe to read."""
    try:
        tmp_path = BLOCKLIST_FILE + ".tmp"
        with open(tmp_path, "w") as f:
            json.dump(blocked_ips, f, indent=2)
        os.replace(tmp_path, BLOCKLIST_FILE)  # atomic on POSIX
    except OSError as e:
        logger.error(f"Failed to save blocklist: {e}")

def load_blocklist():
    """On startup: load persisted blocks and re-apply any that haven't expired yet
    (handles the IDS process restarting while iptables rules may or may not survive)."""
    try:
        with open(BLOCKLIST_FILE) as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return

    now = time.time()
    for ip, unblock_at in data.items():
        if not is_valid_ip(ip):
            continue
        if unblock_at <= now:
            continue  # expired while we were down, don't re-block
        blocked_ips[ip] = unblock_at
        # re-apply the iptables rule; ignore errors if it already exists
        subprocess.run(
            ["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"],
            capture_output=True
        ).returncode == 0 or subprocess.run(
            ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"],
            capture_output=True
        )
    if blocked_ips:
        logger.info(f"Restored {len(blocked_ips)} active block(s) from {BLOCKLIST_FILE}")

# ---------------------------------------------------------------------------
# Allowlist
# ---------------------------------------------------------------------------
def load_allowlist():
    networks = set()
    for entry in DEFAULT_ALLOWLIST:
        try:
            networks.add(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            logger.warning(f"Skipping invalid default allowlist entry: {entry!r}")

    try:
        with open(ALLOWLIST_FILE) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    networks.add(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    logger.warning(f"Skipping invalid allowlist entry: {line!r}")
    except FileNotFoundError:
        logger.info(f"No allowlist file found at {ALLOWLIST_FILE}; using defaults only")

    logger.info(f"Loaded {len(networks)} allowlist network(s)")
    return networks

allowlist_lock = threading.Lock()
allowlist_networks = load_allowlist()

def reload_allowlist():
    global allowlist_networks
    new_networks = load_allowlist()
    with allowlist_lock:
        allowlist_networks = new_networks

def is_allowlisted(ip_str):
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    with allowlist_lock:
        return any(addr in net for net in allowlist_networks)

# ---------------------------------------------------------------------------
# YARA signature matching (optional layer, parallel to the ML anomaly model)
# ---------------------------------------------------------------------------
yara_lock = threading.Lock()
yara_rules = None          # compiled yara.Rules object, or None if unavailable/unloaded
yara_rule_files = set()    # tracked file mtimes, for change detection

def _yara_source_files():
    if not os.path.isdir(YARA_RULES_DIR):
        return {}
    files = {}
    for name in os.listdir(YARA_RULES_DIR):
        if name.endswith((".yar", ".yara")):
            path = os.path.join(YARA_RULES_DIR, name)
            try:
                files[path] = os.path.getmtime(path)
            except OSError:
                continue
    return files

def load_yara_rules():
    """Compile all .yar/.yara files in YARA_RULES_DIR into a single ruleset."""
    if not YARA_AVAILABLE:
        return None, {}

    sources = _yara_source_files()
    if not sources:
        return None, {}

    filepaths = {f"rule_{i}": path for i, path in enumerate(sources)}
    try:
        compiled = yara.compile(filepaths=filepaths)
        logger.info(f"Compiled {len(sources)} YARA rule file(s) from {YARA_RULES_DIR}")
        return compiled, sources
    except yara.Error as e:
        logger.error(f"Failed to compile YARA rules: {e}")
        print(f"{Fore.RED}[!] YARA rule compilation failed: {e}{Style.RESET_ALL}")
        return None, {}

def reload_yara_rules(announce=True):
    global yara_rules, yara_rule_files
    compiled, sources = load_yara_rules()
    with yara_lock:
        yara_rules = compiled
        yara_rule_files = sources
    if announce:
        n = len(sources)
        if n:
            print(f"{Fore.CYAN}[*] YARA rules loaded: {n} file(s){Style.RESET_ALL}")
        elif YARA_AVAILABLE:
            print(f"{Fore.YELLOW}[!] No YARA rule files found in '{YARA_RULES_DIR}'{Style.RESET_ALL}")

def yara_match_payload(payload_bytes):
    """Return a list of matched rule names, or [] if no match / no rules loaded."""
    if not payload_bytes:
        return []
    with yara_lock:
        rules = yara_rules
    if rules is None:
        return []
    try:
        matches = rules.match(data=payload_bytes[:YARA_MAX_PAYLOAD_BYTES])
        return [m.rule for m in matches]
    except yara.Error as e:
        logger.error(f"YARA match error: {e}")
        return []

if YARA_AVAILABLE:
    reload_yara_rules(announce=False)
elif os.path.isdir(YARA_RULES_DIR) and os.listdir(YARA_RULES_DIR):
    logger.warning("YARA rule files found but yara-python is not installed (pip install yara-python)")

# per-source sliding state for flow-based features
# src_ip -> deque[(timestamp, dst_port)]
flow_state = defaultdict(lambda: deque())

FEATURE_COLS = [
    'packet_len', 'ttl', 'proto', 'src_bytes',
    'pkt_rate', 'unique_ports', 'syn_flag'
]

# ---------------------------------------------------------------------------
# Feature extraction
# ---------------------------------------------------------------------------
def update_flow_state(src_ip, dst_port, now):
    dq = flow_state[src_ip]
    dq.append((now, dst_port))
    # drop entries outside the window
    while dq and now - dq[0][0] > FLOW_WINDOW_SEC:
        dq.popleft()
    return dq

def extract_features(packet):
    if IP not in packet:
        return None, None

    ip = packet[IP]
    now = time.time()
    src_ip = ip.src

    syn_flag = 0
    dst_port = 0
    if TCP in packet:
        dst_port = packet[TCP].dport
        syn_flag = 1 if (packet[TCP].flags & 0x02) and not (packet[TCP].flags & 0x10) else 0
    elif UDP in packet:
        dst_port = packet[UDP].dport

    dq = update_flow_state(src_ip, dst_port, now)
    pkt_rate = len(dq) / FLOW_WINDOW_SEC
    unique_ports = len({p for _, p in dq})

    features = {
        'packet_len': len(packet),
        'ttl': ip.ttl,
        'proto': ip.proto,
        'src_bytes': len(packet.payload),
        'pkt_rate': pkt_rate,
        'unique_ports': unique_ports,
        'syn_flag': syn_flag,
    }
    return features, src_ip

# ---------------------------------------------------------------------------
# Model training / detection
# ---------------------------------------------------------------------------
def train_model():
    global model, trained, packets_since_train
    if len(packet_history) < 50:
        return
    df = pd.DataFrame(list(packet_history))[FEATURE_COLS]
    new_model = IsolationForest(n_estimators=100, contamination=0.01, random_state=42)
    new_model.fit(df)
    model = new_model
    trained = True
    packets_since_train = 0
    logger.info(f"Model (re)trained on {len(df)} samples")
    print(f"{Fore.CYAN}[+] Anomaly model (re)trained on {len(df)} samples{Style.RESET_ALL}")

def detect_anomaly(features):
    df = pd.DataFrame([features])[FEATURE_COLS]
    score = model.predict(df)[0]
    return score == -1

# ---------------------------------------------------------------------------
# Blocking with TTL + safe subprocess
# ---------------------------------------------------------------------------
def is_valid_ip(ip_str):
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False

def block_ip(ip):
    if not is_valid_ip(ip):
        logger.warning(f"Refused to block invalid IP string: {ip!r}")
        return
    if is_allowlisted(ip):
        logger.warning(f"Refused to block allowlisted IP: {ip}")
        print(f"{Fore.GREEN}[!] {ip} is allowlisted, skipping block{Style.RESET_ALL}")
        return
    with block_lock:
        if ip in blocked_ips:
            return
        try:
            subprocess.run(
                ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"],
                check=True, shell=False
            )
            blocked_ips[ip] = time.time() + BLOCK_DURATION_SEC
            save_blocklist()
            logger.info(f"Blocked IP {ip} for {BLOCK_DURATION_SEC}s")
            print(f"{Fore.YELLOW}[#] Blocking IP: {ip} (until {time.strftime('%H:%M:%S', time.localtime(blocked_ips[ip]))}){Style.RESET_ALL}")
        except subprocess.CalledProcessError as e:
            logger.error(f"Failed to block {ip}: {e}")

def unblock_ip(ip):
    if not is_valid_ip(ip):
        return
    try:
        subprocess.run(
            ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
            check=True, shell=False
        )
        logger.info(f"Unblocked IP {ip}")
        print(f"{Fore.GREEN}[+] Unblocked IP: {ip}{Style.RESET_ALL}")
    except subprocess.CalledProcessError as e:
        logger.error(f"Failed to unblock {ip}: {e}")

def background_sync_worker():
    """Background thread: expires old blocks, and watches the blocklist JSON,
    the allowlist file, and the YARA rules directory for changes made via the
    management CLI (or edited/dropped in by hand), reloading them without
    requiring an IDS restart."""
    last_block_mtime = 0
    last_allow_mtime = 0
    last_yara_signature = frozenset()
    while True:
        now = time.time()
        with block_lock:
            expired = [ip for ip, t in blocked_ips.items() if now >= t]
            for ip in expired:
                del blocked_ips[ip]
            if expired:
                save_blocklist()

        for ip in expired:
            unblock_ip(ip)

        # pick up allowlist changes made by the CLI or hand-edited (checked first,
        # so a freshly-allowlisted IP is respected by the blocklist sync below)
        try:
            mtime = os.path.getmtime(ALLOWLIST_FILE)
        except OSError:
            mtime = 0
        if mtime > last_allow_mtime:
            last_allow_mtime = mtime
            reload_allowlist()
            logger.info("Allowlist reloaded due to file change")
            print(f"{Fore.CYAN}[*] Allowlist reloaded ({len(allowlist_networks)} networks){Style.RESET_ALL}")
            unblock_newly_allowlisted()

        # pick up YARA rule changes (files added/removed/edited in YARA_RULES_DIR)
        if YARA_AVAILABLE:
            current_signature = frozenset(_yara_source_files().items())
            if current_signature != last_yara_signature:
                last_yara_signature = current_signature
                reload_yara_rules()


        # pick up blocklist changes made by the CLI (e.g. manual block/unblock)
        try:
            mtime = os.path.getmtime(BLOCKLIST_FILE)
        except OSError:
            mtime = 0
        if mtime > last_block_mtime:
            last_block_mtime = mtime
            sync_with_cli_changes()

        time.sleep(5)

def unblock_newly_allowlisted():
    """If the just-reloaded allowlist now covers any currently-blocked IP,
    unblock it immediately rather than waiting for its TTL to expire."""
    with block_lock:
        to_remove = [ip for ip in blocked_ips if is_allowlisted(ip)]
        for ip in to_remove:
            del blocked_ips[ip]
        if to_remove:
            save_blocklist()
    for ip in to_remove:
        unblock_ip(ip)
        logger.info(f"Unblocked {ip}: now covered by allowlist")

def sync_with_cli_changes():
    """Reconcile in-memory blocked_ips with edits made on disk by the management
    CLI. The CLI only edits the JSON file; this process is the only one that
    actually runs iptables, avoiding races between two processes editing rules.
    Also re-checks the (possibly just-reloaded) allowlist before applying any
    new manual blocks."""
    try:
        with open(BLOCKLIST_FILE) as f:
            on_disk = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        on_disk = {}

    with block_lock:
        current_ips = set(blocked_ips)
        disk_ips = {ip for ip in on_disk if is_valid_ip(ip)}

        removed = current_ips - disk_ips
        added = disk_ips - current_ips

        for ip in removed:
            del blocked_ips[ip]
        for ip in added:
            if is_allowlisted(ip):
                logger.warning(f"CLI tried to block allowlisted IP {ip}, ignoring")
                continue
            blocked_ips[ip] = on_disk[ip]

    for ip in removed:
        unblock_ip(ip)
    for ip in added:
        if ip in blocked_ips:  # wasn't skipped as allowlisted above
            subprocess.run(["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True)
            logger.info(f"Applied manual block for {ip} (added via CLI)")

# ---------------------------------------------------------------------------
# Alerting / display
# ---------------------------------------------------------------------------
def format_payload(payload, width=16):
    lines = []
    for i in range(0, len(payload), width):
        chunk = payload[i:i + width]
        hex_bytes = ' '.join(f"{b:02x}" for b in chunk)
        ascii_bytes = ''.join(chr(b) if chr(b) in string.printable and b >= 32 else '.' for b in chunk)
        lines.append(f"{Fore.YELLOW}{hex_bytes:<48}  {ascii_bytes}")
    return '\n'.join(lines)

def alert(msg):
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"{Fore.RED}[!] ALERT {Fore.BLUE}({timestamp}):\n{msg}{Style.RESET_ALL}")
    logger.info(f"ALERT: {msg}")

# ---------------------------------------------------------------------------
# Main packet handler
# ---------------------------------------------------------------------------
def analyze_packet(packet):
    global packets_since_train

    feats, src_ip = extract_features(packet)
    if not feats:
        return

    if is_allowlisted(src_ip):
        return

    # don't waste cycles re-checking an already-blocked source
    with block_lock:
        if src_ip in blocked_ips:
            return

    full_payload = bytes(packet.payload)

    # Signature-based check runs regardless of ML training state — a known-bad
    # pattern shouldn't have to wait for the anomaly model to warm up.
    yara_hits = yara_match_payload(full_payload)
    if yara_hits:
        dst_ip = packet[IP].dst
        src_port = packet.sport if (TCP in packet or UDP in packet) else "N/A"
        dst_port = packet.dport if (TCP in packet or UDP in packet) else "N/A"
        payload_formatted = format_payload(full_payload[:64])
        alert(
            f"{Fore.CYAN}YARA signature match ({', '.join(yara_hits)}):\n"
            f"  From: {src_ip}:{src_port}\n"
            f"  To:   {dst_ip}:{dst_port}\n"
            f"  Payload:\n{payload_formatted}\n"
        )
        block_ip(src_ip)
        return

    if not trained:
        packet_history.append(feats)
        if len(packet_history) >= TRAIN_WINDOW:
            train_model()
        return

    is_anomalous = detect_anomaly(feats)

    if is_anomalous:
        dst_ip = packet[IP].dst
        src_port = packet.sport if (TCP in packet or UDP in packet) else "N/A"
        dst_port = packet.dport if (TCP in packet or UDP in packet) else "N/A"
        payload_formatted = format_payload(full_payload[:64])
        alert(
            f"{Fore.CYAN}Anomalous packet detected:\n"
            f"  From: {src_ip}:{src_port}\n"
            f"  To:   {dst_ip}:{dst_port}\n"
            f"  Payload:\n{payload_formatted}\n"
        )
        block_ip(src_ip)
    else:
        # only feed *clean* traffic back into the training pool,
        # so retraining doesn't get poisoned by attack traffic
        packet_history.append(feats)
        packets_since_train += 1
        if packets_since_train >= RETRAIN_EVERY:
            train_model()

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def check_interface(interface):
    """Verify the interface exists and is up before sniffing; fail with a clear message."""
    try:
        with open(f"/sys/class/net/{interface}/operstate") as f:
            state = f.read().strip()
    except FileNotFoundError:
        available = os.listdir("/sys/class/net")
        print(f"{Fore.RED}[!] Interface '{interface}' does not exist.{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}    Available interfaces: {', '.join(available)}{Style.RESET_ALL}")
        return False

    if state not in ("up", "unknown"):  # 'unknown' is normal for some virtual/loopback ifaces
        print(f"{Fore.RED}[!] Interface '{interface}' exists but is '{state}', not up.{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}    Try: sudo ip link set {interface} up{Style.RESET_ALL}")
        return False

    return True

def start_sniffing(interface=INTERFACE):
    if not check_interface(interface):
        logger.error(f"Interface {interface} unavailable, aborting startup")
        return
    load_blocklist()
    threading.Thread(target=background_sync_worker, daemon=True).start()
    print(f"{Fore.GREEN}[*] Starting hybrid IDS on {interface}...{Style.RESET_ALL}")
    logger.info(f"IDS started on {interface}")
    sniff(iface=interface, prn=analyze_packet, store=False)

if __name__ == "__main__":
    try:
        start_sniffing(interface=INTERFACE)
    except KeyboardInterrupt:
        print(f"{Fore.YELLOW}\n[+] IDS stopped by user.{Style.RESET_ALL}")
        logger.info("IDS stopped by user")
