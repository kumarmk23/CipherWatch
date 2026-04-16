import os
import re
from datetime import datetime
from .detector import detector
from .models import db, Threat, IPReputation, LogFile
import gzip
import zipfile
import io

def get_file_lines(file_path, original_name):
    orig_lower = original_name.lower() if original_name else ""
    if orig_lower.endswith('.gz'):
        with gzip.open(file_path, 'rt', encoding='utf-8', errors='replace') as f:
            for line in f:
                yield line
    elif orig_lower.endswith('.zip'):
        with zipfile.ZipFile(file_path, 'r') as z:
            first_file = next((n for n in z.namelist() if not n.endswith('/')), None)
            if first_file:
                with z.open(first_file, 'r') as zf:
                    with io.TextIOWrapper(zf, encoding='utf-8', errors='replace') as f:
                        for line in f:
                            yield line
    else:
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                yield line

# RegEx for standard Apache/Nginx access log format
ACCESS_LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>.*?)\] "(?P<method>\S+) (?P<endpoint>\S+) (?P<protocol>\S+)" (?P<status>\d+) (?P<size>\S+)(?: "(?P<referer>.*?)" "(?P<user_agent>.*?)")?' 
)

# Regex to detect Zeek epoch timestamps (e.g. 1332014288.400000)
ZEEK_EPOCH_RE = re.compile(r'^(\d{9,11}\.\d+)')
# IPv4 address pattern
IPV4_RE = re.compile(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b')
# Known network protocol/service names — used to distinguish them from Zeek UIDs
# Zeek UIDs look like 'CtaTXF3AaX' (random mixed-case) and must NOT be used as service labels
KNOWN_SERVICES = re.compile(
    r'^(HTTP|HTTPS|FTP|SFTP|DNS|SSL|TLS|SSH|SMTP|POP3|IMAP|TCP|UDP|ICMP|DHCP|NTP|'
    r'SNMP|RDP|SMB|LDAP|KERBEROS|HTTP2|QUIC|IRC|WEBSOCKET|SIP|RTSP|MYSQL|MSSQL|'
    r'ORACLE|POSTGRES|MONGODB|REDIS|TELNET|VNC|SOCKS|PROXY|NETBIOS|DCE_RPC|GSSAPI)$',
    re.IGNORECASE
)

def _parse_zeek_line(line):
    """
    Parses a Zeek/Bro log line (conn.log, http.log, files.log, etc.).
    Columns are usually tab-separated but may be space-separated.
    We intelligently extract: timestamp, source_ip, dest_ip, protocol/service.
    Zeek field order (most common logs):
      conn.log:  ts uid orig_h orig_p resp_h resp_p proto service ...
      http.log:  ts uid orig_h orig_p resp_h resp_p trans_depth method host uri ...
      files.log: ts fuid tx_hosts rx_hosts conn_uids source depth analyzers mime_type ...
    """
    entry = {}
    # Split on tabs first; if too few columns, try spaces
    cols = line.strip().split('\t')
    if len(cols) < 4:
        cols = line.strip().split()

    if not cols:
        return entry

    # Column 0 — epoch timestamp
    try:
        entry['timestamp'] = datetime.fromtimestamp(float(cols[0]))
    except (ValueError, OSError):
        entry['timestamp'] = datetime.now()

    # Find all IPv4 addresses in the first ~6 columns for robustness
    ips_found = []
    for col in cols[1:7]:
        m = IPV4_RE.fullmatch(col.strip())
        if m:
            ips_found.append(m.group(1))

    if ips_found:
        entry['ip'] = ips_found[0]  # First IP = source
        if len(ips_found) >= 2:
            # Use dest_ip:protocol as the "endpoint" so it shows in the UI
            dest_ip = ips_found[1]
            # Try to grab the protocol/service field (usually a word like HTTP, TCP, UDP)
            service = ''
            for col in cols[4:10]:
                col = col.strip()
                if col and col not in ('-', '0', '-') and not IPV4_RE.fullmatch(col):
                    # Only accept well-known protocol/service identifiers.
                    # This specifically excludes Zeek connection UIDs (e.g. CtaTXF3AaX)
                    # which are random alphanumeric strings, not protocol names.
                    if KNOWN_SERVICES.match(col):
                        service = col
                        break
            entry['endpoint'] = f"{dest_ip}/{service}" if service else dest_ip
    elif ips_found:
        entry['ip'] = ips_found[0]

    return entry


class LogParser:
    def parse_line(self, line, log_type="apache"):
        log_entry = {'raw_line': line.strip()}
        stripped = line.strip()

        # --- Detect Zeek format first (epoch timestamp at start of line) ---
        if ZEEK_EPOCH_RE.match(stripped):
            zeek = _parse_zeek_line(stripped)
            log_entry.update(zeek)
            return log_entry
        
        if log_type in ["apache", "nginx"]:
            match = ACCESS_LOG_PATTERN.match(line)
            if match:
                d = match.groupdict()
                log_entry['ip'] = d.get('ip')
                log_entry['method'] = d.get('method')
                log_entry['endpoint'] = d.get('endpoint')
                try:
                    log_entry['status'] = int(d.get('status'))
                except ValueError:
                    log_entry['status'] = 0
                log_entry['user_agent'] = d.get('user_agent')
                
                # Attempt to parse timestamp, e.g., 10/Oct/2000:13:55:36 -0700
                try:
                    ts_str = d.get('timestamp', '').split(' ')[0]
                    log_entry['timestamp'] = datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S")
                except Exception:
                    log_entry['timestamp'] = datetime.now()
        
        elif log_type == "ssh":
            # Basic parsing for auth logs (SSH)
            if "ssh" in line.lower() or "sshd" in line.lower():
                log_entry['message'] = line
                ip_match = re.search(r'from (\d{1,3}(?:\.\d{1,3}){3})', line)
                if ip_match:
                    log_entry['ip'] = ip_match.group(1)
                user_match = re.search(r'for (\S+) from', line)
                if user_match:
                    log_entry['user'] = user_match.group(1)
                log_entry['timestamp'] = datetime.now()

        # Generic fallback — extract first IPv4 if still missing
        if not log_entry.get('ip'):
            ip_match = IPV4_RE.search(line)
            if ip_match:
                log_entry['ip'] = ip_match.group(1)

        if not log_entry.get('timestamp'):
            log_entry['timestamp'] = datetime.now()

        return log_entry

def process_file_chunked(file_path, log_file_id, log_type):
    """
    Parses a file line-by-line avoiding full memory loads.
    Saves detected threats immediately using transactions.
    """
    parser = LogParser()
    total_lines = 0
    parsed_lines = 0
    threat_count = 0
    threats_to_insert = []
    ip_rep_updates = {}
    
    if not os.path.exists(file_path):
        return {"error": "File not found"}
        
    try:
        log_file = db.session.get(LogFile, log_file_id)
        original_name = log_file.original_name if log_file else file_path
        
        for line in get_file_lines(file_path, original_name):
            total_lines += 1
            if not line.strip():
                continue
                
            entry = parser.parse_line(line, log_type)
            parsed_lines += 1
            
            detected_threats = detector.detect(entry)
            for t in detected_threats:
                threat_count += 1
                t_model = Threat(
                    log_file_id=log_file_id,
                    threat_type=t['threat_type'],
                    severity=t['severity'],
                    source_ip=t['source_ip'],
                    target_endpoint=t['target_endpoint'],
                    description=t['description'],
                    raw_log_line=t['raw_log_line'],
                    timestamp=entry.get('timestamp', datetime.now())
                )
                threats_to_insert.append(t_model)
                
                ip = t['source_ip']
                if ip and ip != "Unknown":
                    ip_rep_updates[ip] = ip_rep_updates.get(ip, 0) + 1
            
            # Batch inserts to DB to reduce transaction overhead
            if len(threats_to_insert) >= 1000:
                db.session.bulk_save_objects(threats_to_insert)
                db.session.commit() # Release lock
                threats_to_insert.clear()
                
        # Insert remaining threats
        if threats_to_insert:
            db.session.bulk_save_objects(threats_to_insert)
            
        # Update IP Reputation in efficient batches
        all_ips = list(ip_rep_updates.keys())
        # Chunking IP queries to stay below SQLite parameter limits (typically 999)
        for i in range(0, len(all_ips), 500):
            batch_ips = all_ips[i:i+500]
            existing_reps = IPReputation.query.filter(IPReputation.ip_address.in_(batch_ips)).all()
            rep_map = {r.ip_address: r for r in existing_reps}
            
            for ip in batch_ips:
                count = ip_rep_updates[ip]
                if ip in rep_map:
                    r = rep_map[ip]
                else:
                    r = IPReputation(ip_address=ip, first_seen=datetime.now(), threat_count=0)
                    db.session.add(r)
                r.threat_count = (r.threat_count or 0) + count
                r.last_seen = datetime.now()
            
            db.session.commit() # Commit each IP batch
        
        # Update log file metadata securely
        # log_file was already fetched
        if log_file:
            log_file.total_lines = total_lines
            log_file.parsed_lines = parsed_lines
            log_file.status = 'done'
            
        db.session.commit()
            
        return {
            "success": True,
            "total": total_lines,
            "parsed": parsed_lines,
            "threats": threat_count
        }
        
    except Exception as e:
        db.session.rollback()
        import traceback
        with open("last_error.txt", "w") as f_err:
            traceback.print_exc(file=f_err)
        log_file = db.session.get(LogFile, log_file_id)
        if log_file:
            log_file.status = 'error'
            db.session.commit()
        return {"success": False, "error": str(e)}
