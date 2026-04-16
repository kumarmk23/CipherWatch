import os
import re
import time
from datetime import datetime
from .detector import detector
from .models import db, Threat, IPReputation, LogFile
from .utils.task_manager import task_manager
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

# Regex to detect Zeek epoch timestamps
ZEEK_EPOCH_RE = re.compile(r'^(\d{9,11}\.\d+)')
IPV4_RE = re.compile(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b')
KNOWN_SERVICES = re.compile(
    r'^(HTTP|HTTPS|FTP|SFTP|DNS|SSL|TLS|SSH|SMTP|POP3|IMAP|TCP|UDP|ICMP|DHCP|NTP|'
    r'SNMP|RDP|SMB|LDAP|KERBEROS|HTTP2|QUIC|IRC|WEBSOCKET|SIP|RTSP|MYSQL|MSSQL|'
    r'ORACLE|POSTGRES|MONGODB|REDIS|TELNET|VNC|SOCKS|PROXY|NETBIOS|DCE_RPC|GSSAPI)$',
    re.IGNORECASE
)

def _parse_zeek_line(line):
    entry = {}
    cols = line.strip().split('\t')
    if len(cols) < 4:
        cols = line.strip().split()
    if not cols:
        return entry

    try:
        entry['timestamp'] = datetime.fromtimestamp(float(cols[0]))
    except (ValueError, OSError):
        entry['timestamp'] = datetime.now()

    ips_found = []
    for col in cols[1:7]:
        m = IPV4_RE.fullmatch(col.strip())
        if m:
            ips_found.append(m.group(1))

    if ips_found:
        entry['ip'] = ips_found[0]
        if len(ips_found) >= 2:
            dest_ip = ips_found[1]
            service = ''
            for col in cols[4:10]:
                col = col.strip()
                if col and col not in ('-', '0', '-') and not IPV4_RE.fullmatch(col):
                    if KNOWN_SERVICES.match(col):
                        service = col
                        break
            entry['endpoint'] = f"{dest_ip}/{service}" if service else dest_ip
    return entry

class LogParser:
    def parse_line(self, line, log_type="apache"):
        log_entry = {'raw_line': line.strip()}
        stripped = line.strip()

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
                try:
                    ts_str = d.get('timestamp', '').split(' ')[0]
                    log_entry['timestamp'] = datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S")
                except Exception:
                    log_entry['timestamp'] = datetime.now()
        
        elif log_type == "ssh":
            if "ssh" in line.lower() or "sshd" in line.lower():
                log_entry['message'] = line
                ip_match = re.search(r'from (\d{1,3}(?:\.\d{1,3}){3})', line)
                if ip_match:
                    log_entry['ip'] = ip_match.group(1)
                user_match = re.search(r'for (\S+) from', line)
                if user_match:
                    log_entry['user'] = user_match.group(1)
                log_entry['timestamp'] = datetime.now()

        if not log_entry.get('ip'):
            ip_match = IPV4_RE.search(line)
            if ip_match:
                log_entry['ip'] = ip_match.group(1)

        if not log_entry.get('timestamp'):
            log_entry['timestamp'] = datetime.now()

        return log_entry

def process_file_chunked(file_path, log_file_id, log_type):
    """
    Parses a file line-by-line using optimized bulk operations.
    """
    task_manager.start_task(log_file_id)
    parser = LogParser()
    total_lines_so_far = 0
    threat_count = 0
    threat_mappings = []
    ip_rep_updates = {}
    
    if not os.path.exists(file_path):
        task_manager.finish_task(log_file_id)
        return {"error": "File not found"}
        
    # Estimate total lines for progress bar (Size-based estimation)
    # 1MB of logs is roughly 5000 lines. 
    # For .gz, we multiply by expansion factor (approx 10x)
    file_size = os.path.getsize(file_path)
    estimated_total = (file_size // 200) # Standard assumption: 200 bytes per line for raw text
    if file_path.lower().endswith('.gz'):
        estimated_total *= 10
    if estimated_total == 0: estimated_total = 1000

    try:
        with db.engine.connect() as conn:
            conn.execute(db.text("PRAGMA synchronous = NORMAL"))
            conn.execute(db.text("PRAGMA cache_size = 10000"))

        log_file = db.session.get(LogFile, log_file_id)
        if not log_file:
            task_manager.finish_task(log_file_id)
            return {"error": "Log file entry not found"}
        
        # Set an initial estimation to make the progress bar look alive
        log_file.total_lines = estimated_total
        db.session.commit()
        
        original_name = log_file.original_name
        
        try:
            for line in get_file_lines(file_path, original_name):
                if task_manager.is_cancelled(log_file_id):
                    return {"error": "Processing cancelled by user"}

                total_lines_so_far += 1
                if not line.strip():
                    continue
                    
                entry = parser.parse_line(line, log_type)
                
                detected_threats = detector.detect(entry)
                for t in detected_threats:
                    threat_count += 1
                    t_mapping = {
                        'log_file_id': log_file_id,
                        'threat_type': t['threat_type'],
                        'severity': t['severity'],
                        'source_ip': t['source_ip'],
                        'target_endpoint': t['target_endpoint'],
                        'description': t['description'],
                        'raw_log_line': t['raw_log_line'],
                        'timestamp': entry.get('timestamp', datetime.now())
                    }
                    threat_mappings.append(t_mapping)
                    
                    ip = t['source_ip']
                    if ip and ip != "Unknown":
                        ip_rep_updates[ip] = ip_rep_updates.get(ip, 0) + 1
                
                # Batch updates every 10,000 lines for MAXIMUM performance
                if len(threat_mappings) >= 2000 or (total_lines_so_far % 10000 == 0):
                    if threat_mappings:
                        db.session.bulk_insert_mappings(Threat, threat_mappings)
                        threat_mappings.clear()
                    
                    # If we exceed the estimate, push the estimate further
                    if total_lines_so_far >= estimated_total:
                        estimated_total = total_lines_so_far + 100000
                        log_file.total_lines = estimated_total
                    
                    log_file.parsed_lines = total_lines_so_far
                    db.session.commit()
            
            # Final processing
            if threat_mappings:
                db.session.bulk_insert_mappings(Threat, threat_mappings)
                
            all_ips = list(ip_rep_updates.keys())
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
                
                db.session.commit()
            
            # Final status update with CORRECT total count
            log_file = db.session.get(LogFile, log_file_id)
            if log_file:
                log_file.total_lines = total_lines_so_far
                log_file.parsed_lines = total_lines_so_far
                log_file.status = 'done'
                db.session.commit()
        finally:
            task_manager.finish_task(log_file_id)
            
        return {"success": True, "total": total_lines_so_far, "parsed": total_lines_so_far, "threats": threat_count}
        
    except Exception as e:
        import traceback
        err_msg = traceback.format_exc()
        with open("last_error.txt", "w") as f_err:
            f_err.write(err_msg)
        
        try:
            db.session.rollback()
            log_file = db.session.get(LogFile, log_file_id)
            if log_file:
                log_file.status = 'error'
                db.session.commit()
        except Exception:
            pass
        
        task_manager.finish_task(log_file_id)
        return {"success": False, "error": str(e)}
