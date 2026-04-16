import re
from datetime import datetime

# Common regex patterns for OWASP threats
SQLI_PATTERN = re.compile(r"(UNION\s+SELECT|'\s+OR\s+'1'='1|DROP\s+TABLE|INSERT\s+INTO|--|;\s+SELECT|xp_cmdshell|EXEC\(|CAST\(|CONVERT\()", re.IGNORECASE)
XSS_PATTERN = re.compile(r"(<script>|javascript:|onerror=|onload=|alert\(|document\.cookie|eval\(|String\.fromCharCode)", re.IGNORECASE)
TRAVERSAL_PATTERN = re.compile(r"(\.\./|\.\.\\|%2e%2e|%2f|\/etc\/passwd|\/etc\/shadow|boot\.ini|win\.ini)", re.IGNORECASE)
ATTACK_AGENTS = re.compile(r"(sqlmap|nikto|nmap|masscan|zgrab|dirbuster|gobuster|hydra|metasploit|burpsuite|nessus|acunetix|openvas)", re.IGNORECASE)
ABNORMAL_METHODS = re.compile(r"^(TRACE|TRACK|CONNECT|DELETE|PUT)$", re.IGNORECASE)

class ThreatDetector:
    def __init__(self):
        # In-memory rate limiting and detection state
        # In a scaled production app, this would use Redis
        self.failed_logins = {}     # {(ip, minute): count}
        self.request_counts = {}    # {(ip, 10s_window): count}
        self.not_found_counts = {}  # {(ip, 30s_window): set(endpoints)}
        self.ssh_failures = {}      # {(ip, user): count}
        # Cache for timestamp window calculations to avoid expensive .replace() calls
        self._last_ts = None
        self._last_windows = None

    def detect(self, log_entry):
        """
        Analyzes a parsed log entry dictionary.
        Returns a list of threat dictionaries or an empty list.
        """
        threats = []
        ip = log_entry.get('ip', 'Unknown')
        endpoint = log_entry.get('endpoint', '')
        raw = log_entry.get('raw_line', '')
        msg = log_entry.get('message', '')
        status = log_entry.get('status')
        method = log_entry.get('method', '')
        
        # 2. SQL Injection Detection (OWASP Top 10)
        if SQLI_PATTERN.search(endpoint) or SQLI_PATTERN.search(raw):
            threats.append(self._alert("SQL Injection", "high", ip, endpoint, f"SQL Injection attempt detected in request from {ip} targeting {endpoint}", raw))
            
        # 3. XSS Detection (OWASP Top 10)
        if XSS_PATTERN.search(endpoint) or XSS_PATTERN.search(raw):
            threats.append(self._alert("XSS", "high", ip, endpoint, f"Cross-Site Scripting (XSS) attempt from {ip}", raw))
            
        # 4. Directory Traversal Detection (OWASP Top 10)
        if TRAVERSAL_PATTERN.search(endpoint) or TRAVERSAL_PATTERN.search(raw):
            threats.append(self._alert("Directory Traversal", "high", ip, endpoint, f"Directory traversal attempt from {ip} — attempted to access {endpoint}", raw))
            
        # 7. Suspicious User-Agent Detection
        ua = log_entry.get('user_agent', '')
        if ua and ATTACK_AGENTS.search(ua):
            match = ATTACK_AGENTS.search(ua).group(1)
            threats.append(self._alert("Suspicious User-Agent", "medium", ip, endpoint, f"Known attack tool detected: {match} from {ip}", raw))
            
        # 9. Privilege Escalation Attempt
        if any(kw in msg for kw in ["sudo", "su -", "passwd", "chmod 777", "chown root"]):
            if "root" not in str(log_entry.get('user', '')):
                threats.append(self._alert("Privilege Escalation", "high", ip, endpoint, "Possible privilege escalation attempt detected", raw))
                
        # 10. Abnormal HTTP Method
        if ABNORMAL_METHODS.match(method):
            threats.append(self._alert("Abnormal HTTP Method", "low", ip, endpoint, f"Unusual HTTP method {method} used by {ip}", raw))
            
        # Time-window based rules - Optimized with caching
        timestamp = log_entry.get('timestamp')
        if not timestamp or not isinstance(timestamp, datetime):
            timestamp = datetime.now()
            
        if self._last_ts == timestamp:
            ts_minute, ts_10s, ts_30s = self._last_windows
        else:
            ts_minute = timestamp.replace(second=0, microsecond=0)
            ts_10s = timestamp.replace(second=(timestamp.second // 10) * 10, microsecond=0)
            ts_30s = timestamp.replace(second=(timestamp.second // 30) * 30, microsecond=0)
            self._last_ts = timestamp
            self._last_windows = (ts_minute, ts_10s, ts_30s)
        
        # 1. General Brute Force Detection
        is_ssh_fail = "failed password" in msg.lower() or "authentication failure" in msg.lower()
        if (status in (401, 403) or is_ssh_fail) and ip != "Unknown":
            key = (ip, ts_minute)
            self.failed_logins[key] = self.failed_logins.get(key, 0) + 1
            if self.failed_logins[key] == 5:
                threats.append(self._alert("Brute Force Detection", "critical", ip, endpoint, f"Brute force attack detected — 5 failed attempts from {ip} in 60s", raw))
                
        # 5. Port Scan / Probe Detection
        if status == 404 and ip != "Unknown":
            key = (ip, ts_30s)
            if key not in self.not_found_counts:
                self.not_found_counts[key] = set()
            if endpoint:
                self.not_found_counts[key].add(endpoint)
            if len(self.not_found_counts[key]) == 10:
                threats.append(self._alert("Port Scan", "medium", ip, endpoint, f"Port/endpoint scanning detected — {ip} probed 10 endpoints in 30s", raw))
                
        # 6. DDoS Pattern Detection
        # Threshold is 1000/10s - calibrated for network-level captures (Zeek/Bro).
        # At web-server level, 100/10s was appropriate but caused false positives
        # on legitimate network traffic that is common in pcap/Zeek datasets.
        if ip != "Unknown":
            key_10s = (ip, ts_10s)
            self.request_counts[key_10s] = self.request_counts.get(key_10s, 0) + 1
            count_now = self.request_counts[key_10s]
            if count_now == 1000:
                threats.append(self._alert("DDoS Pattern", "critical", ip, endpoint, f"Potential DDoS — {ip} sent 1000+ requests in 10 seconds", raw))
            elif count_now == 500:
                threats.append(self._alert("DDoS Pattern", "high", ip, endpoint, f"High request rate — {ip} sent 500+ requests in 10 seconds", raw))
            
        # 8. SSH Brute Force
        if "failed password" in msg.lower() and ip != "Unknown":
            user = log_entry.get('user', 'unknown')
            ssh_key = (ip, user)
            self.ssh_failures[ssh_key] = self.ssh_failures.get(ssh_key, 0) + 1
            if self.ssh_failures[ssh_key] == 3:
                threats.append(self._alert("SSH Brute Force", "critical", ip, endpoint, f"SSH brute force targeting user {user} from {ip}", raw))
                
        return threats
        
    def _alert(self, t_type, severity, ip, endpoint, desc, raw):
        return {
            "threat_type": t_type,
            "severity": severity,
            "source_ip": ip,
            "target_endpoint": endpoint,
            "description": desc,
            "raw_log_line": raw
        }

# Global instance for reuse
detector = ThreatDetector()
