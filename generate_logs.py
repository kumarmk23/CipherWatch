import os

os.makedirs('backend/sample_logs', exist_ok=True)

with open('backend/sample_logs/apache_access.log', 'w') as f:
    for i in range(200):
        f.write(f'192.168.1.{i%50} - - [10/Oct/2026:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 2326\n')
    for i in range(10):
        f.write('10.0.0.1 - - [10/Oct/2026:14:00:00 -0700] "GET /product?id=1\' OR \'1\'=\'1 HTTP/1.1" 200 1234 "-" "sqlmap/1.5"\n')
    for i in range(5):
        f.write('10.0.0.2 - - [10/Oct/2026:14:05:00 -0700] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 1234\n')
    for i in range(50):
        f.write('192.168.1.100 - - [10/Oct/2026:14:10:00 -0700] "POST /login HTTP/1.1" 401 532\n')
    for i in range(5):
        f.write('10.0.0.3 - - [10/Oct/2026:14:15:00 -0700] "GET /images/../../../../etc/passwd HTTP/1.1" 404 234\n')
    for i in range(100):
        f.write('10.0.0.4 - - [10/Oct/2026:14:20:00 -0700] "GET / HTTP/1.1" 200 1234\n')

with open('backend/sample_logs/ssh_auth.log', 'w') as f:
    f.write('Oct 10 13:55:36 server sshd[123]: Accepted password for admin from 192.168.1.5 port 22\n')
    for i in range(5):
        f.write('Oct 10 14:00:00 server sshd[124]: Failed password for root from 10.0.0.5 port 22\n')
    for i in range(5):
        f.write('Oct 10 14:05:00 server sshd[125]: Failed password for invaliduser from 10.0.0.6 port 22\n')
    f.write('Oct 10 14:10:00 server su[126]: FAILED su for root by john\n')
    f.write('Oct 10 14:11:00 server sudo[127]: john : TTY=pts/0 ; PWD=/home/john ; USER=root ; COMMAND=/bin/bash\n')

with open('backend/sample_logs/nginx_access.log', 'w') as f:
    for i in range(100):
        f.write(f'192.168.1.{i%20} - - [10/Oct/2026:15:00:00 +0000] "GET /api/data HTTP/1.1" 200 500\n')
    for i in range(15): # port scan
        f.write(f'10.0.0.7 - - [10/Oct/2026:15:05:00 +0000] "GET /notfound{i} HTTP/1.1" 404 0\n')
    f.write('10.0.0.8 - - [10/Oct/2026:15:10:00 +0000] "GET / HTTP/1.1" 200 500 "-" "nmap/7.92"\n')
