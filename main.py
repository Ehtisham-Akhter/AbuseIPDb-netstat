import os, requests

# 1. Get active connections
connections = os.popen("netstat -ano").read()

# 2. Extract IPs
import re
ips = set(re.findall(r'\d+\.\d+\.\d+\.\d+', connections))

# 3. Check on AbuseIPDB
api_key = "" #Enter Your abuseIpdb key here
for ip in ips:
    res = requests.get(f"https://api.abuseipdb.com/api/v2/check",
                       headers={"Key":api_key, "Accept": "application/json"},
                       params={"ipAddress": ip})
    data = res.json()
    found_suspicious = False

for ip in ips:
    score = data["data"]["abuseConfidenceScore"]
    if score > 50:
        print(f"⚠️ {ip} is suspicious ({score}%)")
        found_suspicious = True

if not found_suspicious:
    print("✅ No suspicious IPs found in this scan.")
