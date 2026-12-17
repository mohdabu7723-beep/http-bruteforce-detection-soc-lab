# HTTP Brute-Force Attack Detection & Log Analysis (SOC Tier-1 Lab)

## Project Overview
Simulated an automated HTTP Basic Authentication brute-force attack in an isolated **Kali Linux** VirtualBox environment to practice end-to-end **SOC Tier-1 detection, packet forensics, and host log correlation**. By capturing raw network telemetry and analyzing host authentication logs, I identified **1,000 failed login attempts** followed by a **successful account compromise** from a single IP address, mapping the adversary behavior to **MITRE ATT&CK T1110.001**.

---

## Lab Architecture & Tools
* **Operating System:** Kali Linux (Oracle VirtualBox Isolated Lab)
* **Target Service:** Custom Python HTTP Basic Auth Server (`TCP/8080`) logging to `auth.log`
* **Attack Simulation:** Hydra with a 1,001-entry targeted wordlist
* **Network Capture & Forensics:** `tcpdump` & Wireshark
* **Host Log Analysis:** Linux CLI (`grep`, `awk`, `sort`, `uniq`, `tail`)

---

## Investigation & Detection Findings

### 1. Attack Simulation & Packet Capture (`Hydra` + `tcpdump`)
* Launched Hydra against the local HTTP Basic Auth endpoint (`127.0.0.1:8080`) using 4 parallel threads (`-t 4`).
* `tcpdump` captured **13,004 unique network packets** (`26,008` loopback interface events) with `0` packets dropped.
* Hydra successfully identified the valid credentials (`admin:supersecret123`) on attempt **1,001**.

![Hydra Attack and tcpdump Capture](Screenshot%202026-12-17%20092027.png)

### 2. Host-Based Log Triage (`auth.log`)
* Queried `auth.log` to quantify failed vs. successful authentication events and isolate the source IP:
  * **Total Failed Logins:** `1,000` (`grep -c "Failed password" auth.log`)
  * **Top Offending IP:** `127.0.0.1` (`1,000` failed attempts)
  * **Compromise Confirmation:** `tail -n 5 auth.log` confirmed the immediate transition from `Failed password` to `Accepted password for admin`.

![Host Log Analysis](Screenshot%202026-12-17%20092102.png)

### 3. Network Traffic Analysis (`Wireshark`)
* **Failed Authentication Burst (`HTTP 401`):** Filtering `http.response.code == 401` isolated all **1,000** unauthorized login responses (`Displayed: 1000`).
* **Initial Access / Compromise (`HTTP 200`):** Filtering `http.response.code == 200` isolated the single successful login packet (`Displayed: 1`).
* **Payload Inspection (`Follow HTTP Stream`):** Reassembling the `HTTP 200` TCP stream exposed the Base64-encoded credentials (`Authorization: Basic YWRtaW46c3VwZXJzZWNyZXQxMjM=`), the `User-Agent: Mozilla/4.0 (Hydra)` signature, and the `200 OK` response body.
* **Traffic Anomaly (`I/O Graphs`):** Wireshark's I/O Graph revealed a sustained spike of **~500 packets/second** across the 25-second attack window, distinguishing automated brute-force traffic from normal user activity.

![Wireshark HTTP 401 Filter](Screenshot%202026-12-17%20091354.png)
![Wireshark HTTP 200 Filter](Screenshot%202026-12-17%20093628.png)
![Wireshark Follow HTTP Stream](Screenshot%202026-12-17%20094329.png)
![Wireshark IO Graph](Screenshot%202026-12-17%20094841.png)

---

## MITRE ATT&CK Mapping

| Framework Element | Details |
| :--- | :--- |
| **Tactic** | Credential Access (`TA0006`) |
| **Technique** | Brute Force (`T1110`) |
| **Sub-Technique** | Password Guessing (`T1110.001`) |
| **Indicators of Compromise (IOCs)** | Source IP `127.0.0.1`, `User-Agent: Mozilla/4.0 (Hydra)`, 1,000 `HTTP 401` responses in ~25s |

---

## Defensive Recommendations & Mitigations
1. **Rate Limiting & Automated Blocking:** Deploy **Fail2Ban** or a Web Application Firewall (WAF) rule to temporarily ban source IPs after 5 failed authentication attempts within 60 seconds.
2. **Account Lockout Policy:** Enforce progressive delays or temporary account lockouts after repeated failed logins.
3. **Multi-Factor Authentication (MFA):** Require MFA on all administrative endpoints so guessed passwords alone cannot grant access.
4. **SIEM Correlation Alerting:** Configure a SIEM rule to trigger a High-Severity alert when a single IP generates `>10` `HTTP 401` responses followed by an `HTTP 200` response.
