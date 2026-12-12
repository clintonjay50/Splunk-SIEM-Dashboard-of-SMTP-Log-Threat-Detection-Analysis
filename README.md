# Splunk-SIEM-Dashboard-of-SMTP-Log-Threat-Detection-Analysis
An Interactive Splunk SIEM dashboard for security monitoring and log analysis project built to inspect SMTP traffic. It tracks total email volume, flags unencrypted transmissions, categorizes risky attachment extensions (such as .exe, .js, and .zip), identifies top senders, and maps suspicious source IP addresses by geolocation.
# 🛡️ Splunk SMTP Threat Detection & Log Analysis Dashboard

A **Splunk Enterprise** security monitoring and threat-hunting dashboard built to analyze formatted SMTP logs, detect phishing and Business Email Compromise (BEC) campaigns, audit unencrypted email transmissions, profile high-risk attachments, and map suspicious sender IP geolocations [1.2.1].

## 📋 Overview

Email remains one of the primary attack vectors for malware delivery, credential harvesting, and internal spoofing. This project ingests structured SMTP connection logs into **Splunk** and uses **Search Processing Language (SPL)** queries to power a Dark-Mode Dashboard Studio / Classic XML security view for Security Operations Center (SOC) triage [1.2.1].

### Core Capabilities
* **Executive KPI Tracking:** Real-time single-value panels measuring total traffic volume, attachment frequency, unencrypted sessions, and flagged threats [1.2.1].
* **Sender Reputation & Volume Profiling:** Identifies top envelope senders (`mailfrom`) by both raw event count and percentage share to spot anomalous bursts [1.2.1].
* **Attachment Extension Auditing:** Separates clean messages (`none`) from attached payloads and isolates high-risk executable/script extensions (`.exe`, `.js`, `.zip`) [1.2.1].
* **Phishing & Spoofing Triage Table:** Interactive log table surfacing timestamps (`ts`), session UIDs (`uid`), originating IPs (`id.orig_h`), senders (`mailfrom`), and suspicious `subject` lines [1.2.1].
* **Geographic Threat Mapping:** Uses Splunk's `iplocation` and `geostats` commands to plot suspicious originating IPs across a world cluster map [1.2.1].

## 📊 Dashboard Analysis & Key Findings

Based on the **All time** dataset of **1,000 SMTP log events** captured in the dashboard (`SMTP Log Analysis Dashboard Project Copy`), the analysis reveals the following security insights [1.2.1]:

### 1. Summary KPIs
| KPI Metric | Count | Share of Total | Security Implication |
| :--- | :---: | :---: | :--- |
| **Total Emails Analyzed** | `1,000` | `100.0%` | Baseline SMTP traffic volume inspected [1.2.1] |
| **Suspicious Emails** | `599` | `59.9%` | Flagged due to spoofed domains, spam lures, or risky traits [1.2.1] |
| **Emails with Attachment** | `289` | `28.9%` | Messages carrying file payloads requiring sandbox/AV inspection [1.2.1] |
| **Unencrypted Emails** | `175` | `17.5%` | Plaintext SMTP sessions transmitted without TLS encryption [1.2.1] |

### 2. Top Senders (`mailfrom`) Breakdown
A mix of external threat domains and internal corporate accounts generated the highest traffic volumes [1.2.1]:
* **Top External / Suspicious Senders:**
  * `unknown@spoofed-domain.com` — **103 emails** (`10.3%`) [1.2.1]
  * `attacker@malware-domain.ru` — **84 emails** (`8.4%`) [1.2.1]
  * `noreply@phishing-site.tk` — **78 emails** (`7.8%`) [1.2.1]
  * `newsletter@legit-news.com` — **77 emails** (`7.7%`) [1.2.1]
* **Top Internal / Corporate Senders:**
  * `it-dept@company.com` — **91 emails** (`9.1%`) [1.2.1]
  * `sales@company.com` — **89 emails** (`8.9%`) [1.2.1]
  * `hr@company.com` — **89 emails** (`8.9%`) [1.2.1]
  * `ceo@company.com` — **85 emails** (`8.5%`) [1.2.1]
  * `user1@company.com` — **83 emails** (`8.3%`) [1.2.1]
  * `admin@company.com` — **81 emails** (`8.1%`) [1.2.1]

### 3. Attachment Types Distribution
While **71.10%** (`711` emails) contained no attachments (`none`), the remaining **28.90%** (`289` emails) were distributed across six file types [1.2.1]:
* **High-Risk Executables & Archives (`14.20%` combined):**
  * `.zip`: **5.40%** [1.2.1]
  * `.exe`: **4.60%** [1.2.1]
  * `.js`: **4.20%** [1.2.1]
* **Business & Office Documents (`14.70%` combined):**
  * `.xlsx`: **5.20%** [1.2.1]
  * `.docx`: **4.90%** [1.2.1]
  * `.pdf`: **4.60%** [1.2.1]

### 4. Suspicious Email Events & Threat Indicators
Inspecting the **Suspicious Emails** triage table highlights active phishing and BEC lures [1.2.1]:
* **External Spam / Credential Lure:**
  * **Timestamp (`ts`):** `2025-04-24T13:23:55.000000Z` [1.2.1]
  * **Session ID (`uid`):** `SM1664798` [1.2.1]
  * **Source IP (`id.orig_h`):** `103.21.244.55` [1.2.1]
  * **Sender (`mailfrom`):** `noreply@phishing-site.tk` [1.2.1]
  * **Subject:** `[SPAM] Free Gift Cards` [1.2.1]
* **Internal Spoofing / BEC Attempt:**
  * **Timestamp (`ts`):** `2025-04-24T13:23:45.000000Z` [1.2.1]
  * **Session ID (`uid`):** `SM3332285` [1.2.1]
  * **Source IP (`id.orig_h`):** `172.16.5.8` (RFC 1918 private internal IP) [1.2.1]
  * **Sender (`mailfrom`):** `admin@company.com` [1.2.1]
  * **Subject:** `Confidential: Wire Transfer Request` [1.2.1]

### 5. Suspicious IP Geo-Location
The cluster map plots originating IP addresses (`id.orig_h`) globally, showing high concentrations across **North America, Europe, and Asia-Pacific** to assist analysts in identifying anomalous external infrastructure [1.2.1].

## Recommended SOC Mitigations

• Block High-Risk Extensions at the Gateway: Quarantine inbound .exe (4.60%) and .js (4.20%) attachments and inspect .zip (5.40%) archives in a sandbox.
• Enforce Opportunistic/Strict TLS: Investigate the 175 unencrypted SMTP sessions (17.5%) and enforce STARTTLS across mail relays.
• Enforce DMARC/SPF/DKIM & Internal Spoof Rules: Block external domains impersonating internal addresses (admin@company.com, ceo@company.com) and audit internal host 172.16.5.8 for unauthorized mail relay activity.

# Splunk SPL Queries Used

Below are representative Splunk SPL queries powering the dashboard panels:

# KPI Single Value Panels
```splunk

Total Events: index="smtp_json_log" | stats count,
Emails with Attachment: index=smtp_json_log" has_attachment="true" | stats count,
Unencrypted Emails: index="smtp_json_log" tls_version="none" | stats count,
Suspicious Emails: index="smtp_json_log" classification="Suspicious"  | stats count
Top Senders: index="smtp_json_log" | top mailfrom
Attachment Types: index="smtp_json_log" | stats count by attachment_type
Suspicious Emails: index="smtp_json_log" classification="Suspicious" | table ts, uid, id.orig_h, mailfrom, subject,
Suspicious IP Geo-Loocation index="smtp_json_log" classification="Suspicious" | iplocation id.orig_h | geostats latfield=lat longfield=lon count by Country
