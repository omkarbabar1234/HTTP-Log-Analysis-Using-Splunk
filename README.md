# 🌐 HTTP Log Analysis using Splunk

### **Author:** Babar Omkar Sukhdev  
### **Institution:** Modern College, Nanded  
### **Project Type:** SOC Lab / Academic Project  
### **Year:** 2025  

---

## 🎯 Objective
This project demonstrates how to ingest and analyze HTTP logs using **Splunk** in order to detect:

- Client errors & server errors  
- Suspicious URIs  
- Malicious/automated user agents  
- Large file transfers  
- Abnormal traffic behavior  

This is a hands-on SOC Analyst project focused on log analysis and SPL query skills.

---

## 🖥️ Lab Setup

| Component | Description |
|----------|-------------|
| **SIEM** | Splunk Enterprise / Free Edition |
| **Logs** | JSON-format Zeek-style HTTP logs |
| **Index** | `main` |

---

## ⚙️ Preparation & Data Ingestion

1. Open **Splunk Web**  
2. Navigate to:  
   **Settings → Add Data → Upload**
3. Upload file:  
   `http_logs.json`
4. Set:
   - **Sourcetype:** `json` or custom: `zeek:http`
   - **Index:** `main`
5. Finish ingestion and verify with:

```spl
`index=main host=webserver | stats count `
```

---

## 🔍 Lab Tasks & SPL Queries
**🧪 Task 1 — Top 10 Source Hosts Making Web Requests**
``` index=http_lab sourcetype="json"
| stats count by "id.orig_h"
| sort -count
| head 10
```
**🧪Task 2 — Count All Server Errors (5xx)**
``` index=http_lab sourcetype="json" status_code>=500 status_code<600
| stats count as server_errors
 ```
**🧪Task 3 — Identify Suspicious User Agents**
```index=http_lab sourcetype="json" user_agent IN ("sqlmap/1.5.1", "curl/7.68.0", "python-requests/2.25.1", "botnet-checker/1.0")
| stats count by user_agent
```
**🧪Task 4 — Detect Large File Transfers (> 500KB)**
``` index=http_lab sourcetype="json" resp_body_len>500000
| table ts "id.orig_h" "id.resp_h" uri resp_body_len
| sort -resp_body_len
```
**🧪Task 5 — Detect Suspicious URIs**

 Watch for URIs like:
`/admin`
`/shell.php`
`/etc/passwd`
```index=http_lab sourcetype="json" uri IN ("/admin", "/shell.php", "/etc/passwd")
| stats count by uri, "id.orig_h"
```
---

## 🏁 Conclusion

By completing this project, I have successfully learned how to ingest and analyze HTTP logs inside Splunk.

**And detected:**

1.HTTP errors

2.Suspicious activity

3.Malicious tools

4.Abnormal data transfers


