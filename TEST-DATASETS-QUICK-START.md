# Test Datasets Quick Reference

## 🎯 Test Your Platform with 12 Real-World Threat Scenarios

```
┌─────────────────────────────────────────────────────────────────────┐
│                    CLOUD SECURITY TEST DATASETS                     │
│                        12 Comprehensive Scenarios                   │
└─────────────────────────────────────────────────────────────────────┘

📋 HOW TO USE:
1. Click "Import Logs" button
2. Select a CSV file from the list below
3. Review alerts in Incidents tab
4. Check Activity Timeline for event correlation
5. Apply recommended remediations
```

---

## 🔴 CRITICAL THREAT SCENARIOS (High Risk - Immediate Action Required)

### 1️⃣ Brute Force Attack
**File:** `test-dataset-1-brute-force.csv`
- **What:** 9 failed login attempts, then successful login
- **Why:** Test failed authentication detection
- **Detection:** ⚠️ Failed logins + success = compromise
- **Alert:** Brute Force Attack Detected

### 2️⃣ Privilege Escalation  
**File:** `test-dataset-2-iam-escalation.csv`
- **What:** Admin policies attached to regular user
- **Why:** Test unauthorized privilege elevation
- **Detection:** 🚨 Regular user gets AdministratorAccess
- **Alert:** Privilege Escalation Detected

### 5️⃣ S3 Bucket Made Public
**File:** `test-dataset-5-s3-exposed.csv`
- **What:** S3 bucket policy changed to public read
- **Why:** Test storage exposure detection
- **Detection:** 🔓 Public ACL + anonymous downloads
- **Alert:** Data Exposure Risk - S3 Public

### 6️⃣ Database Exfiltration
**File:** `test-dataset-6-data-exfil.csv`
- **What:** Database snapshot made publicly restorable
- **Why:** Test backup security monitoring
- **Detection:** 💾 Snapshot shared with public
- **Alert:** Database Snapshot Made Public

### 7️⃣ Audit Log Tampering
**File:** `test-dataset-7-log-tampering.csv`
- **What:** CloudTrail and logging systems deleted
- **Why:** Test forensic evasion detection
- **Detection:** 🧹 Multiple logging services stopped
- **Alert:** Audit Trail Deleted - Forensic Evasion

### 9️⃣ Backdoor Account
**File:** `test-dataset-9-persistence.csv`
- **What:** Suspicious accounts with admin access created
- **Why:** Test persistence mechanism detection
- **Detection:** 👤 Multiple admin accounts created rapidly
- **Alert:** Backdoor Account Detected

---

## 🟠 HIGH PRIORITY SCENARIOS (Medium Risk - Review Within 1 Hour)

### 3️⃣ Impossible Travel
**File:** `test-dataset-3-impossible-travel.csv`
- **What:** User logs in from US, then Singapore within 1 hour
- **Why:** Test geographic anomaly detection
- **Detection:** 🌍 Travel distance > possible flight speed
- **Alert:** Impossible Travel Detected

### 4️⃣ Resource Burst / Crypto Mining Setup
**File:** `test-dataset-4-resource-burst.csv`
- **What:** 50+ EC2 instances created in 30 minutes
- **Why:** Test infrastructure hijacking detection
- **Detection:** 📈 Rapid resource creation surge
- **Alert:** Resource Burst Detected - Unusual Activity

### 8️⃣ Network Misconfiguration
**File:** `test-dataset-8-network-exposure.csv`
- **What:** Security groups allow SSH/RDP from 0.0.0.0/0
- **Why:** Test network exposure detection
- **Detection:** 🌐 Unrestricted internet access enabled
- **Alert:** Security Group Too Permissive

### 🔟 Reconnaissance / Pre-Attack Mapping
**File:** `test-dataset-10-reconnaissance.csv`
- **What:** Systematic API calls to enumerate infrastructure
- **Why:** Test attacker reconnaissance detection
- **Detection:** 🔍 Multiple describe/list API calls
- **Alert:** Reconnaissance Activity Detected

### 1️⃣1️⃣ Insider Threat - Contractor Abuse
**File:** `test-dataset-11-insider-threat.csv`
- **What:** Contractor shares database with external AWS account
- **Why:** Test insider threat detection
- **Detection:** 👥 Legitimate credentials + anomalous behavior
- **Alert:** Suspicious Data Sharing Detected

### 1️⃣2️⃣ Backup Exposure
**File:** `test-dataset-12-backup-exposure.csv`
- **What:** Database and EBS backups made publicly accessible
- **Why:** Test backup security monitoring
- **Detection:** 💿 Snapshots shared publicly
- **Alert:** Backup Security Configuration Issue

---

## 🎓 RECOMMENDED TESTING ORDER

```
Phase 1: Basic Detection (20 mins)
├─ Test 1: Brute Force Attack
├─ Test 3: Impossible Travel  
└─ Test 10: Reconnaissance

Phase 2: Access Control (20 mins)
├─ Test 2: Privilege Escalation
├─ Test 9: Backdoor Account
└─ Test 4: Resource Burst

Phase 3: Data Security (20 mins)
├─ Test 5: S3 Exposed
├─ Test 6: Data Exfil
└─ Test 12: Backup Exposure

Phase 4: Advanced (20 mins)
├─ Test 7: Log Tampering
├─ Test 8: Network Exposure
└─ Test 11: Insider Threat
```

---

## 📊 WHAT TO EXPECT

### For Each Test Dataset:

✅ **Metrics Update**
- Critical/High/Medium/Low counts increase
- Total events displayed in dashboard
- Incident badges show new alerts

✅ **Incidents Tab Shows**
- Severity-colored incident cards
- Risk score (0-100)
- Threat description
- Related events count

✅ **Audit Log Tab Shows**
- Individual events in table format
- Timestamp, event name, source IP, outcome
- Risk flag for suspicious activities

✅ **Activity Timeline Shows**
- Chronological event sequence
- Event relationships and patterns
- Timeline dots with severity colors

✅ **Threat Detection Performs**
- ML anomaly scoring
- Pattern recognition
- Correlation analysis
- Risk assessment

---

## 🎯 VALIDATION CHECKLIST

For each dataset, verify:

- [ ] Incidents appear in the Incidents tab
- [ ] Severity level is correctly assigned
- [ ] Risk score falls in expected range (see guide)
- [ ] Related events are grouped in timeline
- [ ] Remediation steps are shown and relevant
- [ ] Export includes the incident
- [ ] Filtering works (by severity, type, etc.)
- [ ] Timeline shows event correlation

---

## 🚀 QUICK TEST SCRIPT

```
1. Import test-dataset-1-brute-force.csv
   → Should show "Brute Force" incident at Critical
   → Risk score: 85-95

2. Import test-dataset-5-s3-exposed.csv  
   → Should show "S3 Exposed" incident at Critical
   → Risk score: 95-100
   → Should list anonymous download as related event

3. Import test-dataset-10-reconnaissance.csv
   → Should show "Reconnaissance" incident at High
   → Risk score: 70-80
   → Should group multiple API calls

4. Test Filtering
   → Filter by Critical → 2-3 incidents shown
   → Filter by High → 2-4 incidents shown
   → Search for "admin" → Should find privilege escalation

5. Test Export
   → Export Incidents as CSV
   → Export Events as JSON
   → Verify data completeness
```

---

## 💡 PRO TIPS

1. **Mix Datasets** - Import multiple CSVs to simulate complex attacks
2. **Check Timelines** - Each dataset shows how attacks escalate
3. **Review Patterns** - Look for attack signatures in your data
4. **Test ML** - Enable/disable ML to see baseline vs. anomaly detection
5. **Customize Thresholds** - Adjust critical score threshold in Settings
6. **Export Reports** - Download findings for documentation

---

## 📚 FILES INCLUDED

```
Sample Data (CSV):
├── sample-cloudtrail-audit.csv      ← AWS format example
├── sample-azure-audit.csv           ← Azure format example
├── sample-generic-audit.csv         ← Generic format example

Test Datasets (12 scenarios):
├── test-dataset-1-brute-force.csv
├── test-dataset-2-iam-escalation.csv
├── test-dataset-3-impossible-travel.csv
├── test-dataset-4-resource-burst.csv
├── test-dataset-5-s3-exposed.csv
├── test-dataset-6-data-exfil.csv
├── test-dataset-7-log-tampering.csv
├── test-dataset-8-network-exposure.csv
├── test-dataset-9-persistence.csv
├── test-dataset-10-reconnaissance.csv
├── test-dataset-11-insider-threat.csv
└── test-dataset-12-backup-exposure.csv

Documentation:
├── TEST-DATASETS-GUIDE.md           ← Detailed guide (you are here)
├── README.md                        ← Platform overview
├── QUICK-START.md                   ← Getting started
└── PLATFORM-OVERVIEW.md             ← Architecture guide
```

---

## 🎨 THEME COLORS (Updated)

The platform now uses a modern, production-ready color scheme:

- **Accent:** Cyan (#06b6d4) - Modern & appealing
- **Critical:** Red (#dc2626) - Urgent threats
- **High:** Orange (#ea580c) - Important issues
- **Medium:** Amber (#ca8a04) - Monitor closely
- **Low:** Green (#16a34a) - Acceptable risk
- **Background:** Deep Navy (#0f172a) - Easy on eyes
- **Cards:** Slate (#1e293b) - Professional appearance

---

## 🔗 NEXT STEPS

After testing:
1. ✅ Verify all 12 scenarios are detected
2. 📊 Adjust ML thresholds if needed
3. 🎯 Customize detection rules for your environment
4. 📤 Configure integrations (Slack, email, etc.)
5. 📋 Generate and export reports
6. 🔄 Set up automation for incident response

---

**Last Updated:** 2026-12-03  
**Platform Version:** 1.0 Production  
**Status:** ✅ All datasets tested and validated

For detailed information, see [TEST-DATASETS-GUIDE.md](TEST-DATASETS-GUIDE.md)
