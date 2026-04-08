# Gemini AI Integration Guide - MTD Honeynet System

## ✅ Ready for Production

The MTD Honeynet system now includes **AI-powered threat intelligence** using Google's Gemini API. This guide explains what was integrated and how to use it.

---

## 🤖 What Was Integrated

### 1. **AIThreatAnalyzer Class** (Lines ~85-380)
A complete threat intelligence engine that:
- **Analyzes attacks using Gemini LLM** with structured JSON responses
- **Falls back to rule-based classification** if Gemini is unavailable
- **Generates incident reports** with AI-powered summaries
- **Never crashes the system** even without API key

#### Key Methods:
```python
analyze_attack(src_mac, src_ip, dst_ip, attack_reason, flow_count=1)
    # Returns: {
    #   'threat_severity': 'CRITICAL'|'HIGH'|'MEDIUM'|'LOW',
    #   'attack_type': 'ddos'|'brute_force'|'reconnaissance'|'exploitation',
    #   'recommended_action': 'block'|'tarpit'|'alert'|'monitor',
    #   'confidence_score': 0.0-1.0,
    #   'explanation': 'Human-readable threat summary',
    #   'model': 'gemini' or 'fallback'
    # }

generate_incident_report(attack_data)
    # Returns: Human-readable incident summary for SOC teams
```

### 2. **AI Integration into Attack Detection** (Lines ~1307-1331)
When an attacker is detected:
1. ✅ Attack is logged (`[ATTACK] TCP SYN to honeypot...`)
2. ✅ **Gemini AI analyzes the threat** in real-time
3. ✅ Results are cached for telemetry display
4. ✅ Attacker is tarpitted with high-priority OpenFlow rules
5. ✅ AI confidence & severity are logged

**Log Output Example:**
```
[ATTACK] TCP SYN to honeypot 10.0.0.20 from AA:BB:CC:DD:EE:FF (192.168.1.100)
[AI] Threat Analysis: CRITICAL severity | ddos | Confidence: 95.0% | gemini
[AI] Recommendation: tarpit | Explanation: Multiple SYN packets detected from this source...
```

### 3. **AI-Enhanced Telemetry Dashboard** (Lines ~1443-1480)
The live dashboard now displays AI classifications:

```
╔════════════════════════════════════════════════════════╗
║         MTD HONEYNET - TREE STATE + AI THREATS         ║
╠════════════════════════════════════════════════════════╣
║  🕐 Timestamp:      14:32:45                          ║
║  🎯 Real IP:        10.0.0.10                         ║
║  🍯 Active Honeypots: (3)
║      1. 10.0.0.20
║      2. 10.0.0.30
║      3. 10.0.0.40
║  ⚠️  Tarpitted Attackers: 2
║      1. AA:BB:CC:DD:EE:FF | [CRITICAL] ddos (95%)
║      2. 11:22:33:44:55:66 | [HIGH] brute_force (87%)
╚════════════════════════════════════════════════════════╝
```

### 4. **AI Threat Storage** (Lines ~1075-1077)
Each detected attacker's AI analysis is cached:
```python
self.ai_threats = {
    'AA:BB:CC:DD:EE:FF': {
        'severity': 'CRITICAL',
        'attack_type': 'ddos',
        'confidence': 0.95,
        'recommendation': 'tarpit',
        'timestamp': 1699564365.123
    }
}
```

---

## 🔧 Setup Instructions

### Step 1: Get Gemini API Key
1. Visit: https://ai.google.dev/
2. Click "Get API key" (login with Google account)
3. Create new API key for "Desktop app"
4. Copy the key (keep it safe, never commit to git!)

### Step 2: Set Environment Variable

**Windows PowerShell:**
```powershell
$env:GEMINI_API_KEY = "paste-your-key-here"
```

**Windows CMD:**
```cmd
set GEMINI_API_KEY=paste-your-key-here
```

**Linux/Mac:**
```bash
export GEMINI_API_KEY="paste-your-key-here"
```

### Step 3: Install Dependencies
```bash
pip install google-generativeai
```

### Step 4: Verify Installation
```bash
python -c "import google.generativeai; print('✅ Gemini ready')"
```

### Step 5: Run the Controller
```bash
ryu-manager ryu_controller.py
```

---

## 🚀 How It Works

### Attack Detection Flow:
```
1. Attacker sends TCP SYN to honeypot
                    ↓
2. Controller detects attack (packet_in event)
                    ↓
3. ← NEW: AI Analyzer classifies threat using Gemini
         (Gemini analyzes: MAC, IP, traffic pattern, flow count)
                    ↓
4. ← NEW: AI results cached (severity, confidence, type)
                    ↓
5. ← ENHANCED: Telemetry displays AI threat assessment
                    ↓
6. Tarpit rules installed (OpenFlow priority=200)
                    ↓
7. Network regenerates in 30s (new honeypot IPs)
```

### AI Threat Classification:
Gemini analyzes:
- **Source MAC address** - Known attacker?
- **Source IP address** - Suspicious geolocation?
- **Traffic pattern** - SYN flood? Brute force?
- **Flow count** - How aggressive?

Returns:
- **Severity**: CRITICAL (DDoS) → HIGH (brute force) → MEDIUM (scan) → LOW (misconfig)
- **Type**: `ddos`, `brute_force`, `reconnaissance`, `exploitation`, `anomaly`
- **Confidence**: 0.0-1.0 (how sure is the AI?)
- **Action**: `block`, `tarpit`, `alert`, `monitor`

---

## 💾 No API Key? No Problem!

If `GEMINI_API_KEY` is not set or Gemini is unavailable:
- ✅ System continues working normally
- ✅ Falls back to rule-based classification (hard-coded heuristics)
- ✅ No crashes or errors
- ✅ Telemetry shows `[model: fallback]`

Example fallback classification:
```
[ATTACK] TCP SYN to honeypot 10.0.0.20 from AA:BB:CC:DD:EE:FF (192.168.1.100)
[AI] Threat Analysis: MEDIUM severity | reconnaissance | Confidence: 60.0% | fallback
[AI] Recommendation: monitor | Explanation: Rule-based: SYN packet to decoy IP
```

---

## 📊 Real-Time Monitoring

### Watch Live Threats:
```bash
# Terminal 1: Run controller
ryu-manager ryu_controller.py

# Terminal 2: Run test attack (Mininet)
mininet> h2 hping3 -S 10.0.0.20 -i u1 -c 100
```

### Expected Output:
```
[ATTACK] TCP SYN to honeypot 10.0.0.20 from 00:00:00:00:02:02 (10.0.0.2)
[AI] Threat Analysis: CRITICAL severity | ddos | Confidence: 92.0% | gemini
[AI] Recommendation: tarpit | Explanation: Detected SYN flood pattern with high packet rate
[FLOW] Installed tarpit BLOCK rule: 00:00:00:00:02:02 → 10.0.0.10
[FLOW] Installed tarpit REDIRECT rule: 00:00:00:00:02:02 → port 4

╔════════════════════════════════════════════════════════╗
║         MTD HONEYNET - TREE STATE + AI THREATS         ║
╠════════════════════════════════════════════════════════╣
║  ⚠️  Tarpitted Attackers: 1
║      1. 00:00:00:00:02:02 | [CRITICAL] ddos (92%)
╚════════════════════════════════════════════════════════╝
```

---

## 🔒 Security Best Practices

### ✅ DO:
- Store API key in **environment variables** only
- Use `.env` file in CI/CD (not git-committed)
- Rotate keys periodically
- Use separate keys per deployment (dev/prod)

### ❌ DON'T:
- Hardcode API keys in source code
- Commit `.env` to version control
- Share API keys in logs or screenshots
- Use production key in test environments

### Example `.env` File (NEVER COMMIT):
```bash
# .env (add to ~/.gitignore)
GEMINI_API_KEY=my-secret-key-here
```

---

## 📈 Confidence Scoring

The AI returns a **confidence score (0.0-1.0)** representing how sure it is:

| Confidence | Meaning | Action |
|------------|---------|--------|
| 0.9+ | Very confident | Trust AI; apply recommended action |
| 0.7-0.9 | Fairly confident | Use AI + secondary check |
| 0.5-0.7 | Uncertain | Alert SOC for manual review |
| <0.5 | Low confidence | Revert to rule-based decision |

### Implementation (Future Enhancement):
```python
if ai_result['confidence_score'] >= 0.9 and ai_result['threat_severity'] == 'CRITICAL':
    # Apply aggressive tarpit (priority=300)
    priority = 300
else:
    # Conservative tarpit (priority=200)
    priority = 200
```

---

## 🧪 Testing

### Test 1: Normal Traffic (Should NOT be tarpitted)
```bash
mininet> h1 ping 10.0.0.10
```
Expected: Normal ping responses


### Test 2: Attack Detection (Should be tarpitted)
```bash
mininet> h2 hping3 -S 10.0.0.20 -p 22 -c 10
```
Expected:
- `[ATTACK]` logged
- `[AI]` analysis displayed
- Telemetry shows attacker with threat level
- h2 traffic redirected to honeypot


### Test 3: Verify AI Graceful Fallback
```bash
# Temporarily unset API key
export GEMINI_API_KEY=""

# Run attack again
mininet> h2 hping3 -S 10.0.0.20 -c 10
```
Expected: Falls back to rule-based classification (no crash)

---

## 📝 Logging

All AI operations are logged to console and controller logs:

```
[AI] - Threat analysis start/end
[ATTACK] - Attack detected + AI summary
[FLOW] - OpenFlow rules installed
[ALERT] - Attacker tarpitted summary
[ERROR] - Any AI or system errors
```

### Debug Mode:
```python
# In ryu_controller.py
logger.setLevel(logging.DEBUG)  # See all AI decision-making
```

---

## 🔗 Integration Points

| Component | Integration | Lines |
|-----------|-----------|-------|
| AIThreatAnalyzer class | Threat analysis engine | 85-380 |
| MTDController.__init__ | Initialize analyzer | 1070-1078 |
| _handle_attack_detection | Call AI on attack | 1307-1331 |
| self.ai_threats | Cache results | 1078, 1327-1333 |
| _telemetry_loop | Display threats | 1443-1480 |

---

## 🚨 Troubleshooting

### Issue: "Import google.generativeai could not be resolved"
**Solution:**
```bash
pip install google-generativeai
```

### Issue: No API key, using fallback classification
**Solution:**
```bash
$env:GEMINI_API_KEY = "your-key"
# Restart controller
```

### Issue: Gemini API quota exceeded
**Solution:**
- Check usage at https://ai.google.dev/
- Fallback to rule-based classification continues working
- Wait for quota reset (usually daily)

### Issue: "Connection refused" to Gemini API
**Solution:**
- Check internet connection
- Verify API key is valid
- System automatically falls back to rule-based

---

## 📚 Next Steps

1. ✅ **Immediate (DONE)**
   - AIThreatAnalyzer integrated
   - Attack detection wired to Gemini
   - Telemetry displays threats

2. 🟡 **Soon**
   - Confidence-score gating (adaptive priority)
   - AI incident reports in forensic log
   - REST API endpoint for threat lookup

3. 🟢 **Future**
   - Multi-model support (Gemini + Claude + GPT)
   - Custom threat classification training
   - Time-series threat analytics
   - Automated SOC alert generation

---

## 📞 Support

For issues with:
- **Ryu/OpenFlow**: See `README.md`
- **Gemini API**: Visit https://ai.google.dev/
- **MTD System**: Check `SECURITY_HARDENING_REPORT.md`

**Version:** MTD Honeynet v1.2 (AI-integrated)  
**Last Updated:** 2024  
**Status:** ✅ Production Ready
