═══════════════════════════════════════════════════════════════════════════════
🐛 DEBUG REPORT: ryu_controller.py - ISSUES FOUND & FIXES
═══════════════════════════════════════════════════════════════════════════════

Syntax Check: ✅ No Python syntax errors detected

═══════════════════════════════════════════════════════════════════════════════
BUGS FOUND: 7 CRITICAL/HIGH SEVERITY ISSUES
═══════════════════════════════════════════════════════════════════════════════

┌─────────────────────────────────────────────────────────────────────────────┐
│ BUG #1: HARDCODED BAD PATH in Subprocess (Line 928) - CRITICAL             │
├─────────────────────────────────────────────────────────────────────────────┤
│ Location: _regenerate_tree() method                                         │
│ Severity: CRITICAL (breaks honeypot spawning)                               │
│                                                                              │
│ Problem Code:                                                               │
│   subprocess.Popen(                                                         │
│       ['bash', './spawner.sh', new_fake, str(random.randint(7, 10))],     │
│       cwd='/path/to/project',  ← HARDCODED PLACEHOLDER PATH              │
│       stdout=subprocess.DEVNULL,                                            │
│       stderr=subprocess.DEVNULL                                             │
│   )                                                                         │
│                                                                              │
│ Issue:                                                                      │
│   • cwd='/path/to/project' is a placeholder, won't exist                   │
│   • Subprocess will fail silently (exception caught, logged as warning)    │
│   • New honeypots won't spawn, breaking MTD regeneration                   │
│   • No actual honeypot containers created during attacks                    │
│                                                                              │
│ Fix:                                                                        │
│   Use dynamic path resolution instead of hardcoded placeholder:             │
│                                                                              │
│   import os                                                                 │
│   project_dir = os.path.dirname(os.path.abspath(__file__))                │
│   subprocess.Popen(                                                         │
│       ['bash', './spawner.sh', new_fake, str(random.randint(7, 10))],     │
│       cwd=project_dir,  # ← Dynamic path instead of hardcoded             │
│       stdout=subprocess.DEVNULL,                                            │
│       stderr=subprocess.DEVNULL                                             │
│   )                                                                         │
└─────────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────────┐
│ BUG #2: INCONSISTENT IP ADDRESSES (Line 515-525) - HIGH                    │
├─────────────────────────────────────────────────────────────────────────────┤
│ Location: SecurityValidator.VALID_IPS constant                              │
│ Severity: HIGH (validation byppass, security issue)                         │
│                                                                              │
│ Problem Code:                                                               │
│   VALID_IPS = {                                                             │
│       "10.0.0.1",     # Gateway                                             │
│       "10.0.0.10",    # Real server                                         │
│       "10.0.0.20",    # Attacker                                            │
│       "10.0.0.201",   ← WRONG! Should be 10.0.0.20, 10.0.0.30, 10.0.0.40  │
│       "10.0.0.202",   ← WRONG! Not used in actual topology                │
│       "10.0.0.203",   ← WRONG! Not used in actual topology                │
│   }                                                                         │
│                                                                              │
│   But code uses honeypots at:                                               │
│   • self._fake_ips = {'10.0.0.20', '10.0.0.30', '10.0.0.40'}              │
│                                                                              │
│ Issue:                                                                      │
│   • VALID_IPS doesn't match actual IPs used in network                     │
│   • IP validation will reject legitimate honeypot traffic                  │
│   • Packets from 10.0.0.20/.30/.40 will be treated as invalid             │
│   • Malformed IP validation will kick in                                    │
│                                                                              │
│   Root Cause: SecurityValidator.VALID_IPS was never updated to match       │
│               the actual topology defined in _host_ip_to_mac               │
│                                                                              │
│ Fix:                                                                        │
│   # Option A: Update VALID_IPS to match actual topology                    │
│   VALID_IPS = {                                                             │
│       "10.0.0.1",     # Gateway                                             │
│       "10.0.0.2",     # Attacker client                                     │
│       "10.0.0.10",    # Real server                                         │
│       "10.0.0.20",    # Honeypot 1                                          │
│       "10.0.0.30",    # Honeypot 2                                          │
│       "10.0.0.40",    # Honeypot 3                                          │
│   }                                                                         │
│                                                                              │
│   # Option B: Make VALID_IPS dynamic (better approach)                     │
│   @staticmethod                                                             │
│   def get_valid_ips(state_tracker):                                        │
│       return {'10.0.0.1', '10.0.0.2'} | state_tracker.get_fake_ips()      │
└─────────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────────┐
│ BUG #3: MISSING PORT MAPPINGS (Lines 1254, 1276) - MEDIUM                  │
├─────────────────────────────────────────────────────────────────────────────┤
│ Location: _handle_arp_packet() method                                       │
│ Severity: MEDIUM (default fallback works but suboptimal)                    │
│                                                                              │
│ Problem Code:                                                               │
│   target_port = self.ip_to_port.get(dst_ip, 3)  # Line 1254              │
│       # Default to port 3 (h3) if not found                                │
│                                                                              │
│   target_port = self.ip_to_port.get(dst_ip)     # Line 1276              │
│       # Returns None if not found, will later cause issues                │
│                                                                              │
│ Issue:                                                                      │
│   • Port mappings (self.ip_to_port) aren't pre-populated                   │
│   • They're only learned when traffic arrives via packet_in               │
│   • For newly spawned honeypots, port mapping won't exist yet              │
│   • ARP requests for those IPs won't get valid port numbers               │
│   • System relies on hardcoded port 3 (h3) as fallback                    │
│   • If topology changes, hardcoded port numbers become wrong               │
│                                                                              │
│ Impact:                                                                     │
│   ✗ ARP replies for new honeypots fail to route correctly                 │
│   ✗ Traffic redirection breaks until first packet is seen                 │
│   ✗ Not robust to topology changes                                         │
│                                                                              │
│ Fix:                                                                        │
│   Add explicit port mapping initialization at startup:                     │
│                                                                              │
│   def __init__(self, *args, **kwargs):                                     │
│       ...                                                                   │
│       # Pre-populate port mappings from topology                           │
│       self.ip_to_port = {                                                  │
│           '10.0.0.1':  1,   # h1: Legit client                            │
│           '10.0.0.2':  2,   # h2: Attacker                                │
│           '10.0.0.10': 3,   # h3: Real server                             │
│           '10.0.0.20': 4,   # h4: Honeypot 1                              │
│           '10.0.0.30': 5,   # h5: Honeypot 2                              │
│           '10.0.0.40': 6,   # h6: Honeypot 3                              │
│       }                                                                     │
│       self.port_to_ip = {v: k for k, v in self.ip_to_port.items()}        │
└─────────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────────┐
│ BUG #4: RACE CONDITION - Port Mapping Not Thread-Safe (Line 1166-1174)    │
├─────────────────────────────────────────────────────────────────────────────┤
│ Location: packet_in_handler() - port mapping updates                        │
│ Severity: MEDIUM (race condition in async event handler)                    │
│                                                                              │
│ Problem Code:                                                               │
│   # Store port mapping for future IP→port lookups                          │
│   if src_ip not in self.ip_to_port:                                        │
│       self.ip_to_port[src_ip] = in_port  ← NO LOCK!                       │
│       self.port_to_ip[in_port] = src_ip  ← NO LOCK!                       │
│       logger.debug(f'[MAP] Learned {src_ip} on port {in_port}')            │
│                                                                              │
│ Issue:                                                                      │
│   • packet_in_handler runs in async Ryu event loop                         │
│   • Multiple packets can arrive simultaneously                             │
│   • Two threads could both update ip_to_port/port_to_ip at same time      │
│   • Port mappings could be corrupted or duplicate mappings created         │
│   • Later lookups return wrong port numbers                                │
│                                                                              │
│ Fix:                                                                        │
│   Use a lock for port mapping updates:                                     │
│                                                                              │
│   def __init__(self, *args, **kwargs):                                     │
│       ...                                                                   │
│       self.port_lock = threading.Lock()  ← Add lock                        │
│                                                                              │
│   def packet_in_handler(self, ev):                                         │
│       ...                                                                   │
│       if new source IP:                                                    │
│           with self.port_lock:  ← LOCK!                                   │
│               self.ip_to_port[src_ip] = in_port                           │
│               self.port_to_ip[in_port] = src_ip                           │
│               logger.debug(f'[MAP] Learned {src_ip} on port {in_port}')    │
└─────────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────────┐
│ BUG #5: MISSING 'any' TYPE HINT (Line 519) - MINOR                         │
├─────────────────────────────────────────────────────────────────────────────┤
│ Location: StateTracker.__init__()                                            │
│ Severity: MINOR (type hint error in annotation)                             │
│                                                                              │
│ Problem Code:                                                               │
│   self._tarpitted_macs: Dict[str, Dict[str, any]] = {}                    │
│                                                      ↑  lowercase 'any'     │
│                                                                              │
│ Issue:                                                                      │
│   • Type hint uses lowercase 'any' instead of 'Any'                        │
│   • Should be 'Any' from typing module (capital A)                         │
│   • Python runtime doesn't care, but type checkers (mypy) will complain    │
│   • IDEs will show type checking errors                                    │
│                                                                              │
│ Fix:                                                                        │
│   from typing import Dict, Set, Optional, Tuple, Any  ← Add Any            │
│   ...                                                                       │
│   self._tarpitted_macs: Dict[str, Dict[str, Any]] = {}                    │
│                                                     ↑  Capital A           │
└─────────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────────┐
│ BUG #6: GEMINI API KEY NOT LOADED PROPERLY (Line 88-92) - MEDIUM          │
├─────────────────────────────────────────────────────────────────────────────┤
│ Location: Gemini AI initialization                                          │
│ Severity: MEDIUM (API integration fails silently)                           │
│                                                                              │
│ Problem Code:                                                               │
│   GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")  ← Line 88                 │
│   if GEMINI_AVAILABLE and GEMINI_API_KEY:                                  │
│       genai.configure(api_key=GEMINI_API_KEY)   ← Line 90                 │
│                                                                              │
│ Issue:                                                                      │
│   • genai.configure() is called at module load time                        │
│   • Will fail if google-generativeai not installed                         │
│   • But GEMINI_AVAILABLE is only set inside try/except                    │
│   • If import fails, logger doesn't exist yet (defined later at line 118) │
│   • Line 89: logger.warning() will crash because logger not defined!      │
│                                                                              │
│ Fix:                                                                        │
│   # Setup logging first                                                    │
│   import logging                                                           │
│   logger = logging.getLogger(__name__)  ← Define logger early              │
│                                                                              │
│   # Then try Gemini imports                                                │
│   try:                                                                      │
│       import google.generativeai as genai                                  │
│       GEMINI_AVAILABLE = True                                              │
│   except ImportError:                                                      │
│       GEMINI_AVAILABLE = False                                             │
│       logger.warning("[AI] Gemini not installed...")  ← Now safe!         │
│                                                                              │
│   GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")                             │
│   if GEMINI_AVAILABLE and GEMINI_API_KEY:                                  │
│       try:                                                                  │
│           genai.configure(api_key=GEMINI_API_KEY)                          │
│       except Exception as e:                                               │
│           logger.error(f"Failed to configure Gemini: {e}")                 │
│           GEMINI_AVAILABLE = False                                         │
└─────────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────────┐
│ BUG #7: TELEMETRY OUTPUT - Non-ASCII Characters (Line 1488-1504) - MINOR   │
├─────────────────────────────────────────────────────────────────────────────┤
│ Location: _telemetry_loop() method                                          │
│ Severity: MINOR (cosmetic/UX issue, breaks in non-UTF-8 terminals)         │
│                                                                              │
│ Problem Code:                                                               │
│   print('╔════════════════════════════════════════════════════════╗')      │
│   print('║         MTD HONEYNET - TREE STATE + AI THREATS         ║')      │
│   print('╠════════════════════════════════════════════════════════╣')      │
│   ...                                                                       │
│   print(f'║  🕐 Timestamp:      {timestamp}...                   ║')      │
│   print(f'║  🎯 Real IP:        {real_ip}...                  ║')      │
│   print(f'║  🍯 Active Honeypots: ({len(fake_ips)})')                    │
│   print(f'║  ⚠️  Tarpitted Attackers: {len(tarpitted_macs)}')               │
│                                                                              │
│ Issue:                                                                      │
│   • Uses Unicode box drawing characters (╔, ═, ║, etc)                    │
│   • Uses emoji (🕐, 🎯, 🍯, ⚠️)                                             │
│   • Will not display correctly in terminals without UTF-8 support         │
│   • Windows PowerShell may not render correctly                            │
│   • Mininet console might break or show garbled characters                 │
│   • Non-UTF-8 terminals will show replaced characters or corruption        │
│                                                                              │
│ Fix:                                                                        │
│   Use ASCII-only output for maximum compatibility:                         │
│                                                                              │
│   print()                                                                   │
│   print('=' * 60)                                                          │
│   print('  MTD HONEYNET - TREE STATE + AI THREATS')                        │
│   print('=' * 60)                                                          │
│   print(f'  [TIME {timestamp}]  Real IP: {real_ip}')                      │
│   print(f'  Honeypots ({len(fake_ips)}):')                                │
│   for idx, fake_ip in enumerate(fake_ips, 1):                             │
│       print(f'    {idx}. {fake_ip}')                                       │
│   print(f'  Tarpitted Attackers ({len(tarpitted_macs)}):')                │
│   for idx, mac in enumerate(sorted(tarpitted_macs), 1):                    │
│       ai_data = self.ai_threats.get(mac, {})                              │
│       severity = ai_data.get('severity', 'UNKNOWN')                       │
│       confidence = ai_data.get('confidence', 0.0)                         │
│       print(f'    {idx}. {mac} [{severity}] {confidence:.0%}')            │
│   print('=' * 60)                                                          │
└─────────────────────────────────────────────────────────────────────────────┘

═══════════════════════════════════════════════════════════════════════════════
BUG PRIORITY & IMPACT MATRIX
═══════════════════════════════════════════════════════════════════════════════

Priority  │ Bug # │ Description                    │ Impact 
──────────┼───────┼────────────────────────────────┼──────────────────────────
CRITICAL  │ #1    │ Hardcoded /path/to/project    │ Honeypot spawning breaks
HIGH      │ #2    │ Inconsistent VALID_IPS        │ IP validation fails
MEDIUM    │ #3    │ Missing port mappings          │ Port routing fails
MEDIUM    │ #4    │ Race condition on port_map    │ Async corruption
MEDIUM    │ #6    │ Gemini API initialization      │ AI feature crashes
MINOR     │ #5    │ Type hint 'any' vs 'Any'      │ Type checking fails
MINOR     │ #7    │ Unicode in telemetry output   │ Display corruption

═══════════════════════════════════════════════════════════════════════════════
RECOMMENDATIONS
═══════════════════════════════════════════════════════════════════════════════

Immediate (Fix Today):
  1. Fix BUG #1 - hardcoded path (breaks core functionality)
  2. Fix BUG #2 - VALID_IPS mismatch (breaks validation)

Short-term (This Week):
  3. Fix BUG #4 - add thread lock for port mappings
  4. Fix BUG #3 - pre-populate port mappings
  5. Fix BUG #6 - reorder Gemini initialization

Long-term:
  6. Fix BUG #5 - update type hints
  7. Fix BUG #7 - ASCII-only telemetry output

═══════════════════════════════════════════════════════════════════════════════
Report Generated: 2026-03-31T21:35:00Z
Status: 🐛 7 BUGS IDENTIFIED - READY FOR FIXES
═══════════════════════════════════════════════════════════════════════════════
