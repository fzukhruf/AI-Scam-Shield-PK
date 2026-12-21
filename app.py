import re
import os
from datetime import datetime
from urllib.parse import quote

import pandas as pd
import streamlit as st

st.set_page_config(page_title="Scam Shield", page_icon="🛡️", layout="wide")

REPORTS_FILE = "scam_reports.csv"
CONTACTS_FILE = "trusted_contacts.csv"
ADMIN_USER = "admin"
ADMIN_PASSWORD =st.secrets["ADMIN_PASSWORD"]  # apna password yahan badal lo

# ------------------------------------------------------------------
# CSS: original look (light page, light sidebar, dark navy cards, light text)
# ------------------------------------------------------------------
st.markdown("""
<style>
.stApp { background: #F4F7FC; }
[data-testid="stSidebar"] { background: #E9EFFA; }
.stApp h1, .stApp h2, .stApp h3, .stApp h4,
.stApp label, .stApp p, .stApp li,
[data-testid="stSidebar"] * { color: #1E293B; }

/* Feature cards: dark navy + LIGHT text */
.stApp .feature-card {
    background: #1E293B;
    border-radius: 10px;
    padding: 20px 22px;
    margin-bottom: 14px;
    font-size: 18px;
    font-weight: 500;
}
.stApp .feature-card, .stApp .feature-card * { color: #F8FAFC !important; }

/* Metric cards */
[data-testid="stMetric"] {
    background: #FFFFFF; border: 1px solid #E2E8F0;
    border-radius: 12px; padding: 18px 22px;
}

/* Welcome banner */
.welcome-box {
    background: #12372A; border-radius: 10px; padding: 16px 20px;
    margin-top: 18px;
}
.stApp .welcome-box, .stApp .welcome-box * { color: #BBF7D0 !important; }

/* Alert boxes (warning/error/success/info): light background + dark readable text */
[data-testid="stAlert"] {
    background: #FEF3C7 !important; border: 1px solid #FCD34D !important;
    border-radius: 10px !important;
}
[data-testid="stAlert"]:has([data-testid="stAlertContentError"]) {
    background: #FEE2E2 !important; border-color: #FCA5A5 !important; }
[data-testid="stAlert"]:has([data-testid="stAlertContentSuccess"]) {
    background: #DCFCE7 !important; border-color: #86EFAC !important; }
[data-testid="stAlert"]:has([data-testid="stAlertContentInfo"]) {
    background: #DBEAFE !important; border-color: #93C5FD !important; }
[data-testid="stAlert"], [data-testid="stAlert"] * { color: #1E293B !important; }

/* Inputs */
.stTextInput input, .stTextArea textarea {
    background: #FFFFFF !important; color: #1E293B !important;
}

/* Buttons */
div.stButton > button, div.stFormSubmitButton > button {
    background: #1E293B; border-radius: 8px;
}
div.stButton > button *, div.stFormSubmitButton > button * { color: #FFFFFF !important; }

/* Result boxes */
.verdict { border-radius: 12px; padding: 18px 22px; margin: 12px 0; font-size: 22px; font-weight: 700; }
.v-high { background: #FEE2E2; border: 1px solid #FCA5A5; }
.v-med  { background: #FEF3C7; border: 1px solid #FCD34D; }
.v-low  { background: #DCFCE7; border: 1px solid #86EFAC; }
.stApp .v-high, .stApp .v-high * { color: #991B1B; }
.stApp .v-med,  .stApp .v-med *  { color: #92400E; }
.stApp .v-low,  .stApp .v-low *  { color: #166534; }

.gauge { height: 18px; border-radius: 9px; position: relative; margin: 8px 0 18px 0;
         background: linear-gradient(90deg, #22C55E 0%, #FACC15 45%, #EF4444 100%); }
.gauge-marker { position: absolute; top: -5px; width: 6px; height: 28px;
                background: #0F172A; border-radius: 3px; }
</style>
""", unsafe_allow_html=True)

# ------------------------------------------------------------------
# Detection engine
# ------------------------------------------------------------------
CATEGORIES = {
    "Asks for sensitive info (PIN/OTP/CNIC/card)": (30, [
        "pin", "otp", "cvv", "cnic", "password", "card number",
        "account number", "atm", "bank details", "bank account"]),
    "Urgency / threat": (20, [
        "urgent", "abhi", "turant", "foran", "immediately", "24 ghantay",
        "block", "freeze", "band ho", "giraftari", "today only", "sirf aaj",
        "warna", "expire", "suspend", "last chance"]),
    "Money demand": (20, [
        "fee", "advance", "jama", "transfer", "easypaisa", "jazzcash",
        "delivery charges", "processing fee", "security fee", "payment",
        "pehle payment", "send money", "paisay bhej"]),
    "Prize / lottery bait": (25, [
        "congratulations", "inam", "lottery", "you have won", "free gift",
        "prize", "lucky", "jeeta", "free iphone", "winner", "loan approve",
        "selected", "select ho gayi"]),
    "Fake authority": (15, [
        "fia", "nadra", "bisp", "head office", "notice", "kyc",
        "custom", "court", "police", "state bank"]),
    "Too-good-to-be-true offer": (15, [
        "90% off", "no experience", "ghar baithe", "roz rs", "daily payment",
        "limited stock", "zaroorat nahi", "work from home", "earn daily",
        "sirf mobile se", "50% off", "mega sale"]),
    "Asks to click / login / verify": (15, [
        "login", "verify", "click", "update your", "confirm your",
        "re-activate", "reactivate"]),
}
SAFE_PHRASES = ["share na karein", "never share", "do not share",
                "kisi ko na batayein", "helpline", "official website",
                "official app", "careers page"]
REAL_SIGNALS = ["deliver ho gaya", "dispatch ho gaya", "credit hue", "meeting",
                "shukriya", "interview ka schedule", "cash on delivery",
                "thank you", "aap ka order"]
# Urdu script words (speech-to-text Urdu mein text deta hai)
URDU_WORDS = {
    "Asks for sensitive info (PIN/OTP/CNIC/card)": [
        "او ٹی پی", "اوٹی پی", "پن کوڈ", "پن نمبر", "پاس ورڈ", "شناختی کارڈ",
        "کارڈ نمبر", "اے ٹی ایم", "اکاؤنٹ نمبر", "سی وی وی"],
    "Urgency / threat": [
        "فوری", "فوراً", "فورا", "ابھی", "بلاک", "بند ہو", "گرفتاری",
        "ورنہ", "منجمد", "آخری موقع"],
    "Money demand": [
        "جمع کرو", "جمع کروا", "فیس", "ایڈوانس", "ٹرانسفر", "ایزی پیسہ",
        "جاز کیش", "پیسے بھیج", "ادائیگی"],
    "Prize / lottery bait": [
        "مبارک", "انعام", "لاٹری", "جیت", "بی آئی ایس پی"],
    "Fake authority": [
        "ایف آئی اے", "نادرا", "ہیڈ آفس", "نوٹس", "عدالت", "پولیس", "کے وائی سی"],
    "Asks to click / login / verify": [
        "لنک", "کلک", "لاگ ان", "تصدیق"],
}
for _k, _v in URDU_WORDS.items():
    CATEGORIES[_k] = (CATEGORIES[_k][0], CATEGORIES[_k][1] + _v)
SAFE_PHRASES += ["شیئر نہ کریں", "کسی کو نہ بتائیں", "ہیلپ لائن"]
REAL_SIGNALS += ["میٹنگ", "شکریہ"]

SUSPICIOUS_EXT = [".xyz", ".top", ".click", ".tk", ".gq", ".ml", ".cf", ".work", ".buzz", ".loan"]
SHORTENERS = ["bit.ly", "tinyurl", "t.co", "goo.gl", "cutt.ly", "is.gd"]
TRUSTED_DOMAINS = ["google.com", "wikipedia.org", "hbl.com", "daraz.pk", "amazon.com",
                   "olx.com.pk", "linkedin.com", "rozee.pk", "indeed.com", "ubldigital.com",
                   "meezanbank.com", "jazzcash.com.pk", "easypaisa.com.pk"]


def level(score):
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def analyze_url(url):
    u = url.lower().strip()
    score, reasons = 0, []
    host = re.sub(r"^https?://", "", u).split("/")[0].replace("www.", "")

    if any(host == d or host.endswith("." + d) for d in TRUSTED_DOMAINS) and u.startswith("https://"):
        return 0, ["Known trusted domain with HTTPS"]

    for s in SHORTENERS:
        if s in u:
            score += 35
            reasons.append(f"Shortened link ({s}), asli destination chhupi hui hai")
            break
    if u.startswith("http://"):
        score += 20
        reasons.append("Not using secure HTTPS")
    for ext in SUSPICIOUS_EXT:
        if host.endswith(ext) or ext + "/" in u or u.endswith(ext):
            score += 30
            reasons.append(f"Suspicious domain extension ({ext})")
            break
    if re.search(r"https?://\d{1,3}(\.\d{1,3}){3}", u):
        score += 35
        reasons.append("Uses an IP address instead of a domain name")
    kws = ["login", "verify", "update", "secure", "account", "claim", "prize",
           "free-gift", "bank", "pin", "otp", "pay", "sale", "offer", "kyc", "bonus"]
    found = [k for k in kws if k in u]
    if found:
        score += min(len(found) * 10, 30)
        reasons.append("Suspicious keywords: " + ", ".join(found))
    for fake in ["paypa1", "g00gle", "faceb00k", "amaz0n", "faceb0ok"]:
        if fake in u:
            score += 30
            reasons.append(f"Fake spelling detected ({fake})")
    if host.count("-") >= 2:
        score += 10
        reasons.append("Too many hyphens in domain")
    if host.count(".") >= 3:
        score += 10
        reasons.append("Too many subdomains")
    return min(score, 100), reasons


def analyze_text(text):
    t = text.lower()
    score, reasons = 0, []
    for name, (weight, words) in CATEGORIES.items():
        hits = [w for w in words if re.search(r"(?<![a-z])" + re.escape(w), t)]
        if hits:
            score += weight + 5 * (len(hits) - 1)
            reasons.append(f"{name}: {', '.join(hits)}")

    for u in re.findall(r"https?://\S+", t):
        s, r = analyze_url(u.rstrip(".,"))
        if s >= 30:
            score += 25
            reasons.append(f"Suspicious link inside message: {u}")

    if re.search(r"rs\.?\s*[\d,]{3,}", t):
        score += 10
        reasons.append("Amount of money mentioned")

    if any(p in t for p in SAFE_PHRASES):
        score -= 40
        reasons.append("Safety advice / official info found (lowers risk)")
    elif any(p in t for p in REAL_SIGNALS):
        score -= 10

    return max(0, min(score, 100)), reasons


# ------------------------------------------------------------------
# Result display (score + FAKE / SUSPICIOUS / REAL verdict)
# ------------------------------------------------------------------
LABELS = {
    "message": {"High": "🚨 FAKE / SCAM MESSAGE", "Medium": "⚠️ SUSPICIOUS MESSAGE", "Low": "✅ REAL / SAFE MESSAGE"},
    "link": {"High": "🚨 FAKE / PHISHING LINK", "Medium": "⚠️ SUSPICIOUS LINK", "Low": "✅ LINK LOOKS SAFE"},
    "contact": {"High": "🚨 FAKE CONTACT", "Medium": "⚠️ SUSPICIOUS CONTACT", "Low": "✅ CONTACT LOOKS REAL"},
}
CSS_CLASS = {"High": "v-high", "Medium": "v-med", "Low": "v-low"}


def show_result(score, reasons, kind="message"):
    lv = level(score)
    st.markdown(
        f'<div class="verdict {CSS_CLASS[lv]}">{LABELS[kind][lv]}<br>'
        f'<span style="font-size:16px;font-weight:500;">Risk Score: {score}% | Risk Level: {lv}</span></div>',
        unsafe_allow_html=True)
    st.markdown(
        f'<div class="gauge"><div class="gauge-marker" style="left:calc({score}% - 3px);"></div></div>',
        unsafe_allow_html=True)
    if reasons:
        st.write("**Reasons / Warning signs:**")
        for r in reasons:
            st.write("-", r)
    elif lv == "Low":
        st.write("Koi suspicious pattern nahi mila.")
    if lv == "Low":
        st.info("Ye 100% guarantee nahi hai. Phir bhi OTP/PIN kabhi share na karein.")


# ------------------------------------------------------------------
# Sidebar
# ------------------------------------------------------------------
def note(msg, kind="warn"):
    """Hamesha saaf parhne wala message box (dark/light theme dono mein)."""
    colors = {"warn": ("#FEF3C7", "#92400E"), "error": ("#FEE2E2", "#991B1B"),
              "ok": ("#DCFCE7", "#166534"), "info": ("#DBEAFE", "#1E40AF")}
    bg, fg = colors[kind]
    st.markdown(f'<div style="background:{bg};color:{fg};padding:14px 18px;border-radius:10px;'
                f'font-weight:500;margin:8px 0;">{msg}</div>', unsafe_allow_html=True)


def transcribe_audio(uploaded, lang_code):
    """Voice file ko text mein badalta hai. Returns (text, error)."""
    try:
        import speech_recognition as sr
    except ImportError:
        return None, "SpeechRecognition install nahi hai. requirements.txt mein SpeechRecognition add karein."
    import subprocess
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        ext = uploaded.name.rsplit(".", 1)[-1].lower()
        src = os.path.join(d, "input." + ext)
        dst = os.path.join(d, "output.wav")
        with open(src, "wb") as f:
            f.write(uploaded.getvalue())
        try:
            subprocess.run(["ffmpeg", "-y", "-i", src, "-ar", "16000", "-ac", "1", dst],
                           check=True, capture_output=True, timeout=120)
        except FileNotFoundError:
            return None, "ffmpeg install nahi hai (online app ke liye packages.txt mein ffmpeg likhein)."
        except Exception:
            return None, "Audio file convert nahi ho saki. Doosri file try karein."

        recognizer = sr.Recognizer()
        try:
            with sr.AudioFile(dst) as source:
                audio_data = recognizer.record(source)
            return recognizer.recognize_google(audio_data, language=lang_code), None
        except sr.UnknownValueError:
            return None, "Awaz samajh nahi aayi. Saaf awaz wali recording try karein ya text khud likhein."
        except sr.RequestError:
            return None, "Speech service se connection nahi hua. Internet check karein."
        except Exception as e:
            return None, f"Error: {e}"


FEATURES = [
    "Dashboard", "SMS Scam Detection", "Phishing Link Checker",
    "Fake Bank Detection", "Risk Score Meter", "Scam Reporting",
    "Safety Tips", "AI Chatbot", "Voice Message Scam Detector",
    "Trusted Contacts Alert", "Admin Login",
]

st.sidebar.markdown("## 🛡️ Scam Shield")
st.sidebar.markdown("### Navigation")
menu = st.sidebar.radio("Select Feature", FEATURES)

# ------------------------------------------------------------------
# 1. Dashboard
# ------------------------------------------------------------------
if menu == "Dashboard":
    st.title("🛡️ AI Scam Shield PK")
    st.header("Our Protection Services")
    cards = [
        "📩 SMS Scam Detection", "🛡️ Online Safety Tips",
        "🔗 Phishing Link Checker", "🤖 AI Chatbot",
        "🏦 Fake Bank Detection", "🎤 Voice Message Detector",
        "📊 Risk Score Meter", "📞 Trusted Contacts",
        "📝 Scam Reporting", "🔐 Admin Login",
    ]
    c1, c2 = st.columns(2)
    for i, name in enumerate(cards):
        with (c1 if i % 2 == 0 else c2):
            st.markdown(f'<div class="feature-card">{name}</div>', unsafe_allow_html=True)

    st.header("Security Dashboard")
    m1, m2, m3 = st.columns(3)
    m1.metric("Security Features", 10)
    m2.metric("Protection", "Online Safety")
    m3.metric("Status", "Active")
    st.markdown('<div class="welcome-box">Welcome to AI Scam Shield PK! '
                'Left sidebar se feature select karein.</div>', unsafe_allow_html=True)

# ------------------------------------------------------------------
# 2. SMS Scam Detection
# ------------------------------------------------------------------
elif menu == "SMS Scam Detection":
    st.header("📩 SMS Scam Detection")
    msg = st.text_area("Paste the SMS / message here:", height=150)
    if st.button("Analyze Message"):
        if msg.strip():
            score, reasons = analyze_text(msg)
            show_result(score, reasons, "message")
        else:
            st.warning("Please enter a message.")

# ------------------------------------------------------------------
# 3. Phishing Link Checker
# ------------------------------------------------------------------
elif menu == "Phishing Link Checker":
    st.header("🔗 Phishing Link Checker")
    link = st.text_input("Enter suspicious website URL:")
    if st.button("Check Link"):
        if not link.strip():
            st.warning("Please enter a URL.")
        elif not link.lower().strip().startswith(("http://", "https://")):
            st.warning("Enter a valid URL starting with http:// or https://")
        else:
            score, reasons = analyze_url(link)
            show_result(score, reasons, "link")

# ------------------------------------------------------------------
# 4. Fake Bank Detection
# ------------------------------------------------------------------
elif menu == "Fake Bank Detection":
    st.header("🏦 Fake Bank Detection")
    tab1, tab2 = st.tabs(["Check Bank Message", "Check Email / Phone Number"])

    with tab1:
        msg = st.text_area("Paste the bank message:", height=150, key="bank_msg")
        if st.button("Check Bank Message"):
            if msg.strip():
                score, reasons = analyze_text(msg)
                banks = ["hbl", "ubl", "meezan", "allied", "alfalah", "mcb",
                         "easypaisa", "jazzcash", "bank"]
                if any(b in msg.lower() for b in banks) and score >= 20:
                    score = min(score + 15, 100)
                    reasons.append("Bank name used together with suspicious content")
                show_result(score, reasons, "message")
            else:
                st.warning("Please enter a message.")

    with tab2:
        contact = st.text_input("Enter email or phone number:")
        if st.button("Check Contact"):
            c = contact.lower().strip()
            if not c:
                st.warning("Please enter an email or number.")
            else:
                score, reasons = 0, []
                if "@" in c:
                    domain = c.split("@")[-1]
                    if domain in ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com"]:
                        score += 60
                        reasons.append("Bank email free provider (gmail/yahoo) se aa rahi hai")
                        if any(b in c for b in ["bank", "hbl", "meezan", "ubl", "support", "care", "alfalah"]):
                            score += 30
                            reasons.append("Bank/support ka naam personal email par")
                    if any(domain.endswith(e) for e in SUSPICIOUS_EXT):
                        score += 60
                        reasons.append("Suspicious email domain")
                elif re.fullmatch(r"(\+92|0)?3\d{2}-?\d{7}", c.replace(" ", "")):
                    score += 70
                    reasons.append("Personal mobile number, banks official helpline use karte hain")
                else:
                    reasons.append("Format pehchana nahi gaya")
                show_result(min(score, 100), reasons, "contact")

# ------------------------------------------------------------------
# 5. Risk Score Meter
# ------------------------------------------------------------------
elif menu == "Risk Score Meter":
    st.header("📊 Risk Score Meter")
    st.write("Message, link ya dono daalein. Dono hon to combined risk nikalta hai.")
    msg = st.text_area("Message (optional):", height=120)
    url = st.text_input("Link (optional):")
    if st.button("Calculate Risk"):
        if msg.strip() or url.strip():
            scores, reasons = [], []
            if msg.strip():
                s, r = analyze_text(msg)
                scores.append(s)
                reasons += r
            if url.strip():
                s, r = analyze_url(url)
                scores.append(s)
                reasons += r
            total = min(max(scores) + (10 if len(scores) == 2 and min(scores) >= 30 else 0), 100)
            show_result(total, reasons, "message")
        else:
            st.warning("Message ya link me se kuch to daalo.")

# ------------------------------------------------------------------
# 6. Scam Reporting
# ------------------------------------------------------------------
elif menu == "Scam Reporting":
    st.header("📝 Scam Reporting")
    with st.form("report_form"):
        name = st.text_input("Your name (optional)")
        stype = st.selectbox("Scam type", ["SMS Scam", "Phishing Link", "Fake Bank Call",
                                           "Fake Job", "Fake Shopping", "Other"])
        scammer = st.text_input("Scammer number / link / email")
        details = st.text_area("What happened?")
        submitted = st.form_submit_button("Submit Report")
    if submitted:
        if details.strip():
            score, _ = analyze_text(details + " " + scammer)
            row = pd.DataFrame([{
                "time": datetime.now().strftime("%Y-%m-%d %H:%M"),
                "name": name or "Anonymous", "type": stype,
                "scammer": scammer, "details": details, "risk_score": score,
            }])
            row.to_csv(REPORTS_FILE, mode="a", header=not os.path.exists(REPORTS_FILE), index=False)
            st.success("Report save ho gayi. Shukriya!")
            st.info("Official complaint ke liye FIA Cybercrime helpline: 1991")
        else:
            st.warning("Please details likho.")

# ------------------------------------------------------------------
# 7. Safety Tips
# ------------------------------------------------------------------
elif menu == "Safety Tips":
    st.header("🛡️ Online Safety Tips")
    tips = [
        "Apna OTP, PIN, CVV ya password kisi ke sath share na karein, bank bhi nahi poochta.",
        "Unknown links par click na karein, pehle URL dhyan se dekhein.",
        "Lottery/inam wale messages par yakeen na karein jab tak aap ne hissa na liya ho.",
        "Online payment se pehle seller ko verify karein, Cash on Delivery behtar hai.",
        "Job ke liye registration/security fee maangne wale fake hote hain.",
        "Strong password rakhein (12+ characters, letters, numbers, symbols).",
        "Two-factor authentication on rakhein.",
        "Public WiFi par banking na karein.",
        "Fraud ho jaye to foran bank ko call karein aur FIA Cybercrime (1991) ko report karein.",
    ]
    for i, tip in enumerate(tips, 1):
        st.markdown(f'<div class="feature-card" style="font-size:16px;">{i}. {tip}</div>',
                    unsafe_allow_html=True)

# ------------------------------------------------------------------
# 8. AI Chatbot (API key ki zaroorat nahi)
# ------------------------------------------------------------------
elif menu == "AI Chatbot":
    st.header("🤖 AI Chatbot")

    def bot_reply(q):
        ql = q.lower()
        if any(w in ql for w in ["hack karna", "hacking", "how to hack", "ka account hack",
                                 "ka bank account hack", "fake sms bana", "fake sms kaise",
                                 "scam kaise bana"]):
            return "Maaf kijiye, main is mein madad nahi kar sakti. Main sirf scam se bachne mein madad karti hoon."
        # agar user ne message/link paste kiya ho to usko analyze kar do
        urls = re.findall(r"https?://\S+", ql)
        if urls:
            s, _ = analyze_url(urls[0])
            return f"Is link ka risk score {s}% hai ({level(s)} risk). Zyada detail ke liye Phishing Link Checker use karein."
        if any(w in ql for w in ["fraud ho gaya", "click kar diya", "link par click", "login ho gaya", "hack ho gaya"]):
            return "Foran: 1) Bank/JazzCash/Easypaisa ko call karke account block karwayein 2) Passwords badlein 3) FIA (1991) ko report karein 4) Phone mein antivirus scan chalayein."
        if any(w in ql for w in ["complaint", "report", "shikayat"]):
            return "FIA Cybercrime helpline 1991 par call karein ya nr3c.gov.pk par complaint darj karein."
        if re.search(r"\b(otp|pin)\b", ql):
            return "OTP/PIN kisi ke sath share na karein, bank kabhi ye nahi poochta. Call kaat dein aur bank ki official helpline par khud call karein."
        if "phishing" in ql or "fake hai" in ql or "asli" in ql:
            return "Link check karne ke liye: https na ho, .xyz/.top jaisi extension ho, spelling ghalat ho (paypa1) ya IP address ho to link fake ho sakta hai."
        if "password" in ql:
            return "Strong password: 12+ characters, capital/small letters, numbers aur symbols. Har account ka alag password rakhein."
        if "wifi" in ql:
            return "Public WiFi par banking na karein. Zaroorat ho to VPN use karein."
        if "tips" in ql or "safe" in ql:
            return "2FA on rakhein, unknown links na kholein, OTP/PIN share na karein, aur Safety Tips section dekhein."
        if len(ql.split()) >= 5:
            s, _ = analyze_text(q)
            if s >= 30:
                return f"Ye message {level(s)} risk lag raha hai (score {s}%). CNIC, PIN ya paisay kabhi na bhejein."
        if any(w in ql for w in ["scam", "inam", "bisp", "lottery"]):
            return "Ye scam lag raha hai. CNIC, PIN ya paisay kabhi na bhejein. SMS Scam Detection mein message paste karke check karein."
        return "Main scam, phishing, OTP, bank fraud aur online safety ke baare mein madad kar sakti hoon. Apna sawal thoda detail mein poochein."

    if "chat" not in st.session_state:
        st.session_state.chat = [("assistant", "Assalam o Alaikum! Main Scam Shield assistant hoon. Poochein kya poochna hai.")]
    for role, text in st.session_state.chat:
        with st.chat_message(role):
            st.write(text)
    q = st.chat_input("Apna sawal likhein...")
    if q:
        st.session_state.chat.append(("user", q))
        st.session_state.chat.append(("assistant", bot_reply(q)))
        st.rerun()

# ------------------------------------------------------------------
# 9. Voice Message Scam Detector
# ------------------------------------------------------------------
elif menu == "Voice Message Scam Detector":
    st.header("🎤 Voice Message Scam Detector")
    st.write("Voice message upload karein, **Convert Voice to Text** dabayein, phir **Analyze** dabayein. "
             "Text galat ho to khud theek bhi kar sakti hain.")
    LANGS = {"Urdu (ur-PK)": "ur-PK", "English / Roman Urdu (en-US)": "en-US"}
    lang_name = st.selectbox("Recording ki language", list(LANGS.keys()))
    audio = st.file_uploader("Voice message upload karein", type=["mp3", "wav", "ogg", "m4a"])
    st.session_state.setdefault("voice_text", "")
    if audio:
        st.audio(audio)
        if st.button("🎙️ Convert Voice to Text"):
            with st.spinner("Awaz ko text mein badal raha hoon..."):
                text, err = transcribe_audio(audio, LANGS[lang_name])
            if text:
                st.session_state["voice_text"] = text
                note("✅ Text ban gaya. Neeche check karein, phir Analyze dabayein.", "ok")
            else:
                note("⚠️ " + err, "error")
    transcript = st.text_area("Voice message ka text (edit kar sakti hain):",
                              height=150, key="voice_text")
    if st.button("Analyze Voice Message"):
        if transcript.strip():
            score, reasons = analyze_text(transcript)
            show_result(score, reasons, "message")
        else:
            note("⚠️ Text box khali hai. Pehle <b>Convert Voice to Text</b> dabayein ya text khud likhein.", "warn")

# ------------------------------------------------------------------
# 10. Trusted Contacts Alert
# ------------------------------------------------------------------
elif menu == "Trusted Contacts Alert":
    st.header("📞 Trusted Contacts Alert")
    with st.form("contact_form"):
        cname = st.text_input("Contact name")
        cnum = st.text_input("WhatsApp number (e.g. 923001234567)")
        add = st.form_submit_button("Add Contact")
    if add:
        if cname.strip() and cnum.strip():
            pd.DataFrame([{"name": cname, "number": cnum}]).to_csv(
                CONTACTS_FILE, mode="a", header=not os.path.exists(CONTACTS_FILE), index=False)
            st.success("Contact add ho gaya.")
        else:
            st.warning("Name aur number dono likho.")

    if os.path.exists(CONTACTS_FILE):
        df = pd.read_csv(CONTACTS_FILE, dtype=str)
        st.subheader("Saved Contacts")
        st.dataframe(df, use_container_width=True)
        alert = st.text_area("Alert message:",
                             "⚠️ Mujhe ek scam message/call aaya hai. Meri madad karein ya mujhse rabta karein.")
        for _, r in df.iterrows():
            link = f"https://wa.me/{r['number']}?text={quote(alert)}"
            st.markdown(f"📲 [{r['name']} ko WhatsApp alert bhejein]({link})")
    else:
        st.info("Abhi koi contact save nahi hai.")

# ------------------------------------------------------------------
# 11. Admin Login
# ------------------------------------------------------------------
elif menu == "Admin Login":
    st.header("🔐 Admin Login")
    if st.session_state.get("admin"):
        st.success("Logged in as Admin")
        if os.path.exists(REPORTS_FILE):
            df = pd.read_csv(REPORTS_FILE)
            st.metric("Total Reports", len(df))
            st.dataframe(df, use_container_width=True)
            st.download_button("Download Reports CSV", df.to_csv(index=False),
                               "scam_reports.csv", "text/csv")
        else:
            st.info("Abhi koi report nahi aayi.")
        if st.button("Logout"):
            st.session_state.admin = False
            st.rerun()
    else:
        user = st.text_input("Username")
        pwd = st.text_input("Password", type="password")
        if st.button("Login"):
            if user == ADMIN_USER and pwd ==st.secrets["ADMIN_PASSWORD"]
                st.session_state.admin = True
                st.rerun()
            else:
                st.error("Galat username ya password.")
