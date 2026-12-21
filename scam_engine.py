import re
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


