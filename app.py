import streamlit as st
st.set_page_config(
    page_title="AI Scam Shield PK",
    page_icon="🛡",
    layout="wide"
)

st.markdown("""
<style>
.stApp {
    background: linear-gradient(135deg, #eaf4ff, #f7f0ff, #ffffff);
    color: #172554;
}

h1 {
    color: #172554 !important;
    text-align: center;
    font-weight: 900 !important;
}

h2, h3, h4 {
    color: #1e40af !important;
    font-weight: 800 !important;
}

p, label, li, .stMarkdown {
    color: #243b63;
}

[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #dbeafe, #ede9fe);
}

.stButton > button {
    background: linear-gradient(90deg, #2563eb, #7c3aed);
    color: white !important;
    border: none;
    border-radius: 12px;
    font-weight: bold;
    padding: 10px 20px;
}

.stButton > button:hover {
    background: linear-gradient(90deg, #1d4ed8, #6d28d9);
    color: white !important;
    transform: scale(1.02);
}

[data-testid="stMetric"] {
    background: white;
    padding: 18px;
    border-radius: 14px;
    border: 1px solid #bfdbfe;
    box-shadow: 0 3px 12px #cbd5e1;
}

[data-testid="stAlert"] {
    border-radius: 12px;
}

.stTextInput input, .stTextArea textarea {
    background-color: white;
    color: #172554;
    border: 1px solid #93c5fd;
    border-radius: 10px;
}

/* Make all text clearly visible */
.stApp,
.stApp p,
.stApp label,
.stApp span,
.stMarkdown,
.stMetric,
.stAlert,
[data-testid="stMarkdownContainer"] p,
[data-testid="stMetricValue"],
[data-testid="stMetricLabel"] {
    color: #172554 !important;
    opacity: 1 !important;
    filter: none !important;
}

/* Input text visibility */
input, textarea {
    color: #172554 !important;
    background-color: #ffffff !important;
    opacity: 1 !important;
}

/* Detected keywords */
.stSuccess, .stWarning, .stError, .stInfo {
    font-weight: 600 !important;
}

</style>
""", unsafe_allow_html=True)
# Sidebar
st.sidebar.title("🛡️ Scam Shield")
st.sidebar.write("Navigation")

features = [
    "Dashboard",
    "SMS Scam Detection",
    "Phishing Link Checker",
    "Fake Bank Detection",
    "Risk Score Meter",
    "Scam Reporting",
    "Safety Tips",
    "AI Chatbot",
    "Voice Message Scam Detector",
    "Trusted Contacts Alert",
    "Admin Login"
]

choice = st.sidebar.radio("Select Feature", features)

# Main Dashboard
st.title("🛡️ AI SCAM SHIELD PK")
st.write("Your Online Safety Assistant")

if choice == "Dashboard":
    st.title("🛡️ AI Scam Shield PK")

    st.subheader("Welcome to Your Online Protection Dashboard")

    st.write(
        "Stay protected from online scams, phishing links "
        "and fake banking messages."
    )

    st.divider()

    col1, col2, col3 = st.columns(3)

    with col1:
        st.metric("Total Features", "10")

    with col2:
        st.metric("Protection System", "Active")

    with col3:
        st.metric("Security Status", "Ready")

    st.divider()

    st.subheader("Our Protection Services")

    col1, col2 = st.columns(2)

    with col1:
        st.info("📩 SMS Scam Detection")
        st.info("🔗 Phishing Link Checker")
        st.info("🏦 Fake Bank Detection")
        st.info("📊 Risk Score Meter")
        st.info("📝 Scam Reporting")

    with col2:
        st.info("🛡️ Online Safety Tips")
        st.info("🤖 AI Chatbot")
        st.info("🎤 Voice Message Detector")
        st.info("📞 Trusted Contacts")
        st.info("🔐 Admin Login")

    st.subheader("Security Dashboard")

    col1, col2, col3 = st.columns(3)

    col1.metric("Security Features", "10")
    col2.metric("Protection", "Online Safety")
    col3.metric("Status", "Active")

    st.success("Welcome to AI Scam Shield PK!")

    st.subheader("Protect Yourself from Online Scams")
    st.write("Select a security feature from the sidebar.")

elif choice == "SMS Scam Detection":

    st.header("📩 SMS Scam Detection")

    message = st.text_area(
        "Enter suspicious message here:"
    )

    scam_words = [
        "urgent", "winner", "prize",
        "password", "otp", "bank",
        "verify", "send money",
        "account blocked", "free gift"
    ]

    if st.button("Check Message"):

        if message.strip():

            detected = [
                word for word in scam_words
                if word in message.lower()
            ]

            score = min(len(detected) * 2, 10)

            st.subheader("Detection Result")

            st.metric("Risk Score", f"{score}/10")

            if score >= 6:
                st.error("High Risk Scam Message!")
            elif score >= 2:
                st.warning("Suspicious Message!")
            else:
                st.success("No Scam Keywords Detected")

            if detected:
                st.write("Detected Keywords:", ", ".join(detected))

            st.info(
                "Never share your OTP, password or bank PIN."
            )

        else:
            st.warning("Please enter a message first.")
elif choice == "Phishing Link Checker":

    st.header("🔗 Phishing Link Checker")

    link = st.text_input("Enter suspicious website URL:")

    if st.button("Check Link"):

        if link.strip():

            suspicious_patterns = [
                "bit.ly",
                "tinyurl",
                "free-gift",
                "login-verify",
                "account-update"
            ]

            found = [
                word for word in suspicious_patterns
                if word in link.lower()
            ]

            if found:
                st.error("Suspicious Link Detected!")
                st.write("Warning patterns:", ", ".join(found))
            elif link.lower().startswith(("http://", "https://")):
                st.success("No known suspicious patterns detected.")
                st.info("This does not guarantee that the website is safe.")
            else:
                st.warning("Enter a valid URL starting with http:// or https://")

        else:
            st.warning("Please enter a URL.")
elif choice == "Fake Bank Detection":

    st.header("🏦 Fake Bank Detection")

    message = st.text_area(
        "Enter bank-related message:"
    )

    bank_words = [
        "account blocked",
        "bank account",
        "verify your account",
        "share otp",
        "bank details",
        "account suspended"
    ]

    if st.button("Check Bank Message"):

        if message.strip():

            detected = [
                word for word in bank_words
                if word in message.lower()
            ]

            if detected:
                st.error("Warning! Suspicious Bank Message!")
                st.write("Detected phrases:", ", ".join(detected))
            else:
                st.success("No known suspicious bank phrases detected.")
                st.info("Always verify through your bank's official channel.")

        else:
            st.warning("Please enter a message.")
elif choice == "Risk Score Meter":

    st.header("📊 Risk Score Meter")

    message = st.text_area("Enter a message to calculate risk:")

    risk_words = [
        "urgent", "winner", "prize",
        "password", "otp", "bank",
        "verify", "send money",
        "account blocked", "free gift"
    ]

    if st.button("Calculate Risk"):

        if message.strip():

            detected = [
                word for word in risk_words
                if word in message.lower()
            ]

            score = min(len(detected) * 2, 10)

            st.metric("Risk Score", f"{score}/10")
            st.progress(score / 10)

            if score >= 6:
                st.error("High Risk!")
            elif score >= 2:
                st.warning("Medium Risk!")
            else:
                st.success("Low Risk!")

            st.write("Detected Keywords:", detected)

        else:
            st.warning("Please enter a message.")
elif choice == "Scam Reporting":

    st.header("🚨 Scam Reporting")

    report = st.text_area(
        "Describe the suspicious message or scam:"
    )

    if st.button("Submit Report"):

        if report.strip():

            with open("scam_reports.txt", "a", encoding="utf-8") as file:
                file.write(report + "\n--------------------\n")

            st.success("Your scam report has been saved!")
elif choice == "AI Chatbot":

    st.header("🤖 Scam Safety Chatbot")

    user_question = st.text_input("Ask a question about online scams:")

    if st.button("Get Answer"):

        question = user_question.lower()

        if "otp" in question:
            st.info("Never share your OTP with anyone.")

        elif "password" in question:
            st.info("Never share your password. Use strong passwords.")

        elif "link" in question:
            st.info("Avoid clicking unknown or suspicious links.")

        elif "bank" in question:
            st.info("Contact your bank through its official helpline.")

        elif "scam" in question:
            st.info("Do not respond to suspicious messages. Report them.")

        else:
            st.warning("Sorry, I don't have an answer. Please ask about OTP, password, links, bank, or scams.")
elif choice == "Voice Message Scam Detector":

    st.header("🎤 Voice Message Scam Detector")

    st.write("Convert your voice message into text and paste it below.")

    voice_text = st.text_area("Enter voice message text:")

    if st.button("Check Voice Message"):

        if voice_text.strip() == "":
            st.warning("Please enter some text first.")

        else:
            keywords = ["otp", "password", "prize", "urgent",
                        "bank", "send money", "account blocked"]

            found = [word for word in keywords if word in voice_text.lower()]

            if found:
                st.error("⚠️ Suspicious Voice Message Detected!")
                st.write("Risk keywords found:", ", ".join(found))
            else:
                st.success("No common scam keywords detected.")
elif choice == "Trusted Contacts Alert":

    st.header("📞 Trusted Contacts Alert")

    st.write("Add a trusted contact for emergency scam alerts.")

    contact_name = st.text_input("Contact Name")
    contact_number = st.text_input("Contact Number")

    if st.button("Save Contact"):

        if contact_name.strip() and contact_number.strip():

            st.success("Trusted Contact Added Successfully!")

            st.write("Name:", contact_name)
            st.write("Number:", contact_number)

        else:
            st.warning("Please enter both name and number.")
elif choice == "Admin Login":

    st.header("🔐 Admin Login")

    username = st.text_input("Enter Username")
    password = st.text_input("Enter Password", type="password")

    if st.button("Login"):

        if username == "admin" and password == "shield123":

            st.success("Admin Login Successful!")

            st.subheader("Welcome to Admin Panel")
            st.write("AI Scam Shield PK System Status: Active")
            st.write("All Features: Available")

        else:
            st.error("Invalid Username or Password!")
elif choice == "Safety Tips":

    st.header("🛡️ Online Safety Tips")

    st.subheader("Stay Safe Online")

    tips = [
        "Never share your OTP or password.",
        "Do not click suspicious links.",
        "Never share your bank PIN.",
        "Verify messages through official sources.",
        "Do not send money to unknown people.",
        "Use strong and unique passwords.",
        "Enable two-factor authentication.",
        "Keep your apps updated."
    ]

    for i, tip in enumerate(tips, 1):
        st.write(f"✅ {i}. {tip}")

    st.success("Stay Alert and Stay Safe!")
elif choice == "Safety Tips":

    st.header("🛡️ Online Safety Tips")

    tips = [
        "Never share your OTP or password.",
        "Do not click suspicious links.",
        "Never share your bank PIN.",
        "Verify messages through official sources.",
        "Do not send money to unknown people."
    ]

    for tip in tips:
        st.write("✅", tip)

else:
    st.header(choice)
    st.info("This feature will be developed in the next steps.")
