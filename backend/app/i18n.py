"""Centralized multilingual localization helpers for English (en), Hindi (hi), and Marathi (mr)."""

import re
from typing import Any, Dict, Optional

SUPPORTED_LANGUAGES = ("en", "hi", "mr")

LANGUAGE_DISPLAY_NAMES: Dict[str, str] = {
    "en": "English",
    "hi": "Hindi (हिन्दी)",
    "mr": "Marathi (मराठी)",
}

RISK_LABELS: Dict[str, Dict[str, str]] = {
    "Low Risk": {"en": "Low Risk", "hi": "कम जोखिम", "mr": "कमी धोका"},
    "Suspicious": {"en": "Suspicious", "hi": "संदिग्ध", "mr": "संशयास्पद"},
    "High Risk": {"en": "High Risk", "hi": "उच्च जोखिम", "mr": "उच्च धोका"},
    "Critical Risk": {"en": "Critical Risk", "hi": "गंभीर जोखिम", "mr": "अत्यंत गंभीर धोका"},
    "Inconclusive": {"en": "Inconclusive", "hi": "अनिर्णायक", "mr": "अनिर्णित"},
}


def normalize_language(language: Optional[str]) -> str:
    """Normalize language codes (e.g. 'hi-IN' -> 'hi', unknown -> 'en')."""
    if not language:
        return "en"
    cleaned = language.strip().lower()
    if cleaned in ("hindi", "hin"):
        return "hi"
    if cleaned in ("marathi", "mar"):
        return "mr"
    if cleaned in ("english", "eng"):
        return "en"
    primary = re.split(r"[-_]", cleaned)[0]
    if primary in SUPPORTED_LANGUAGES:
        return primary
    return "en"


def localize_risk_label(risk_category_value: str, lang: str) -> str:
    """Return localized display label for a canonical risk category string."""
    norm = normalize_language(lang)
    return RISK_LABELS.get(risk_category_value, {}).get(norm, risk_category_value)


STRINGS: Dict[str, Dict[str, str]] = {
    # Shared disclaimers and scanner notes (never mention external vendor/tech names)
    "scanner_note_zero_unsafe": {
        "en": "Zero detections do not guarantee a file or message is safe.",
        "hi": "शून्य पहचान का अर्थ यह नहीं है कि फ़ाइल या संदेश पूरी तरह सुरक्षित है।",
        "mr": "शून्य धोका आढळला तरी फाइल किंवा संदेश पूर्णपणे सुरक्षित आहे याची खात्री देता येत नाही.",
    },
    "scanner_note_external_detected": {
        "en": "Detections reported by multi-engine threat intelligence.",
        "hi": "मल्टी-इंजन थ्रेट इंटेलिजेंस द्वारा संदिग्ध/खतरनाक संकेत पाए गए हैं।",
        "mr": "मल्टी-इंजिन थ्रेट इंटेलिजन्सद्वारे धोक्याचे संकेत आढळले आहेत.",
    },
    "scanner_note_unavailable": {
        "en": "External threat intelligence is unavailable or not configured; relying on local static inspection.",
        "hi": "बाहरी थ्रेट इंटेलिजेंस उपलब्ध या कॉन्फ़िगर नहीं है; स्थानीय स्टैटिक जांच पर निर्भर।",
        "mr": "बाह्य थ्रेट इंटेलिजन्स उपलब्ध किंवा कॉन्फिगर केलेले नाही; स्थानिक स्टॅटिक तपासणीवर आधारित.",
    },
    "scanner_note_url_detected": {
        "en": "External URL intelligence reported malicious detections.",
        "hi": "बाहरी लिंक जांच में दुर्भावनापूर्ण संकेत पाए गए हैं।",
        "mr": "बाह्य लिंक तपासणीत धोकादायक संकेत आढळले आहेत.",
    },
    "scanner_note_url_zero": {
        "en": "Zero external URL detections do not guarantee a link is safe.",
        "hi": "बाहरी जांच में शून्य पहचान होने से कोई लिंक सुरक्षित साबित नहीं होता।",
        "mr": "बाह्य तपासणीत शून्य आढळल्यास लिंक सुरक्षित आहे असे मानू नये.",
    },
    "scanner_note_no_urls": {
        "en": "No external URLs present to query.",
        "hi": "जांचने के लिए कोई बाहरी URL मौजूद नहीं है।",
        "mr": "तपासण्यासाठी कोणतीही बाह्य URL आढळली नाही.",
    },
    "ai_disclaimer_advisory": {
        "en": "Advisory assessment only; separate from deterministic static and scanner findings.",
        "hi": "यह केवल परामर्शी विश्लेषण है; यह निश्चित स्टैटिक या स्कैनर निष्कर्षों से अलग है।",
        "mr": "हा केवळ सल्लागार अंदाज आहे; तो निश्चित स्टॅटिक आणि स्कॅनर निष्कर्षांपेक्षा वेगळा आहे.",
    },
    "ai_disclaimer_no_proof": {
        "en": "Advisory assessment only; absence of flagged patterns does not guarantee legitimacy.",
        "hi": "यह केवल परामर्शी विश्लेषण है; किसी संकेत का न मिलना वैधता की गारंटी नहीं देता।",
        "mr": "हा केवळ सल्लागार अंदाज आहे; कोणतेही संकेत न आढळल्याने वैधतेची हमी मिळत नाही.",
    },
    # Scam rules (8 rules)
    "rule_warn_otp_credential_theft": {
        "en": "Requests sensitive authentication credentials (OTP, PIN, CVV, or password).",
        "hi": "संवेदनशील प्रमाणीकरण विवरण (OTP, PIN, CVV या पासवर्ड) मांगता है।",
        "mr": "संवेदनशील पडताळणी तपशील (OTP, PIN, CVV किंवा पासवर्ड) मागत आहे.",
    },
    "rule_rec_otp_credential_theft": {
        "en": "Never share an OTP, PIN, CVV, or password with anyone—legitimate banks and support teams never ask for them.",
        "hi": "कभी भी किसी के साथ OTP, PIN, CVV या पासवर्ड साझा न करें—असली बैंक और सहायता टीम ये कभी नहीं मांगते।",
        "mr": "कधीही कोणाशीही OTP, PIN, CVV किंवा पासवर्ड शेअर करू नका—खऱ्या बँका किंवा सहाय्य पथके हे कधीही मागत नाहीत.",
    },
    "rule_warn_fake_kyc_or_account_block": {
        "en": "Uses fake KYC expiration or account/service disconnection claims.",
        "hi": "नकली KYC समाप्ति या खाता/सेवा बंद होने का डर दिखाता है।",
        "mr": "बनावट KYC कालबाह्यता किंवा खाते/सेवा बंद होण्याची भीती दाखवत आहे.",
    },
    "rule_rec_fake_kyc_or_account_block": {
        "en": "Verify account or KYC status exclusively inside the official app or by calling the number on the back of your card.",
        "hi": "खाते या KYC की स्थिति केवल आधिकारिक ऐप के भीतर या अपने कार्ड के पीछे दिए गए नंबर पर कॉल करके जांचें।",
        "mr": "खाते किंवा KYC स्थिती केवळ अधिकृत अ‍ॅपमधून किंवा तुमच्या कार्डच्या मागील क्रमांकावर कॉल करूनच तपासा.",
    },
    "rule_warn_digital_arrest_authority_impersonation": {
        "en": "Exhibits 'digital arrest' or law-enforcement impersonation intimidation tactics.",
        "hi": "'डिजिटल अरेस्ट' या पुलिस/सरकारी एजेंसी का रूप धरकर डराने की रणनीति दिखाता है।",
        "mr": "'डिजिटल अरेस्ट' किंवा पोलीस/सरकारी यंत्रणेचे नाव वापरून धमकावण्याचे तंत्र दिसते.",
    },
    "rule_rec_digital_arrest_authority_impersonation": {
        "en": "Law enforcement does not conduct 'digital arrests' or demand clearance payments over phone or video calls. Disconnect immediately.",
        "hi": "कानून प्रवर्तन एजेंसियां फोन या वीडियो कॉल पर 'डिजिटल अरेस्ट' नहीं करतीं और न ही पैसे मांगती हैं। तुरंत कॉल काटें।",
        "mr": "पोलीस किंवा सरकारी यंत्रणा फोन अथवा व्हिडिओ कॉलवर 'डिजिटल अरेस्ट' करत नाहीत किंवा पैसे मागत नाहीत. तात्काळ कॉल कट करा.",
    },
    "rule_warn_remote_access_support_scam": {
        "en": "Directs victim to install remote-access software or unverified support tools.",
        "hi": "रिमोट-एक्सेस सॉफ़्टवेयर या असत्यापित सपोर्ट ऐप इंस्टॉल करने के लिए कहता है।",
        "mr": "रिमोट-अ‍ॅक्सेस सॉफ्टवेअर किंवा अप्रमाणित सपोर्ट अ‍ॅप इन्स्टॉल करण्यास सांगत आहे.",
    },
    "rule_rec_remote_access_support_scam": {
        "en": "Never install screen-sharing or remote-access apps at the request of an unsolicited caller or support message.",
        "hi": "किसी अनजान कॉलर या सपोर्ट संदेश के कहने पर कभी भी स्क्रीन-शेयरिंग या रिमोट-एक्सेस ऐप इंस्टॉल न करें।",
        "mr": "अनपेक्षित कॉलर किंवा सपोर्ट संदेशाच्या सांगण्यावरून कधीही स्क्रीन-शेअरिंग किंवा रिमोट-अ‍ॅक्सेस अ‍ॅप इन्स्टॉल करू नका.",
    },
    "rule_warn_payment_manipulation": {
        "en": "Contains payment manipulation tricks (such as approving a collect/QR request to 'receive' money or paying an advance fee).",
        "hi": "भुगतान में हेरफेर की चाल (जैसे पैसे 'प्राप्त' करने के लिए QR/कलेक्ट रिक्वेस्ट स्वीकार करना या अग्रिम शुल्क देना) शामिल है।",
        "mr": "पेमेंट फसवणुकीची क्लृप्ती (जसे पैसे 'मिळवण्यासाठी' QR/कलेक्ट विनंती मंजूर करणे किंवा आगाऊ शुल्क भरणे) आहे.",
    },
    "rule_rec_payment_manipulation": {
        "en": "You never need to enter a UPI PIN or pay a fee to receive a refund, prize, or transfer.",
        "hi": "रिफंड, इनाम या पैसे प्राप्त करने के लिए कभी भी UPI PIN डालने या शुल्क देने की आवश्यकता नहीं होती।",
        "mr": "परतावा, बक्षीस किंवा पैसे मिळवण्यासाठी कधीही UPI PIN टाकण्याची किंवा शुल्क भरण्याची गरज नसते.",
    },
    "rule_warn_fake_job_task_scam": {
        "en": "Matches fake job or prepaid online task-scam recruitment patterns.",
        "hi": "नकली नौकरी या प्रीपेड ऑनलाइन टास्क घोटाले के पैटर्न से मेल खाता है।",
        "mr": "बनावट नोकरी किंवा प्रीपेड ऑनलाइन टास्क फसवणुकीच्या पॅटर्नशी जुळते.",
    },
    "rule_rec_fake_job_task_scam": {
        "en": "Be wary of unsolicited work-from-home offers paying for simple likes, reviews, or requiring upfront deposits.",
        "hi": "लाइक/रिव्यू के बदले आसान कमाई या पहले पैसे जमा करने की मांग वाले अनजान जॉब ऑफ़र से सावधान रहें।",
        "mr": "लाईक/रिव्ह्यूसाठी सोप्या कमाईची किंवा आगाऊ रक्कम भरण्याची अट ठेवणाऱ्या अनोळखी नोकरीच्या ऑफर्सपासून सावध राहा.",
    },
    "rule_warn_investment_crypto_fraud": {
        "en": "Promises unrealistic or guaranteed investment/crypto returns.",
        "hi": "अवास्तविक या गारंटीड निवेश/क्रिप्टो मुनाफ़े का वादा करता है।",
        "mr": "अवास्तव किंवा हमीभाव गुंतवणूक/क्रिप्टो परताव्याचे आमिष दाखवत आहे.",
    },
    "rule_rec_investment_crypto_fraud": {
        "en": "Avoid unsolicited investment groups promising guaranteed high returns.",
        "hi": "गारंटीड उच्च रिटर्न का वादा करने वाले अनजान निवेश समूहों से दूर रहें।",
        "mr": "हमीभाव जास्त परताव्याचे आमिष दाखवणाऱ्या अनोळखी गुंतवणूक गटांपासून दूर राहा.",
    },
    "rule_warn_urgency_threats_secrecy": {
        "en": "Applies high-pressure urgency, threats, or secrecy instructions to prevent verification.",
        "hi": "जांच से रोकने के लिए अत्यधिक जल्दबाज़ी, धमकी या गोपनीयता का दबाव डालता है।",
        "mr": "पडताळणी टाळण्यासाठी तातडीचा दबाव, धमकी किंवा गुप्तता पाळण्याच्या सूचना देत आहे.",
    },
    "rule_rec_urgency_threats_secrecy": {
        "en": "Pause and verify independently with a trusted contact or official channel before taking any action.",
        "hi": "कोई भी कदम उठाने से पहले रुकें और किसी विश्वसनीय व्यक्ति या आधिकारिक चैनल से स्वतंत्र रूप से सत्यापित करें।",
        "mr": "कोणतीही कृती करण्यापूर्वी थांबा आणि विश्वासार्ह व्यक्ती किंवा अधिकृत माध्यमातून स्वतंत्रपणे खात्री करा.",
    },
    # URL heuristics
    "url_shortener": {
        "en": "Shortened URL obscures final destination ({host}).",
        "hi": "शॉर्टन किया गया URL असली वेबसाइट पते ({host}) को छिपाता है।",
        "mr": "लहान केलेली URL मूळ वेबसाइट पत्ता ({host}) लपवत आहे.",
    },
    "url_ip_literal": {
        "en": "Direct IP-address URL detected ({host}) instead of an official domain.",
        "hi": "आधिकारिक डोमेन के बजाय सीधे IP पते वाला लिंक ({host}) मिला है।",
        "mr": "अधिकृत डोमेनऐवजी थेट IP पत्त्याची लिंक ({host}) आढळली आहे.",
    },
    "url_punycode": {
        "en": "Punycode / internationalized lookalike domain detected ({host}).",
        "hi": "नकल करने वाला पनीकोड / मिलता-जुलता डोमेन ({host}) पाया गया है।",
        "mr": "फसवे पनीकोड / हुबेहूब दिसणारे डोमेन ({host}) आढळले आहे.",
    },
    "url_risky_tld": {
        "en": "High-risk or unusual top-level domain detected ({host}).",
        "hi": "संदिग्ध या असामान्य टॉप-लेवल डोमेन ({host}) पाया गया है।",
        "mr": "उच्च-धोका किंवा असामान्य टॉप-लेवल डोमेन ({host}) आढळले आहे.",
    },
    "url_at_syntax": {
        "en": "URL uses '@' credential/obfuscation syntax ({host}).",
        "hi": "URL में भ्रमित करने वाला '@' सिंटैक्स ({host}) उपयोग किया गया है।",
        "mr": "URL मध्ये फसवणुकीसाठी '@' सिंटॅक्स ({host}) वापरला आहे.",
    },
    "url_http_sensitive": {
        "en": "Unencrypted HTTP link requests sensitive action ({host}).",
        "hi": "असुरक्षित बिना-एन्क्रिप्शन वाला HTTP लिंक संवेदनशील कार्य मांगता है ({host})।",
        "mr": "असुरक्षित HTTP लिंक संवेदनशील कृती करण्याची मागणी करत आहे ({host}).",
    },
    "url_long_hyphen": {
        "en": "Heavily hyphenated or unusually long domain name ({host}).",
        "hi": "अधिक हाइफ़न वाला या असामान्य रूप से लंबा डोमेन नाम ({host})।",
        "mr": "जास्त हायफन असलेले किंवा असामान्यपणे लांब डोमेन नाव ({host}).",
    },
    # Message analyzer strings
    "msg_pattern_matched": {
        "en": "Pattern matched: {tactic}",
        "hi": "पहचाना गया पैटर्न: {tactic}",
        "mr": "आढळलेला पॅटर्न: {tactic}",
    },
    "msg_sender_free_email": {
        "en": "Sender claims {orgs} affiliation but uses a free email provider ({domain}).",
        "hi": "प्रेषक {orgs} से जुड़े होने का दावा करता है लेकिन मुफ़्त ईमेल सेवा ({domain}) का उपयोग कर रहा है।",
        "mr": "पाठवणारा {orgs} शी संबंधित असल्याचा दावा करतो, परंतु मोफत ईमेल सेवा ({domain}) वापरत आहे.",
    },
    "msg_org_domain_mismatch": {
        "en": "Message references {orgs} while linking to unrelated domain '{domain}'.",
        "hi": "संदेश में {orgs} का उल्लेख है, जबकि लिंक किसी असंबंधित डोमेन '{domain}' पर जाता है।",
        "mr": "संदेशात {orgs} चा उल्लेख आहे, परंतु लिंक असंबंधित डोमेन '{domain}' कडे नेत आहे.",
    },
    "msg_upi_with_lure": {
        "en": "Contains payment handle(s) ({handles}) alongside verification/refund wording.",
        "hi": "सत्यापन या रिफंड शब्दों के साथ भुगतान आईडी ({handles}) शामिल हैं।",
        "mr": "पडताळणी किंवा परताव्याच्या शब्दांसोबत पेमेंट आयडी ({handles}) समाविष्ट आहेत.",
    },
    "msg_vt_url_hit": {
        "en": "External threat intelligence flagged linked URL ({malicious} malicious, {suspicious} suspicious engine verdicts).",
        "hi": "बाहरी थ्रेट इंटेलिजेंस ने इस लिंक को खतरनाक बताया है ({malicious} दुर्भावनापूर्ण, {suspicious} संदिग्ध)।",
        "mr": "बाह्य थ्रेट इंटेलिजन्सने या लिंकला धोकादायक ठरवले आहे ({malicious} धोकादायक, {suspicious} संशयास्पद).",
    },
    "msg_action_no_click": {
        "en": "Do not click links, call back numbers in the message, or download attached files.",
        "hi": "संदेश में दिए गए लिंक पर क्लिक न करें, उन नंबरों पर कॉल न करें और न ही कोई फ़ाइल डाउनलोड करें।",
        "mr": "संदेशातील लिंकवर क्लिक करू नका, त्या क्रमांकांवर कॉल करू नका किंवा कोणतीही फाइल डाउनलोड करू नका.",
    },
    "msg_action_verify_official": {
        "en": "Verify any claim directly through the organization's official website or app.",
        "hi": "किसी भी दावे की पुष्टि सीधे संबंधित संगठन की आधिकारिक वेबसाइट या ऐप से करें।",
        "mr": "कोणत्याही दाव्याची खात्री थेट संबंधित संस्थेच्या अधिकृत वेबसाइट किंवा अ‍ॅपवरून करा.",
    },
    "msg_ai_clean_summary": {
        "en": "No strong social-engineering patterns were detected by heuristic analysis, though caution is always advised with unsolicited messages.",
        "hi": "प्रारंभिक नियम जांच में कोई स्पष्ट धोखाधड़ी पैटर्न नहीं मिला, फिर भी अनजान संदेशों से सावधानी बरतें।",
        "mr": "प्राथमिक नियम तपासणीत कोणताही ठळक फसवणुकीचा पॅटर्न आढळला नाही, तरीही अनोळखी संदेशांबाबत सावधगिरी बाळगा.",
    },
    "msg_ai_clean_reasoning": {
        "en": "Automated rule checks did not match known scam scripts or suspicious link structures.",
        "hi": "स्वचालित जांच में ज्ञात घोटाला स्क्रिप्ट या संदिग्ध लिंक संरचना नहीं मिली।",
        "mr": "स्वयंचलित तपासणीत ज्ञात फसवणूक स्क्रिप्ट किंवा संशयास्पद लिंक रचना आढळली नाही.",
    },
    "msg_ai_flagged_summary": {
        "en": "Message exhibits {risk_label} social-engineering signals involving {tactics}.",
        "hi": "यह संदेश {tactics} से जुड़े {risk_label} स्तर के सोशल-इंजीनियरिंग संकेत दिखाता है।",
        "mr": "हा संदेश {tactics} शी संबंधित {risk_label} पातळीचे सोशल-इंजिनीअरिंग संकेत दाखवतो.",
    },
    "msg_explanation": {
        "en": "Risk assessed as {risk_label} ({score}/100). {detail}",
        "hi": "जोखिम मूल्यांकन: {risk_label} ({score}/100)। {detail}",
        "mr": "धोक्याचे मूल्यांकन: {risk_label} ({score}/100). {detail}",
    },
    "msg_explanation_clean_detail": {
        "en": "No strong scam indicators were matched locally; still verify unfamiliar senders independently.",
        "hi": "स्थानीय जांच में कोई बड़ा घोटाला संकेत नहीं मिला; फिर भी अनजान प्रेषक की स्वतंत्र पुष्टि करें।",
        "mr": "स्थानिक तपासणीत कोणतेही मोठे फसवणुकीचे संकेत आढळले नाहीत; तरीही अनोळखी पाठवणाऱ्याची स्वतंत्रपणे खात्री करा.",
    },
    # File analyzer & hash-check strings
    "hash_known_threat_warn": {
        "en": "This file hash is flagged by external security engines.",
        "hi": "बाहरी सुरक्षा इंजनों ने इस फ़ाइल हैश को खतरनाक के रूप में चिह्नित किया है।",
        "mr": "बाह्य सुरक्षा इंजिनांनी या फाइल हॅशला धोकादायक म्हणून चिन्हांकित केले आहे.",
    },
    "hash_known_threat_conf": {
        "en": "External threat intelligence matched SHA-256 ({malicious} malicious, {suspicious} suspicious).",
        "hi": "बाहरी थ्रेट इंटेलिजेंस में SHA-256 मैच हुआ ({malicious} दुर्भावनापूर्ण, {suspicious} संदिग्ध)।",
        "mr": "बाह्य थ्रेट इंटेलिजन्समध्ये SHA-256 जुळला ({malicious} धोकादायक, {suspicious} संशयास्पद).",
    },
    "hash_known_threat_privacy": {
        "en": "File hash matched existing threat intelligence records; no file bytes were uploaded.",
        "hi": "फ़ाइल हैश मौजूदा थ्रेट इंटेलिजेंस रिकॉर्ड से मेल खाता है; फ़ाइल का कोई डेटा अपलोड नहीं किया गया।",
        "mr": "फाइल हॅश अस्तित्वात असलेल्या थ्रेट इंटेलिजन्स नोंदीशी जुळला; कोणतीही फाइल अपलोड केली गेली नाही.",
    },
    "hash_clean_privacy": {
        "en": "File hash was found in external threat intelligence with zero engine detections. Zero detections do not guarantee a file is safe; upload for full static inspection if unsure.",
        "hi": "फ़ाइल हैश बाहरी थ्रेट इंटेलिजेंस में शून्य पहचान के साथ मिला। शून्य पहचान सुरक्षा की गारंटी नहीं है; संदेह होने पर पूर्ण स्टैटिक जांच के लिए अपलोड करें।",
        "mr": "बाह्य थ्रेट इंटेलिजन्समध्ये फाइल हॅशवर शून्य धोके आढळले. शून्य धोके म्हणजे फाइल सुरक्षित असल्याची हमी नाही; शंका असल्यास पूर्ण स्टॅटिक तपासणीसाठी अपलोड करा.",
    },
    "hash_unknown_susp": {
        "en": "File hash is unknown to external threat intelligence.",
        "hi": "यह फ़ाइल हैश बाहरी थ्रेट इंटेलिजेंस में अज्ञात है।",
        "mr": "हा फाइल हॅश बाह्य थ्रेट इंटेलिजन्समध्ये अज्ञात आहे.",
    },
    "hash_unknown_privacy": {
        "en": "This file hash is not present in external threat intelligence (or external lookup is unavailable). No file contents have been uploaded externally. Explicit consent is required before sending the file to an external scanner.",
        "hi": "यह फ़ाइल हैश बाहरी थ्रेट इंटेलिजेंस में उपलब्ध नहीं है (या बाहरी सेवा उपलब्ध नहीं है)। फ़ाइल की कोई सामग्री बाहर नहीं भेजी गई है। बाहरी स्कैन के लिए आपकी स्पष्ट अनुमति आवश्यक है।",
        "mr": "हा फाइल हॅश बाह्य थ्रेट इंटेलिजन्समध्ये उपलब्ध नाही (किंवा बाह्य सेवा उपलब्ध नाही). फाइलमधील कोणताही मजकूर बाहेर पाठवलेला नाही. बाह्य स्कॅनसाठी स्पष्ट संमती आवश्यक आहे.",
    },
    "hash_ai_summary": {
        "en": "Hash-only pre-check completed without uploading file bytes.",
        "hi": "फ़ाइल अपलोड किए बिना केवल हैश-आधारित प्रारंभिक जांच पूरी हुई।",
        "mr": "फाइल अपलोड न करता केवळ हॅश-आधारित प्राथमिक तपासणी पूर्ण झाली.",
    },
    "file_rec_do_not_open": {
        "en": "Do not open, execute, or install this file.",
        "hi": "इस फ़ाइल को न खोलें, न चलाएं और न ही इंस्टॉल करें।",
        "mr": "ही फाइल उघडू नका, चालवू नका किंवा इन्स्टॉल करू नका.",
    },
    "file_rec_no_apk_chat": {
        "en": "Never install APKs shared via chat links or unknown senders.",
        "hi": "चैट लिंक या अनजान प्रेषकों द्वारा भेजी गई APK फ़ाइलें कभी इंस्टॉल न करें।",
        "mr": "चॅट लिंक किंवा अनोळखी व्यक्तींनी पाठवलेल्या APK फाइल्स कधीही इन्स्टॉल करू नका.",
    },
    "file_rec_delete": {
        "en": "Delete the file and block the sender if unexpected.",
        "hi": "यदि फ़ाइल अनपेक्षित है, तो उसे हटाएं और प्रेषक को ब्लॉक करें।",
        "mr": "फाइल अनपेक्षित असल्यास ती हटवा आणि पाठवणाऱ्याला ब्लॉक करा.",
    },
    "file_rec_review_consent": {
        "en": "Review local findings before deciding whether to grant external scan consent.",
        "hi": "बाहरी स्कैन की अनुमति देने से पहले स्थानीय जांच के निष्कर्ष देखें।",
        "mr": "बाह्य स्कॅनची संमती देण्यापूर्वी स्थानिक तपासणीचे निष्कर्ष तपासा.",
    },
    "file_rec_verified_senders": {
        "en": "Only open files from verified, expected senders.",
        "hi": "केवल सत्यापित और अपेक्षित प्रेषकों से प्राप्त फ़ाइलें ही खोलें।",
        "mr": "केवळ प्रमाणित आणि अपेक्षित पाठवणाऱ्यांकडून आलेल्या फाइल्सच उघडा.",
    },
    "file_rec_low_caution": {
        "en": "Even with low static risk, verify the sender before opening.",
        "hi": "कम स्टैटिक जोखिम होने पर भी फ़ाइल खोलने से पहले प्रेषक की पुष्टि करें।",
        "mr": "कमी स्टॅटिक धोका असला तरीही फाइल उघडण्यापूर्वी पाठवणाऱ्याची खात्री करा.",
    },
    "file_privacy_no_consent": {
        "en": "File hash is not indexed in external threat intelligence. Local static inspection completed without sending file bytes externally. Enable external upload consent to submit this file for multi-engine scanning.",
        "hi": "फ़ाइल हैश बाहरी थ्रेट इंटेलिजेंस में मौजूद नहीं है। फ़ाइल बाहर भेजे बिना स्थानीय स्टैटिक जांच पूरी हो गई है। मल्टी-इंजन स्कैन के लिए बाहरी अपलोड अनुमति सक्षम करें।",
        "mr": "फाइल हॅश बाह्य थ्रेट इंटेलिजन्समध्ये नोंदलेला नाही. फाइल बाहेर न पाठवता स्थानिक स्टॅटिक तपासणी पूर्ण झाली आहे. मल्टी-इंजिन स्कॅनसाठी बाह्य अपलोड संमती सक्षम करा.",
    },
    "file_privacy_unconfigured": {
        "en": "Local static inspection completed. External multi-engine lookup is not configured.",
        "hi": "स्थानीय स्टैटिक जांच पूरी हुई। बाहरी मल्टी-इंजन जांच कॉन्फ़िगर नहीं है।",
        "mr": "स्थानिक स्टॅटिक तपासणी पूर्ण झाली. बाह्य मल्टी-इंजिन तपासणी कॉन्फिगर केलेली नाही.",
    },
    "file_scanner_skipped_note": {
        "en": "External file upload skipped because external_upload_consent is false. Zero detections do not guarantee safety.",
        "hi": "बाहरी अपलोड अनुमति न होने के कारण बाहरी स्कैन छोड़ दिया गया। शून्य पहचान सुरक्षा की गारंटी नहीं है।",
        "mr": "बाह्य अपलोड संमती नसल्याने बाह्य स्कॅन वगळले गेले. शून्य आढळल्यास सुरक्षिततेची हमी मिळत नाही.",
    },
    "file_ai_summary": {
        "en": "Local static inspection rated this {file_type} file as {risk_label} ({score}/100).",
        "hi": "स्थानीय स्टैटिक जांच ने इस {file_type} फ़ाइल को {risk_label} ({score}/100) आंका है।",
        "mr": "स्थानिक स्टॅटिक तपासणीने या {file_type} फाइलला {risk_label} ({score}/100) ठरवले आहे.",
    },
    "file_ai_clean_reasoning": {
        "en": "No dangerous static structures were identified, though zero detections do not guarantee safety.",
        "hi": "कोई खतरनाक स्टैटिक संरचना नहीं मिली, हालांकि शून्य पहचान सुरक्षा की गारंटी नहीं देता।",
        "mr": "कोणतीही धोकादायक स्टॅटिक रचना आढळली नाही, तरीही शून्य आढळल्यास सुरक्षिततेची हमी मिळत नाही.",
    },
    "file_explanation": {
        "en": "{file_type} file '{filename}' assessed as {risk_label} ({score}/100). {detail}",
        "hi": "{file_type} फ़ाइल '{filename}' का मूल्यांकन {risk_label} ({score}/100) के रूप में हुआ। {detail}",
        "mr": "{file_type} फाइल '{filename}' चे मूल्यांकन {risk_label} ({score}/100) असे झाले. {detail}",
    },
    "file_explanation_clean": {
        "en": "No static red flags detected, though zero detections do not prove the file is safe.",
        "hi": "कोई स्टैटिक चेतावनी संकेत नहीं मिला, लेकिन शून्य पहचान से फ़ाइल सुरक्षित साबित नहीं होती।",
        "mr": "कोणतेही स्टॅटिक धोक्याचे संकेत आढळले नाहीत, परंतु शून्य आढळल्याने फाइल सुरक्षित आहे हे सिद्ध होत नाही.",
    },
    # Call analyzer strings
    "voice_identity_disclaimer": {
        "en": "Voice or audio characteristics never prove a caller's identity; always verify independently via official channels.",
        "hi": "आवाज़ या ऑडियो विशेषताएँ कभी भी कॉलर की असली पहचान साबित नहीं करतीं; हमेशा आधिकारिक माध्यम से स्वतंत्र पुष्टि करें।",
        "mr": "आवाज किंवा ऑडिओ वैशिष्ट्ये कधीही कॉल करणाऱ्याची खरी ओळख सिद्ध करत नाहीत; नेहमी अधिकृत माध्यमातून स्वतंत्र खात्री करा.",
    },
    "call_privacy_no_consent": {
        "en": "Audio file was validated locally without transmitting audio externally. Grant external consent to send this recording for speech transcription and transcript analysis.",
        "hi": "ऑडियो फ़ाइल की स्थानीय स्तर पर जांच की गई और कोई ऑडियो बाहर नहीं भेजा गया। ट्रांसक्रिप्शन और विश्लेषण के लिए बाहरी अनुमति प्रदान करें।",
        "mr": "ऑडिओ फाइलची स्थानिक पातळीवर तपासणी झाली असून ऑडिओ बाहेर पाठवलेला नाही. ट्रान्सक्रिप्शन आणि विश्लेषणासाठी बाह्य संमती द्या.",
    },
    "call_transcription_unavailable": {
        "en": "External speech transcription service is not configured; no transcript was generated.",
        "hi": "बाहरी ऑडियो ट्रांसक्रिप्शन सेवा कॉन्फ़िगर नहीं है; कोई ट्रांसक्रिप्ट तैयार नहीं किया गया।",
        "mr": "बाह्य ऑडिओ ट्रान्सक्रिप्शन सेवा कॉन्फिगर केलेली नाही; कोणताही ट्रान्सक्रिप्ट तयार केला गेला नाही.",
    },
    "call_transcription_failed": {
        "en": "External audio transcription failed; no transcript was generated.",
        "hi": "बाहरी ऑडियो ट्रांसक्रिप्शन विफल रहा; कोई ट्रांसक्रिप्ट तैयार नहीं किया गया।",
        "mr": "बाह्य ऑडिओ ट्रान्सक्रिप्शन अयशस्वी झाले; कोणताही ट्रान्सक्रिप्ट तयार केला गेला नाही.",
    },
    "call_unsaved_pressure": {
        "en": "Unsaved caller exhibits social-engineering pressure.",
        "hi": "असहेजे गए (अनजान) कॉलर द्वारा सोशल-इंजीनियरिंग दबाव देखा गया है।",
        "mr": "सेव्ह न केलेल्या (अनोळखी) कॉलरकडून सोशल-इंजिनीअरिंग दबाव दिसून येत आहे.",
    },
    "call_ai_no_transcript": {
        "en": "Call audio metadata extracted, but speech transcription did not run or was unavailable.",
        "hi": "कॉल ऑडियो का मेटाडेटा निकाला गया, लेकिन ट्रांसक्रिप्शन चलाया नहीं गया या उपलब्ध नहीं था।",
        "mr": "कॉल ऑडिओचा मेटाडेटा काढण्यात आला, परंतु ट्रान्सक्रिप्शन चालवले गेले नाही किंवा उपलब्ध नव्हते.",
    },
    "call_ai_transcript_summary": {
        "en": "Transcript analysis assessed call risk as {risk_label} ({score}/100).",
        "hi": "ट्रांसक्रिप्ट विश्लेषण ने कॉल जोखिम को {risk_label} ({score}/100) आंका है।",
        "mr": "ट्रान्सक्रिप्ट विश्लेषणाने कॉलचा धोका {risk_label} ({score}/100) ठरवला आहे.",
    },
    "call_ai_clean_reasoning": {
        "en": "No social-engineering phrases matched in available text.",
        "hi": "उपलब्ध पाठ में कोई सोशल-इंजीनियरिंग वाक्यांश नहीं मिला।",
        "mr": "उपलब्ध मजकुरात कोणतेही सोशल-इंजिनीअरिंग वाक्य आढळले नाही.",
    },
    "call_scanner_note": {
        "en": "Audio container checks validate format only and cannot verify caller identity.",
        "hi": "ऑडियो कंटेनर जांच केवल फ़ाइल प्रारूप की पुष्टि करती है और कॉलर की पहचान सत्यापित नहीं कर सकती।",
        "mr": "ऑडिओ कंटेनर तपासणी केवळ फाइल स्वरूप तपासते आणि कॉल करणाऱ्याची ओळख पटवू शकत नाही.",
    },
    "call_rec_hangup": {
        "en": "Hang up or cease communication with the caller immediately.",
        "hi": "तुरंत कॉल काटें और कॉलर से संपर्क बंद करें।",
        "mr": "तात्काळ कॉल कट करा आणि कॉल करणाऱ्याशी संवाद बंद करा.",
    },
    "call_rec_no_otp_apps": {
        "en": "Never share OTPs, banking PINs, or install remote-access apps requested during a call.",
        "hi": "कॉल के दौरान मांगे गए OTP, बैंकिंग PIN साझा न करें और न ही कोई रिमोट-एक्सेस ऐप इंस्टॉल करें।",
        "mr": "कॉलदरम्यान मागितलेले OTP, बँकिंग PIN शेअर करू नका आणि कोणतेही रिमोट-अ‍ॅक्सेस अ‍ॅप इन्स्टॉल करू नका.",
    },
    "call_rec_official_number": {
        "en": "Call the organization's official published number independently to verify.",
        "hi": "पुष्टि के लिए संगठन के आधिकारिक प्रकाशित नंबर पर स्वयं कॉल करें।",
        "mr": "खात्री करण्यासाठी संस्थेच्या अधिकृत प्रसिद्ध क्रमांकावर स्वतः कॉल करा.",
    },
    "call_rec_inconclusive_verify": {
        "en": "Verify the caller's identity through an independent official contact number.",
        "hi": "किसी स्वतंत्र आधिकारिक संपर्क नंबर के माध्यम से कॉलर की पहचान सत्यापित करें।",
        "mr": "स्वतंत्र अधिकृत संपर्क क्रमांकाद्वारे कॉल करणाऱ्याची ओळख तपासा.",
    },
    "call_rec_consent_note": {
        "en": "Enable external transcription consent only if you are comfortable submitting the recording.",
        "hi": "केवल तभी बाहरी ट्रांसक्रिप्शन अनुमति दें जब आप रिकॉर्डिंग भेजने के लिए सहज हों।",
        "mr": "जर तुम्ही रेकॉर्डिंग पाठवण्यास सहमत असाल तरच बाह्य ट्रान्सक्रिप्शन संमती द्या.",
    },
    "call_rec_low_caution": {
        "en": "Remember that caller ID and voice alone never prove identity; verify unexpected requests independently.",
        "hi": "याद रखें कि केवल कॉलर आईडी और आवाज़ पहचान साबित नहीं करते; अनपेक्षित अनुरोधों की स्वतंत्र जांच करें।",
        "mr": "लक्षात ठेवा की केवळ कॉलर आयडी आणि आवाज ओळख सिद्ध करत नाहीत; अनपेक्षित विनंत्यांची स्वतंत्र खात्री करा.",
    },
    "call_explanation_no_transcript": {
        "en": "Call recording '{filename}' validated ({fmt}, {dur}s). {detail}",
        "hi": "कॉल रिकॉर्डिंग '{filename}' सत्यापित ({fmt}, {dur}s)। {detail}",
        "mr": "कॉल रेकॉर्डिंग '{filename}' तपासले ({fmt}, {dur}s). {detail}",
    },
    "call_explanation_with_transcript": {
        "en": "Call recording '{filename}' assessed as {risk_label} ({score}/100). {detail}",
        "hi": "कॉल रिकॉर्डिंग '{filename}' का मूल्यांकन {risk_label} ({score}/100) के रूप में हुआ। {detail}",
        "mr": "कॉल रेकॉर्डिंग '{filename}' चे मूल्यांकन {risk_label} ({score}/100) असे झाले. {detail}",
    },
    "call_explanation_clean_detail": {
        "en": "No strong fraud indicators matched in the transcript.",
        "hi": "ट्रांसक्रिप्ट में कोई बड़ा धोखाधड़ी संकेत नहीं मिला।",
        "mr": "ट्रान्सक्रिप्टमध्ये कोणतेही मोठे फसवणुकीचे संकेत आढळले नाहीत.",
    },
    # Threat intelligence correlation strings
    "corr_attribution_disclaimer": {
        "en": "Shared indicators or similar wording do not prove the same threat actor is responsible; correlation reflects overlapping technical or contextual observables only.",
        "hi": "साझा संकेत या समान शब्दावली यह साबित नहीं करती कि एक ही अपराधी जिम्मेदार है; सहसंबंध केवल समान तकनीकी या संदर्भ संकेतों को दर्शाता है।",
        "mr": "सामायिक संकेत किंवा सारखे शब्दप्रयोग यामुळे एकच गुन्हेगार जबाबदार आहे असे सिद्ध होत नाही; सहसंबंध केवळ समान तांत्रिक किंवा संदर्भ संकेतांवर आधारित आहे.",
    },
    "corr_ev_hash": {
        "en": "Exact file SHA-256 hash match: {items}",
        "hi": "सटीक फ़ाइल SHA-256 हैश मेल खाता है: {items}",
        "mr": "अचूक फाइल SHA-256 हॅश जुळला: {items}",
    },
    "corr_ev_url": {
        "en": "Shared URL(s): {items}",
        "hi": "साझा URL: {items}",
        "mr": "सामायिक URL: {items}",
    },
    "corr_ev_phone": {
        "en": "Shared phone number(s): {items}",
        "hi": "साझा फ़ोन नंबर: {items}",
        "mr": "सामायिक फोन नंबर: {items}",
    },
    "corr_ev_email": {
        "en": "Shared email address(es): {items}",
        "hi": "साझा ईमेल पता: {items}",
        "mr": "सामायिक ईमेल पत्ता: {items}",
    },
    "corr_ev_payment": {
        "en": "Shared payment ID(s): {items}",
        "hi": "साझा भुगतान आईडी: {items}",
        "mr": "सामायिक पेमेंट आयडी: {items}",
    },
    "corr_ev_domain": {
        "en": "Shared domain(s): {items}",
        "hi": "साझा डोमेन: {items}",
        "mr": "सामायिक डोमेन: {items}",
    },
    "corr_ev_org": {
        "en": "Same impersonated organization(s): {items}",
        "hi": "समान प्रतिरूपित संगठन: {items}",
        "mr": "समान तोतयागिरी केलेली संस्था: {items}",
    },
}


def t(lang: str, key: str, **kwargs: Any) -> str:
    """Translate a message key into normalized language ('en', 'hi', or 'mr')."""
    norm = normalize_language(lang)
    entry = STRINGS.get(key, {})
    template = entry.get(norm) or entry.get("en") or key
    if kwargs:
        return template.format(**kwargs)
    return template
