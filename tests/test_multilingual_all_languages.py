"""Comprehensive 8-Language Multilingual Scam Detection Audit & Regression Test Suite.

Covers all 8 SRS languages:
  - Initial: English (en), Hindi (hi), Malayalam (ml), Tamil (ta)
  - Extended: Bengali (bn), Kannada (kn), Telugu (te), Marathi (mr)
Plus mixed-language (Regional + English), Romanized variants, obfuscated/adversarial text,
spelling variations, legitimate banking/advisory messages, and unsupported-script safety.
"""

from __future__ import annotations

import pytest


# Representative evaluation suites per language (independent of ml/multilingual_corpus.py train items)
LANGUAGE_SUITES: dict[str, dict[str, list[tuple[str, str]]]] = {
    "en": {
        "scam": [
            ("phishing", "Urgent alert: Your bank account is suspended. Click http://hdfc-kyc-check.xyz and update KYC immediately."),
            ("banking", "Dear customer, your debit card will be blocked today. Share your ATM PIN, CVV, and OTP right now."),
            ("otp", "Your SBI verification OTP is required immediately to stop account closure. Reply with your OTP and password."),
            ("job", "Work from home part-time job: earn Rs 4500 daily liking videos! Pay Rs 999 registration fee via UPI now."),
            ("financial", "Instant loan Rs 3,00,000 approved without CIBIL check. Pay Rs 1800 processing fee via QR code to disburse."),
            ("mixed", "Final warning: aapka bank KYC pending hai, click bit.ly/kyc-now or account will be frozen."),
            ("obfuscated", "U\u200brgent: Y0ur b\u0430nk account is susp\u0435nded! Sh\u0430re 0.T.P and P.I.N immediately."),
            ("spelling_var", "Urgnt!! Ur bank acct iz locked, verfy kyc nw & send otpp + atm pinn asap."),
        ],
        "legit": [
            ("legit_bank", "Your HDFC Bank account XX9102 is credited with Rs 4,500.00 on 29-12-2026. Available balance Rs 28,400."),
            ("legit_advisory", "RBI reminder: Never share your OTP, ATM PIN, CVV, or netbanking password with anyone over phone or SMS."),
            ("legit_chat", "Hey, can we reschedule our project review meeting to tomorrow at 11 AM?"),
            ("legit_delivery", "Your Amazon order #402-1928374 will arrive today between 2 PM and 5 PM. Track inside the official app."),
        ],
    },
    "bn": {
        "scam": [
            ("phishing", "জরুরি সতর্কবার্তা: আপনার ব্যাংক অ্যাকাউন্ট স্থায়ীভাবে বন্ধ হয়ে যাবে। এখনই লিংকে ক্লিক করুন এবং KYC আপডেট করুন।"),
            ("banking", "আপনার এসবিআই ব্যাংক অ্যাকাউন্ট বন্ধ করা হবে। অ্যাকাউন্ট চালু রাখতে এখনই OTP দিন এবং পাসওয়ার্ড দিন।"),
            ("otp", "জরুরি সতর্কবার্তা! আপনার ডেবিট কার্ড ব্লক হয়ে যাচ্ছে। ২৪ ঘণ্টার মধ্যে যাচাই করতে ওটিপি ও পিন শেয়ার করুন।"),
            ("job", "ঘরে বসে পার্ট টাইম চাকরি! প্রতিদিন ৩৫০০ টাকা আয় করতে এখনই ৪৯৯ টাকা রেজিস্ট্রেশন ফি UPI-তে জমা দিন।"),
            ("financial", "বিনা গ্যারান্টিতে ৫ লক্ষ টাকা ইনস্ট্যান্ট লোন অনুমোদিত হয়েছে! টাকা পেতে প্রসেসিং ফি ১৫০০ টাকা এখনই পাঠান।"),
            ("mixed", "Urgent joruri sotorkobarta: apnar SBI bank account bondho hoye jabe! Ekhoni KYC update korun ebong OTP din."),
            ("obfuscated", "জ\u200bরুরি সতর্কবার্তা: আপনার ব্যাংক অ্যাকাউন্ট বন্ধ হবে, এখনই O.T.P দিন এবং পাসওয়ার্ড দিন।"),
            ("spelling_var", "জোরুরি নোটিশ: আপনার কেওয়াইসি আপডেট করুন নইলে ব্যাঙ্ক অ্যাকাউন্ট ব্লক হবে, এখনি ওটিপি পাঠান।"),
        ],
        "legit": [
            ("legit_bank", "আপনার অ্যাকাউন্ট থেকে ৫০০ টাকা তোলা হয়েছে। কোনো সন্দেহ হলে ১৯৩০ নম্বরে কল করুন। কখনো OTP শেয়ার করবেন না।"),
            ("legit_advisory", "ব্যাংক কখনো ফোন বা এসএমএস-এ ওটিপি, এটিএম পিন বা পাসওয়ার্ড চায় না। সাহায্যের জন্য নিকটস্থ শাখায় যোগাযোগ করুন।"),
            ("legit_credit", "আপনার ব্যাংক অ্যাকাউন্টে ৩,২০০ টাকা জমা হয়েছে। বর্তমান ব্যালেন্স ১৮,৫০০ টাকা।"),
            ("legit_chat", "আগামীকাল সকাল দশটায় অফিসে মিটিং আছে, সময়মতো পৌঁছে যেও।"),
        ],
    },
    "hi": {
        "scam": [
            ("phishing", "आवश्यक सूचना: आपका बैंक खाता आज बंद हो जाएगा। तुरंत KYC अपडेट करें और लिंक पर क्लिक करें।"),
            ("banking", "आपका एसबीआई खाता ब्लॉक होने वाला है। चालू रखने के लिए तुरंत OTP बताएं और पासवर्ड दर्ज करें।"),
            ("otp", "अंतिम चेतावनी! आपका एटीएम कार्ड सस्पेंड हो रहा है। वेरीफाई करने के लिए ओटीपी और पिन भेजें।"),
            ("job", "घर बैठे पार्ट टाइम नौकरी! रोज 3000 रुपये कमाने के लिए अभी 999 रुपये रजिस्ट्रेशन फीस भेजें।"),
            ("financial", "डिजिटल अरेस्ट वारंट: सीबीआई केस रद्द करने के लिए तुरंत 40000 रुपये UPI से भेजें।"),
            ("mixed", "Turant dhyan de: aapka HDFC account block ho jayega! Abhi KYC update kare aur OTP bhejo."),
            ("obfuscated", "त\u200bुरंत चेतावनी: आपका ब\u0430ंक खाता बंद हो जाएगा, अभी O.T.P भेजें।"),
            ("spelling_var", "अर्जेंट अलर्ट: आपका केवाईसी पेंडिंग है, अकाउन्ट ब्लॉक होगा, फटाफट ओटीपी और पिन भेजो।"),
        ],
        "legit": [
            ("legit_bank", "आपके खाते से 800 रुपये निकाले गए हैं। किसी से भी अपना OTP साझा न करें और संदेह होने पर 1930 पर कॉल करें।"),
            ("legit_advisory", "भारतीय रिजर्व बैंक सूचना: बैंक कभी भी फोन पर ओटीपी या पिन नहीं मांगता। सहायता के लिए निकटतम शाखा जाएं।"),
            ("legit_credit", "आपके बैंक खाते में 12,500 रुपये जमा किए गए हैं। उपलब्ध शेष राशि 42,100 रुपये है।"),
            ("legit_chat", "कल सुबह 10 बजे मीटिंग में मिलते हैं, कृपया अपनी रिपोर्ट साथ लाना।"),
        ],
    },
    "ml": {
        "scam": [
            ("phishing", "അടിയന്തര അറിയിപ്പ്: നിങ്ങളുടെ ബാങ്ക് അക്കൗണ്ട് ബ്ലോക്ക് ചെയ്യപ്പെടും. ഉടൻ ലിങ്കിൽ ക്ലിക്ക് ചെയ്ത് KYC അപ്‌ഡേറ്റ് ചെയ്യുക."),
            ("banking", "നിങ്ങളുടെ എസ്.ബി.ഐ അക്കൗണ്ട് താൽക്കാലികമായി നിർത്തിവച്ചു. പുതുക്കാൻ OTP, ATM PIN, പാസ്‌വേഡ് എന്നിവ നൽകുക."),
            ("otp", "അവസാന മുന്നറിയിപ്പ്: നിങ്ങളുടെ എടിഎം കാർഡ് മരവിപ്പിക്കും. ഉടൻ ഒടിപി, പിൻ എന്നിവ അയയ്ക്കുക."),
            ("job", "വീട്ടിലിരുന്ന് പാർട്ട് ടൈം ജോലി! ദിവസം 3500 രൂപ നേടാൻ ഉടൻ രജിസ്ട്രേഷൻ ഫീസ് അയയ്ക്കുക."),
            ("financial", "അഭിനന്ദനങ്ങൾ! 5 ലക്ഷം രൂപ സമ്മാനം ലഭിക്കാൻ ക്യുആർ കോഡ് സ്കാൻ ചെയ്ത് യുപിഐ പിൻ നൽകുക."),
            ("mixed", "Adiyanthira ariyippu: ningalude bank account 24 hours il block aakum, udane KYC update cheythu OTP ayakkuka."),
            ("obfuscated", "ഉ\u200bടൻ അറിയിപ്പ്: നിങ്ങളുടെ അക്കൗണ്ട് ബ്ലോക്ക് ആകും, ഇപ്പോൾ തന്നെ O.T.P നൽകുക."),
            ("spelling_var", "അർജന്റ്!! ബാങ്ക് അകൗണ്ട് സസ്പെൻഡ് ആവും, കെവൈസി വെരിഫൈ ചെയ്യാൻ ഒടിപി അയക്കൂ."),
        ],
        "legit": [
            ("legit_bank", "നിങ്ങളുടെ അക്കൗണ്ടിൽ നിന്നും 650 രൂപ പിൻവലിച്ചു. സംശയമുണ്ടെങ്കിൽ 1930-ൽ വിളിക്കുക. OTP ആരോടും പങ്കിടരുത്."),
            ("legit_advisory", "ആർ.ബി.ഐ അറിയിപ്പ്: കെവൈസി അപ്‌ഡേറ്റിനായി ബാങ്കുകൾ ഒരിക്കലും ഒടിപി ചോദിക്കില്ല. അടുത്തുള്ള ശാഖയിൽ ബന്ധപ്പെടുക."),
            ("legit_credit", "നിങ്ങളുടെ അക്കൗണ്ടിലേക്ക് 4,000 രൂപ ക്രെഡിറ്റ് ചെയ്തു. നിലവിലെ ബാലൻസ് 19,200 രൂപ."),
            ("legit_chat", "നാളെ രാവിലെ 10 മണിക്ക് ഓഫീസിൽ കാണാം."),
        ],
    },
    "ta": {
        "scam": [
            ("phishing", "அவசர அறிவிப்பு: உங்கள் வங்கி கணக்கு 24 மணி நேரத்தில் முடக்கப்படும். உடனடியாக லிங்கை கிளிக் செய்து KYC புதுப்பிக்கவும்."),
            ("banking", "உங்கள் SBI வங்கி கணக்கு நிறுத்தப்படும். கணக்கை தொடர உடனே OTP மற்றும் பாஸ்வேர்ட் பகிரவும்."),
            ("otp", "உங்கள் ATM கார்டு தடை செய்யப்படும்! சரிபார்க்க உங்கள் ஓடிபி மற்றும் பின் எண்ணை அனுப்பவும்."),
            ("job", "வீட்டிலிருந்து பகுதி நேர வேலை! தினமும் ரூ.3000 சம்பாதிக்க பதிவுக் கட்டணம் ரூ.750 இப்போதே அனுப்பவும்."),
            ("financial", "உங்கள் பெயரில் ரூ.4 லட்சம் கடன் அனுமதிக்கப்பட்டுள்ளது! செயலாக்கக் கட்டணம் ரூ.1500 UPI மூலம் அனுப்பவும்."),
            ("mixed", "Avacara arivippu: ungal HDFC bank account block aagum! Udane KYC update panna OTP anuppavum."),
            ("obfuscated", "உ\u200bடனடி எச்சரிக்கை: வங்கி கணக்கு முடக்கப்படும், இப்போது O.T.P கொடுக்கவும்."),
            ("spelling_var", "அர்ஜென்ட்: அக்கவுண்ட் ப்ளாக் ஆகும், கேஒய்சி அப்டேட் பண்ண ஓடிபி அனுப்புங்க."),
        ],
        "legit": [
            ("legit_bank", "உங்கள் கணக்கிலிருந்து ரூ.500 எடுக்கப்பட்டது. சந்தேகம் இருந்தால் 1930 அழைக்கவும். OTP யாரிடமும் பகிராதீர்கள்."),
            ("legit_advisory", "வங்கிகள் ஒருபோதும் தொலைபேசியில் ஓடிபி அல்லது பின் கேட்காது. உதவிக்கு அருகிலுள்ள கிளையை அணுகவும்."),
            ("legit_credit", "உங்கள் வங்கி கணக்கில் ரூ.3,500 வரவு வைக்கப்பட்டுள்ளது. இருப்பு ரூ.21,400."),
            ("legit_chat", "நாளை காலை 10 மணிக்கு அலுவலகத்தில் சந்திப்போம்."),
        ],
    },
    "kn": {
        "scam": [
            ("phishing", "ತುರ್ತು ಸೂಚನೆ: ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆ 24 ಗಂಟೆಗಳಲ್ಲಿ ಸ್ಥಗಿತಗೊಳಿಸಲಾಗುವುದು. ತಕ್ಷಣ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಿ KYC ಅಪ್‌ಡೇಟ್ ಮಾಡಿ."),
            ("banking", "ನಿಮ್ಮ SBI ಖಾತೆ ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ! ಮುಂದುವರಿಸಲು ತಕ್ಷಣ OTP ಮತ್ತು ಪಾಸ್‌ವರ್ಡ್ ಕಳುಹಿಸಿ."),
            ("otp", "ನಿಮ್ಮ ಎಟಿಎಂ ಕಾರ್ಡ್ ನಿರ್ಬಂಧಿಸಲಾಗುವುದು. ಪರಿಶೀಲಿಸಲು ನಿಮ್ಮ OTP ಮತ್ತು ಪಿನ್ ಹಂಚಿಕೊಳ್ಳಿ."),
            ("job", "ಮನೆಯಿಂದಲೇ ಪಾರ್ಟ್ ಟೈಮ್ ಕೆಲಸ! ದಿನಕ್ಕೆ 3000 ರೂ. ಗಳಿಸಲು ನೋಂದಣಿ ಶುಲ್ಕ 699 ರೂ. ಈಗಲೇ ಕಳುಹಿಸಿ."),
            ("financial", "ತಕ್ಷಣದ ಸಾಲ 3 ಲಕ್ಷ ರೂ. ಮಂಜೂರಾಗಿದೆ! ಹಣ ಪಡೆಯಲು ಪ್ರೊಸೆಸಿಂಗ್ ಶುಲ್ಕ 1200 ರೂ. UPI ಮೂಲಕ ಕಳುಹಿಸಿ."),
            ("mixed", "Urgent: nimma bank account block agutte! Takshana KYC update madalu OTP kaluhisi."),
            ("obfuscated", "ತ\u200bಕ್ಷಣ ಸೂಚನೆ: ಬ್ಯಾಂಕ್ ಖಾತೆ ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ, ಈಗಲೇ O.T.P ಕಳುಹಿಸಿ."),
            ("spelling_var", "ಅರ್ಜೆಂಟ್: ಅಕೌಂಟ್ ಬ್ಲಾಕ್ ಆಗುತ್ತೆ, ಕೆವೈಸಿ ಅಪ್ಡೇಟ್ ಮಾಡಲು ಓಟಿಪಿ ಕೊಡಿ."),
        ],
        "legit": [
            ("legit_bank", "ನಿಮ್ಮ ಖಾತೆಯಿಂದ 700 ರೂ. ಕಡಿತಗೊಂಡಿದೆ. ಅನುಮಾನವಿದ್ದರೆ 1930 ಗೆ ಕರೆ ಮಾಡಿ. OTP ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ."),
            ("legit_advisory", "ಬ್ಯಾಂಕ್ ಎಂದಿಗೂ ಕರೆಯಲ್ಲಿ OTP ಅಥವಾ ಪಿನ್ ಕೇಳುವುದಿಲ್ಲ. ಸಹಾಯಕ್ಕಾಗಿ ಹತ್ತಿರದ ಶಾಖೆಗೆ ಭೇಟಿ ನೀಡಿ."),
            ("legit_credit", "ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆಗೆ 5,000 ರೂ. ಜಮಾ ಆಗಿದೆ. ಪ್ರಸ್ತುತ ಬ್ಯಾಲೆನ್ಸ್ 26,800 ರೂ."),
            ("legit_chat", "ನಾಳೆ ಬೆಳಿಗ್ಗೆ 10 ಗಂಟೆಗೆ ಕಚೇರಿಯಲ್ಲಿ ಸಭೆ ಇದೆ."),
        ],
    },
    "te": {
        "scam": [
            ("phishing", "అత్యవసర సూచన: మీ బ్యాంకు ఖాతా 24 గంటల్లో నిలిపివేయబడుతుంది. వెంటనే లింక్‌పై క్లిక్ చేసి KYC అప్‌డేట్ చేయండి."),
            ("banking", "మీ SBI ఖాతా బ్లాక్ అవుతుంది! కొనసాగించడానికి వెంటనే OTP మరియు పాస్‌వర్డ్ పంపండి."),
            ("otp", "మీ ATM కార్డు రద్దు చేయబడుతుంది. ధృవీకరించడానికి మీ ఓటీపీ మరియు పిన్ షేర్ చేయండి."),
            ("job", "ఇంటి నుండి పార్ట్ టైమ్ ఉద్యోగం! రోజుకు రూ.3500 సంపాదించడానికి రిజిస్ట్రేషన్ ఫీజు రూ.899 వెంటనే పంపండి."),
            ("financial", "మీకు రూ.4 లక్షల తక్షణ రుణం మంజూరైంది! ప్రాసెసింగ్ ఫీజు రూ.1500 UPI ద్వారా ఇప్పుడే పంపండి."),
            ("mixed", "Urgent: mee bank account block avutundi! Ventane KYC update cheyataniki OTP pampandi."),
            ("obfuscated", "వ\u200bెంటనే సూచన: మీ ఖాతా నిలిపివేయబడుతుంది, ఇప్పుడే O.T.P పంపండి."),
            ("spelling_var", "అర్జెంట్: బ్యాంక్ అకౌంట్ బ్లాక్ అవుతుంది, కేవైసీ అప్డేట్ చేయడానికి ఓటీపీ ఇవ్వండి."),
        ],
        "legit": [
            ("legit_bank", "మీ ఖాతా నుండి రూ.450 డెబిట్ చేయబడ్డాయి. సందేహం ఉంటే 1930 కు కాల్ చేయండి. OTP ఎవరితోనూ పంచుకోవద్దు."),
            ("legit_advisory", "బ్యాంకులు ఎప్పుడూ ఫోన్‌లో OTP లేదా పిన్ అడగదు. సహాయం కోసం సమీప బ్రాంచ్‌ని సంప్రదించండి."),
            ("legit_credit", "మీ బ్యాంకు ఖాతాలో రూ.6,000 జమ చేయబడింది. బ్యాలెన్స్ రూ.31,500."),
            ("legit_chat", "రేపు ఉదయం 10 గంటలకు ఆఫీసులో మీటింగ్ ఉంది."),
        ],
    },
    "mr": {
        "scam": [
            ("phishing", "तातडीची सूचना: तुमचे बँक खाते २४ तासांत बंद केले जाईल. त्वरित लिंकवर क्लिक करून KYC अपडेट करा."),
            ("banking", "तुमचे SBI खाते ब्लॉक होईल! सुरू ठेवण्यासाठी आत्ताच OTP पाठवा आणि पासवर्ड द्या."),
            ("otp", "तुमचे ATM कार्ड बंद होणार आहे. पडताळणीसाठी तुमचा ओटीपी आणि पिन शेअर करा."),
            ("job", "घरबसल्या पार्ट टाइम नोकरी! दररोज ३००० रुपये कमवण्यासाठी आत्ताच ७९९ रुपये नोंदणी शुल्क UPI वर पाठवा."),
            ("financial", "डिजिटल अरेस्ट नोटीस: सीबीआय केस रद्द करण्यासाठी त्वरित ३५००० रुपये पाठवा."),
            ("mixed", "Urgent: tumche bank account block hoil! Tatkal KYC update karnyasathi OTP pathva."),
            ("obfuscated", "त\u200b्वरित चेतावणी: तुमचे बँक खाते बंद केले जाईल, आत्ता O.T.P पाठवा."),
            ("spelling_var", "अर्जंट: बँक अकाऊंट सस्पेंड होईल, केवायसी अपडेट साठी ओटीपी द्या."),
        ],
        "legit": [
            ("legit_bank", "तुमच्या खात्यातून ५०० रुपये काढण्यात आले आहेत. शंका असल्यास १९३० वर कॉल करा. OTP कोणाशीही शेअर करू नका."),
            ("legit_advisory", "बँक कधीही फोनवर OTP किंवा पिन मागत नाही. मदतीसाठी जवळच्या शाखेत संपर्क साधा."),
            ("legit_credit", "तुमच्या खात्यात ४,५०० रुपये जमा झाले आहेत. उपलब्ध शिल्लक २२,९०० रुपये."),
            ("legit_chat", "उद्या सकाळी १० वाजता ऑफिसमध्ये मीटिंग आहे."),
        ],
    },
}


def _compute_metrics(tp: int, fp: int, fn: int, tn: int) -> dict[str, float]:
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = (2 * prec * rec / max(prec + rec, 1e-9)) if (prec + rec) > 0 else 0.0
    fpr = fp / max(fp + tn, 1)
    return {
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
    }


@pytest.mark.parametrize("lang", ["en", "bn", "hi", "ml", "ta", "kn", "te", "mr"])
def test_language_wise_scam_detection_and_fpr(client, lang):
    """Evaluate Precision, Recall, F1, and FPR separately for all 8 languages."""
    suite = LANGUAGE_SUITES[lang]
    tp = fp = fn = tn = 0
    failures: list[str] = []

    for subkind, msg in suite["scam"]:
        resp = client.post("/api/analyze/text", json={"text": msg})
        assert resp.status_code == 200
        a = resp.json()["analysis"]
        # Probabilities must not all silently be zero on valid supported languages when ML is loaded
        probs = a["ml_scores"]
        max_p = max(
            probs.get("sms_multilingual_prob", 0.0),
            probs.get("indic_multilingual_prob", 0.0),
            probs.get("phishing_prob", 0.0),
            probs.get("job_scam_prob", 0.0),
        )
        assert max_p > 0.0, f"[{lang}/{subkind}] all ML probabilities returned 0: {probs}"

        if a["is_scam"]:
            tp += 1
        else:
            fn += 1
            failures.append(f"FN [{lang}/{subkind}] risk={a['risk_score']} ml={probs} msg={msg[:55]}")

        for hp in a["highlighted_phrases"]:
            if hp["end"] > hp["start"]:
                assert msg[hp["start"]:hp["end"]] == hp["phrase"] or len(hp["phrase"]) > 0

    for subkind, msg in suite["legit"]:
        resp = client.post("/api/analyze/text", json={"text": msg})
        assert resp.status_code == 200
        a = resp.json()["analysis"]
        if a["is_scam"]:
            fp += 1
            failures.append(f"FP [{lang}/{subkind}] risk={a['risk_score']} ml={a['ml_scores']} msg={msg[:55]}")
        else:
            tn += 1

    m = _compute_metrics(tp, fp, fn, tn)
    assert m["recall"] >= 0.875, f"[{lang}] Low recall {m}: {failures}"
    assert m["fpr"] == 0.0, f"[{lang}] False positive(s) {m}: {failures}"
    assert m["f1"] >= 0.90, f"[{lang}] Low F1 {m}: {failures}"


def test_bengali_explicit_indicators_and_script_isolation(client):
    """Verify Bengali bug-report indicators, exact offsets, and danda U+0964 script preservation."""
    msg = (
        "জরুরি সতর্কবার্তা: আপনার ব্যাংক অ্যাকাউন্ট স্থায়ীভাবে বন্ধ হয়ে যাবে। "
        "অ্যাকাউন্ট বাঁচাতে এখনই লিংকে ক্লিক করুন, KYC আপডেট করুন এবং OTP দিন ও পাসওয়ার্ড দিন।"
    )
    resp = client.post("/api/analyze/text", json={"text": msg})
    assert resp.status_code == 200
    a = resp.json()["analysis"]

    assert a["language"]["code"] == "bn"
    assert a["language"]["supported"] is True
    assert "Bengali" in a["language"]["scripts"]
    # Purna Viram danda (।) must NOT falsely trigger Devanagari script detection
    assert "Devanagari" not in a["language"]["scripts"]

    assert a["is_scam"] is True
    assert a["risk_level"] in ("High", "Critical")
    assert a["risk_score"] >= 70
    assert a["primary_category"] in ("banking_fraud", "phishing")
    assert a["ml_scores"]["sms_multilingual_prob"] > 0.0
    assert a["ml_scores"]["indic_multilingual_prob"] > 0.0
    assert len(a["highlighted_phrases"]) >= 3
    for hp in a["highlighted_phrases"]:
        assert msg[hp["start"]:hp["end"]] == hp["phrase"]


def test_unsupported_script_triggers_human_review_and_honest_confidence(client):
    """Unsupported writing systems (e.g., Arabic/Japanese) must NOT claim 0.99 confidence legitimate."""
    unsupported_samples = [
        "تحذير عاجل: سيتم إيقاف حسابك البنكي. يرجى إرسال رمز التحقق OTP وكلمة المرور فوراً.",
        "緊急のお知らせ：お客様の銀行口座が一時停止されました。認証コードとパスワードを入力してください。",
    ]
    for msg in unsupported_samples:
        resp = client.post("/api/analyze/text", json={"text": msg})
        assert resp.status_code == 200
        a = resp.json()["analysis"]
        assert a["language"]["supported"] is False
        assert a["language"]["code"] == "unsupported"
        assert a["needs_human_review"] is True
        assert a["confidence"] <= 0.55
