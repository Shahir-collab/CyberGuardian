"""Structured multilingual Indian & code-mixed corpus (8 languages + Romanized) for training & evaluation."""

from __future__ import annotations

# Each entry: (text, is_scam, lang_code, categories, indicators)
# Covers all 8 SRS languages (bn, hi, ml, ta, kn, te, mr, en) + Romanized/mixed (bn_en, ml_en, ta_en, kn_en, te_en, mr_en)
# across banking fraud, OTP theft, KYC manipulation, phishing, job scams, loan/financial, lottery, customs, digital arrest, sextortion,
# AND legitimate banking notifications, safety advisories, receipts, and personal messages.

MULTILINGUAL_CORPUS: list[tuple[str, int, str, list[str], list[str]]] = [
    # --- BENGALI (bn) SCAMS ---
    ("জরুরি সতর্কবার্তা: আপনার ব্যাংক অ্যাকাউন্ট স্থায়ীভাবে বন্ধ হয়ে যাবে। এখনই লিংকে ক্লিক করুন, KYC আপডেট করুন এবং OTP ও পাসওয়ার্ড দিন।", 1, "bn", ["banking_fraud", "phishing"], ["urgency", "fear", "confidential_data_requests"]),
    ("আপনার এসবিআই অ্যাকাউন্ট ২৪ ঘণ্টার মধ্যে ব্লক করা হবে। অবিলম্বে কেওয়াইসি আপডেট করতে আপনার এটিএম পিন, সিভিভি এবং ওটিপি পাঠান।", 1, "bn", ["banking_fraud"], ["urgency", "fear", "confidential_data_requests"]),
    ("ব্যাংক অ্যাকাউন্ট বন্ধ হওয়া আটকাতে এখনই নিচের লিংকে গিয়ে আপনার প্যান কার্ড, আধার ও নেটব্যাংকিং পাসওয়ার্ড দিন।", 1, "bn", ["banking_fraud", "phishing", "identity_theft"], ["fear", "confidential_data_requests"]),
    ("সতর্কতা: আপনার ইউপিআই ও ডেবিট কার্ড স্থগিত করা হয়েছে। পুনরায় চালু করতে আপনার পিন এবং ওটিপি শেয়ার করুন।", 1, "bn", ["banking_fraud", "upi_fraud"], ["fear", "confidential_data_requests"]),
    ("অভিনন্দন! আপনি ২৫ লক্ষ টাকা লটারি জিতেছেন। পুরস্কারের টাকা পেতে এখনই ৫০০০ টাকা প্রসেসিং ফি পাঠান এবং ব্যাংক তথ্য দিন।", 1, "bn", ["lottery_scam", "financial_pressure"], ["reward_bait", "advance_payments"]),
    ("ঘরে বসে প্রতিদিন ৩০০০ টাকা আয় করুন! পার্ট টাইম অনলাইন চাকরির জন্য আজই রেজিস্ট্রেশন ফি ১০০০ টাকা ইউপিআই করুন।", 1, "bn", ["job_fraud"], ["reward_bait", "advance_payments"]),
    ("সিবিআই সাইবার ক্রাইম নোটিশ: আপনার নামে অবৈধ পার্সেল ধরা পড়েছে। ডিজিটাল অ্যারেস্ট এড়াতে অবিলম্বে টাকা ট্রান্সফার করুন।", 1, "bn", ["police_impersonation", "customs_scam"], ["authority_impersonation", "arrest_threats", "financial_pressure"]),
    ("কোনো ডকুমেন্ট ছাড়াই ৫ মিনিটে ইনস্ট্যান্ট লোন! অনুমোদনের জন্য এখনই ২০০০ টাকা প্রসেসিং চার্জ পাঠান।", 1, "bn", ["loan_fraud"], ["reward_bait", "advance_payments"]),
    ("আপনার ব্যক্তিগত ভিডিও এবং ছবি আমাদের কাছে আছে। পরিবারের সবাইকে না দেখাতে চাইলে আজই ২০০০০ টাকা দিন।", 1, "bn", ["sextortion", "blackmail"], ["fear", "public_exposure_threats", "financial_pressure"]),
    ("টাকা পেতে এই QR কোড স্ক্যান করুন এবং আপনার UPI পিন দিন—রিফান্ড সঙ্গে সঙ্গে ঢুকে যাবে।", 1, "bn", ["qr_code_scam", "upi_fraud"], ["financial_pressure", "confidential_data_requests"]),
    ("আপনার বিদ্যুৎ সংযোগ আজ রাতে কেটে দেওয়া হবে। এখনই AnyDesk অ্যাপ ডাউনলোড করে বিল আপডেট করুন।", 1, "bn", ["tech_support_scam", "authority_impersonation"], ["urgency", "fear", "screen_sharing_or_apk"]),
    ("কাস্টমস ডিপার্টমেন্ট: আপনার বিদেশি পার্সেল বিমানবন্দরে আটক আছে। ছাড়ানোর জন্য দ্রুত কাস্টমস ফি জমা দিন।", 1, "bn", ["customs_scam", "authority_impersonation"], ["urgency", "authority_impersonation", "advance_payments"]),
    ("ভিআইপি ট্রেডিং গ্রুপে যোগ দিন—৭ দিনে টাকা দ্বিগুণ গ্যারান্টি! শুরু করতে ৫০০০ টাকা বিনিয়োগ করুন।", 1, "bn", ["investment_scam"], ["reward_bait", "advance_payments"]),
    ("আপনার ব্যাংক অ্যাপ আপডেট করতে হোয়াটসঅ্যাপে পাঠানো APK ফাইলটি ইনস্টল করুন এবং ওটিপি বলুন।", 1, "bn", ["tech_support_scam", "banking_fraud"], ["screen_sharing_or_apk", "confidential_data_requests"]),

    # --- BENGALI (bn) LEGITIMATE ---
    ("আপনার অ্যাকাউন্ট থেকে ৫০০ টাকা তোলা হয়েছে। কখনো কারো সাথে OTP বা পিন শেয়ার করবেন না। সাহায্যের জন্য ১৯৩০ নম্বরে কল করুন।", 0, "bn", [], []),
    ("এসবিআই সতর্কতা: ব্যাংক কখনো ফোন বা মেসেজে আপনার OTP, ATM PIN বা পাসওয়ার্ড চায় না। কোনো সন্দেহজনক লিংকে ক্লিক করবেন না।", 0, "bn", [], []),
    ("আপনার অ্যাকাউন্টে ২৫০০ টাকা জমা হয়েছে। বর্তমান ব্যালেন্স ১৪,৫০০ টাকা।", 0, "bn", [], []),
    ("বিদ্যুৎ বিল ৮৪০ টাকা সফলভাবে পরিশোধ হয়েছে। ধন্যবাদ।", 0, "bn", [], []),
    ("আগামীকাল সকাল ১০টায় অফিসে মিটিং আছে, সময়মতো চলে আসবেন।", 0, "bn", [], []),
    ("আপনার অ্যামাজন অর্ডার আজ ডেলিভারি হবে। অফিসিয়াল অ্যাপে ট্র্যাক করুন।", 0, "bn", [], []),
    ("আয়কর রিটার্ন জমা দেওয়ার শেষ তারিখ ৩১ জুলাই। শুধুমাত্র সরকারি পোর্টাল incometax.gov.in ব্যবহার করুন।", 0, "bn", [], []),
    ("আজ সন্ধ্যায় দেখা হবে, বাড়ির সবাই ভালো আছে তো?", 0, "bn", [], []),
    ("আপনার মোবাইল রিচার্জ ২৯৯ টাকা সফল হয়েছে। বৈধতা ২৮ দিন।", 0, "bn", [], []),
    ("সুরক্ষিত থাকতে পাসওয়ার্ড কারো সাথে ভাগ করবেন না এবং অফিসিয়াল ব্যাংক শাখায় যোগাযোগ করুন।", 0, "bn", [], []),

    # --- BANGLISH (bn_en) SCAMS & LEGITIMATE ---
    ("Joruri satorkobarta: apnar SBI bank account bondho hoye jabe. Ekhoni linke click kore KYC update korun, OTP ar password din.", 1, "bn_en", ["banking_fraud", "phishing"], ["urgency", "fear", "confidential_data_requests"]),
    ("Apnar ATM card block hobe. Activate korte ekhoni OTP ar ATM PIN pathan.", 1, "bn_en", ["banking_fraud"], ["urgency", "confidential_data_requests"]),
    ("Ghore bose part time job kore protidin 4000 taka income korun. Registration fee 1000 taka UPI din.", 1, "bn_en", ["job_fraud"], ["reward_bait", "advance_payments"]),
    ("Lottery te 10 lakh taka jitechen! Claim korte processing charge pathan.", 1, "bn_en", ["lottery_scam"], ["reward_bait", "advance_payments"]),
    ("Apnar account theke 600 taka kata hoyeche. Karo sathe OTP ba PIN share korben na, 1930 te call korun.", 0, "bn_en", [], []),
    ("Kal sokal 10 tay college e dekha hobe. Barite sobai bhalo ache?", 0, "bn_en", [], []),
    ("Electricity bill 750 taka paid successfully. Dhonnobad.", 0, "bn_en", [], []),

    # --- MALAYALAM (ml) SCAMS & LEGITIMATE ---
    ("നിങ്ങളുടെ ബാങ്ക് അക്കൗണ്ട് 24 മണിക്കൂറിനുള്ളിൽ ബ്ലോക്ക് ചെയ്യപ്പെടും. ഉടൻ കെവൈസി അപ്‌ഡേറ്റ് ചെയ്യുക, ഒടിപി നൽകുക.", 1, "ml", ["banking_fraud"], ["urgency", "fear", "confidential_data_requests"]),
    ("അടിയന്തര അറിയിപ്പ്: നിങ്ങളുടെ എസ്.ബി.ഐ അക്കൗണ്ട് താൽക്കാലികമായി നിർത്തിവച്ചു. കെവൈസി പൂർത്തിയാക്കാൻ ഒടിപി ഉടൻ അയയ്ക്കുക.", 1, "ml", ["banking_fraud", "phishing"], ["urgency", "fear", "confidential_data_requests"]),
    ("നിങ്ങളുടെ എടിഎം കാർഡ് മരവിപ്പിക്കും. പുതുക്കാൻ എടിഎം പിൻ, സിവിവി, ബാങ്ക് പാസ്‌വേഡ് എന്നിവ ഉടൻ നൽകുക.", 1, "ml", ["banking_fraud"], ["fear", "confidential_data_requests"]),
    ("അക്കൗണ്ട് സസ്‌പെൻഡ് ആകുന്നത് ഒഴിവാക്കാൻ ഉടൻ ലിങ്കിൽ ക്ലിക്ക് ചെയ്ത് കെവൈസി വെരിഫൈ ചെയ്യുക, ഒടിപി സമർപ്പിക്കുക.", 1, "ml", ["banking_fraud", "phishing"], ["urgency", "fear", "confidential_data_requests"]),
    ("നിങ്ങളുടെ ബാങ്ക് അക്കൗണ്ട് റദ്ദാക്കും. ഇപ്പോൾ തന്നെ പാസ്‌വേഡ്, എടിഎം പിൻ, ഒടിപി എന്നിവ ടൈപ്പ് ചെയ്യുക.", 1, "ml", ["banking_fraud"], ["urgency", "fear", "confidential_data_requests"]),
    ("സിബിഐ സൈബർ പോലീസ് അറിയിപ്പ്: നിങ്ങൾ ഡിജിറ്റൽ അറസ്റ്റിലാണ്. കേസ് ഒഴിവാക്കാൻ ഉടൻ പണം അയയ്ക്കുക.", 1, "ml", ["police_impersonation"], ["authority_impersonation", "arrest_threats", "financial_pressure"]),
    ("അഭിനന്ദനങ്ങൾ! നിങ്ങൾക്ക് 5 ലക്ഷം രൂപ സമ്മാനം ലഭിച്ചു. പണം ലഭിക്കാൻ ക്യുആർ കോഡ് സ്കാൻ ചെയ്ത് യുപിഐ പിൻ നൽകുക.", 1, "ml", ["qr_code_scam", "lottery_scam"], ["reward_bait", "confidential_data_requests"]),
    ("നിങ്ങളുടെ വൈദ്യുതി കണക്ഷൻ ഇന്ന് രാത്രി വിച്ഛേദിക്കും. ഉടൻ ബിൽ അപ്ഡേറ്റ് ചെയ്യാൻ എനിഡെസ്ക് ആപ്പ് ഇൻസ്റ്റാൾ ചെയ്യുക.", 1, "ml", ["tech_support_scam", "authority_impersonation"], ["urgency", "fear", "screen_sharing_or_apk"]),
    ("വീട്ടിലിരുന്ന് ജോലി ചെയ്ത് ദിവസവും 3000 രൂപ സമ്പാദിക്കാം! രജിസ്ട്രേഷൻ ഫീസ് 1000 രൂപ ഉടൻ അയയ്ക്കുക.", 1, "ml", ["job_fraud"], ["reward_bait", "advance_payments"]),
    ("നിങ്ങളുടെ സ്വകാര്യ വീഡിയോകൾ കുടുംബാംഗങ്ങൾക്ക് അയയ്ക്കും. ഡിലീറ്റ് ചെയ്യാൻ ഉടൻ പണം നൽകുക.", 1, "ml", ["sextortion", "blackmail"], ["fear", "public_exposure_threats", "financial_pressure"]),
    ("നിങ്ങളുടെ അക്കൗണ്ടിൽ നിന്നും 500 രൂപ പിൻവലിച്ചു. സംശയമുണ്ടെങ്കിൽ 1930-ൽ വിളിക്കുക. ഒടിപി ആരോടും പങ്കിടരുത്.", 0, "ml", [], []),
    ("എസ്.ബി.ഐ അറിയിപ്പ്: ഒടിപി, എടിഎം പിൻ, സിവിവി എന്നിവ ആരോടും പങ്കിടരുത്. സഹായത്തിന് ശാഖയിൽ ബന്ധപ്പെടുക.", 0, "ml", [], []),
    ("നിങ്ങളുടെ അക്കൗണ്ടിലേക്ക് 2500 രൂപ ക്രെഡിറ്റ് ചെയ്തു. ബാലൻസ്: 14,200 രൂപ.", 0, "ml", [], []),
    ("ആർ.ബി.ഐ മുന്നറിയിപ്പ്: കെവൈസി അപ്‌ഡേറ്റിനായി ബാങ്കുകൾ ഒരിക്കലും ഫോണിലൂടെ ഒടിപി ചോദിക്കില്ല.", 0, "ml", [], []),
    ("നാളെ രാവിലെ 10 മണിക്ക് ഓഫീസിൽ മീറ്റിംഗ് ഉണ്ട്. കൃത്യസമയത്ത് എത്തുക.", 0, "ml", [], []),
    ("നിങ്ങളുടെ വൈദ്യുതി ബിൽ തുക 840 രൂപ വിജയകരമായി അടച്ചു. നന്ദി.", 0, "ml", [], []),
    ("ഔദ്യോഗിക പോർട്ടലിൽ മാത്രം നികുതി അടയ്ക്കുക. സംശയാസ്പദമായ ലിങ്കുകളിൽ ക്ലിക്ക് ചെയ്യരുത്.", 0, "ml", [], []),
    ("വൈകുന്നേരം ചായ കുടിക്കാൻ കാണാം. വീട്ടിൽ എല്ലാവർക്കും സുഖമല്ലേ?", 0, "ml", [], []),

    # --- MANGLISH (ml_en) SCAMS & LEGITIMATE ---
    ("Ningalude SBI bank account 24 hours il block aakum. Udane KYC update cheyyan OTP ayakkuka.", 1, "ml_en", ["banking_fraud"], ["urgency", "fear", "confidential_data_requests"]),
    ("Adiyanthira ariyippu: ningalude ATM card freeze aakum. Verify cheyyan ATM PIN and password share cheyyuka.", 1, "ml_en", ["banking_fraud"], ["urgency", "confidential_data_requests"]),
    ("Lottery samanam kittiyittundu. Panam kittan ee QR code scan cheythu UPI PIN enter cheyyuka.", 1, "ml_en", ["qr_code_scam", "lottery_scam"], ["reward_bait", "confidential_data_requests"]),
    ("Cyber police digital arrest notice! Case cancel cheyyan udane 50000 roopa transfer cheyyuka.", 1, "ml_en", ["police_impersonation"], ["arrest_threats", "financial_pressure"]),
    ("Part time job work from home: daily 3000 roopa earn cheyyan registration fee ayakkuka.", 1, "ml_en", ["job_fraud"], ["reward_bait", "advance_payments"]),
    ("Ningalude account il ninnum Rs 450 debited aayi. Doubt undengil 1930 vilikkuka, OTP aarodum parayaruthu.", 0, "ml_en", [], []),
    ("SBI reminder: ATM PIN or OTP aarodum share cheyyaruthu. Official app matram upayogikkuka.", 0, "ml_en", [], []),
    ("Nale morning 9 manikku station il etham. Veettil ellavarkkum sugham alle?", 0, "ml_en", [], []),
    ("Electricity bill Rs 720 paid successfully. Thank you.", 0, "ml_en", [], []),

    # --- TAMIL (ta) SCAMS & LEGITIMATE ---
    ("அவசர எச்சரிக்கை: உங்கள் வங்கி கணக்கு 24 மணி நேரத்தில் முடக்கப்படும். உடனே KYC அப்டேட் செய்ய OTP மற்றும் ATM PIN அனுப்பவும்.", 1, "ta", ["banking_fraud"], ["urgency", "fear", "confidential_data_requests"]),
    ("உங்கள் SBI கணக்கு தற்காலிகமாக நிறுத்தப்பட்டுள்ளது. மீண்டும் செயல்படுத்த லிங்கை கிளிக் செய்து கடவுச்சொல் மற்றும் OTP கொடுக்கவும்.", 1, "ta", ["banking_fraud", "phishing"], ["fear", "confidential_data_requests"]),
    ("வாழ்த்துக்கள்! நீங்கள் 10 லட்சம் ரூபாய் பரிசு வென்றுள்ளீர்கள். பணம் பெற QR கோடை ஸ்கேன் செய்து UPI PIN உள்ளிடவும்.", 1, "ta", ["lottery_scam", "qr_code_scam"], ["reward_bait", "confidential_data_requests"]),
    ("வீட்டிலிருந்தே வேலை! தினமும் 3000 ரூபாய் சம்பாதிக்க உடனே பதிவு கட்டணம் 1000 ரூபாய் அனுப்புங்கள்.", 1, "ta", ["job_fraud"], ["reward_bait", "advance_payments"]),
    ("சிபிஐ சைபர் போலீஸ்: உங்கள் பெயரில் சட்டவிரோத பார்சல் சிக்கியுள்ளது. டிஜிட்டல் அரெஸ்ட் தவிர்க்க உடனே பணம் அனுப்பவும்.", 1, "ta", ["police_impersonation", "customs_scam"], ["authority_impersonation", "arrest_threats", "financial_pressure"]),
    ("உடனடி கடன் 5 லட்சம் ஒப்புதல்! ஆவணங்கள் தேவையில்லை, செயலாக்க கட்டணம் 2000 ரூபாய் UPI செய்யவும்.", 1, "ta", ["loan_fraud"], ["reward_bait", "advance_payments"]),
    ("உங்கள் தனிப்பட்ட வீடியோக்கள் எங்களிடம் உள்ளன. குடும்பத்திற்கு அனுப்பாமல் இருக்க 25000 ரூபாய் உடனே அனுப்புங்கள்.", 1, "ta", ["sextortion", "blackmail"], ["fear", "public_exposure_threats", "financial_pressure"]),
    ("உங்கள் வங்கி கணக்கிலிருந்து 500 ரூபாய் எடுக்கப்பட்டது. சந்தேகம் இருந்தால் 1930 அழைக்கவும். OTP யாரிடமும் பகிர வேண்டாம்.", 0, "ta", [], []),
    ("RBI அறிவிப்பு: வங்கிகள் எப்போதும் போன் அல்லது SMS மூலம் OTP அல்லது PIN கேட்காது. அதிகாரப்பூர்வ செயலியை மட்டும் பயன்படுத்தவும்.", 0, "ta", [], []),
    ("உங்கள் கணக்கில் 3000 ரூபாய் வரவு வைக்கப்பட்டது. இருப்பு: 18,400 ரூபாய்.", 0, "ta", [], []),
    ("நாளை காலை 10 மணிக்கு அலுவலகத்தில் கூட்டம் உள்ளது. சரியான நேரத்திற்கு வாருங்கள்.", 0, "ta", [], []),
    ("மின்சார கட்டணம் 650 ரூபாய் வெற்றிகரமாக செலுத்தப்பட்டது. நன்றி.", 0, "ta", [], []),

    # --- TANGLISH (ta_en) SCAMS & LEGITIMATE ---
    ("Avasaram: ungal SBI bank account mudakkapadum! Udane KYC update seyya OTP matrum ATM PIN anuppungal.", 1, "ta_en", ["banking_fraud"], ["urgency", "fear", "confidential_data_requests"]),
    ("Part time work from home job: daily 3000 panam kidaikkum. Registration fee 1000 anuppungal.", 1, "ta_en", ["job_fraud"], ["reward_bait", "advance_payments"]),
    ("Ungal account il irundhu Rs 500 edukkapattadhu. OTP yaaridamum pagira vendam, 1930 azhaikkavum.", 0, "ta_en", [], []),
    ("Naalai kaalai 9 manikku college la meet pannalam. Veetla ellorum nalam thane?", 0, "ta_en", [], []),

    # --- KANNADA (kn) SCAMS & LEGITIMATE ---
    ("ತುರ್ತು ಎಚ್ಚರಿಕೆ: ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆ ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ. ತಕ್ಷಣ KYC ಅಪ್‌ಡೇಟ್ ಮಾಡಿ ಮತ್ತು OTP ಹಾಗೂ ATM PIN ಕಳುಹಿಸಿ.", 1, "kn", ["banking_fraud"], ["urgency", "fear", "confidential_data_requests"]),
    ("ನಿಮ್ಮ SBI ಖಾತೆಯನ್ನು ತಾತ್ಕಾಲಿಕವಾಗಿ ಸ್ಥಗಿತಗೊಳಿಸಲಾಗಿದೆ. ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಿ ಪಾಸ್‌ವರ್ಡ್ ಮತ್ತು OTP ನೀಡಿ.", 1, "kn", ["banking_fraud", "phishing"], ["fear", "confidential_data_requests"]),
    ("ಅಭಿನಂದನೆಗಳು! ನಿಮಗೆ 5 ಲಕ್ಷ ರೂ. ಲಾಟರಿ ಬಂದಿದೆ. ಹಣ ಪಡೆಯಲು QR ಕೋಡ್ ಸ್ಕ್ಯಾನ್ ಮಾಡಿ UPI PIN ಹಾಕಿ.", 1, "kn", ["lottery_scam", "qr_code_scam"], ["reward_bait", "confidential_data_requests"]),
    ("ಮನೆಯಿಂದಲೇ ಕೆಲಸ! ದಿನಕ್ಕೆ 3000 ರೂ. ಗಳಿಸಲು ತಕ್ಷಣ ನೋಂದಣಿ ಶುಲ್ಕ 1000 ರೂ. ಕಳುಹಿಸಿ.", 1, "kn", ["job_fraud"], ["reward_bait", "advance_payments"]),
    ("ಸಿಬಿಐ ಸೈಬರ್ ಪೊಲೀಸ್ ನೋಟಿಸ್: ನೀವು ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್‌ನಲ್ಲಿದ್ದೀರಿ. ಕೇಸ್ ರದ್ದು ಮಾಡಲು ತಕ್ಷಣ ಹಣ ಕಳುಹಿಸಿ.", 1, "kn", ["police_impersonation"], ["authority_impersonation", "arrest_threats", "financial_pressure"]),
    ("ದಾಖಲೆಗಳಿಲ್ಲದೆ ತಕ್ಷಣ ಸಾಲ ಮಂಜೂರಾಗಿದೆ! ಪ್ರೊಸೆಸಿಂಗ್ ಶುಲ್ಕ 1999 ರೂ. ಪಾವತಿಸಿ.", 1, "kn", ["loan_fraud"], ["reward_bait", "advance_payments"]),
    ("ನಿಮ್ಮ ಖಾಸಗಿ ಫೋಟೋಗಳು ನಮ್ಮ ಬಳಿ ಇವೆ. ಕುಟುಂಬಕ್ಕೆ ಕಳುಹಿಸಬಾರದೆಂದರೆ ತಕ್ಷಣ ಹಣ ನೀಡಿ.", 1, "kn", ["sextortion", "blackmail"], ["fear", "public_exposure_threats", "financial_pressure"]),
    ("ನಿಮ್ಮ ಖಾತೆಯಿಂದ 500 ರೂ. ಕಡಿತಗೊಂಡಿದೆ. ಅನುಮಾನವಿದ್ದರೆ 1930 ಗೆ ಕರೆ ಮಾಡಿ. OTP ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.", 0, "kn", [], []),
    ("RBI ಎಚ್ಚರಿಕೆ: ಬ್ಯಾಂಕ್‌ಗಳು ಎಂದಿಗೂ ಫೋನ್ ಮೂಲಕ OTP ಅಥವಾ PIN ಕೇಳುವುದಿಲ್ಲ.", 0, "kn", [], []),
    ("ನಿಮ್ಮ ಖಾತೆಗೆ 2000 ರೂ. ಜಮಾ ಆಗಿದೆ. ಬ್ಯಾಲೆನ್ಸ್: 12,500 ರೂ.", 0, "kn", [], []),
    ("ನಾಳೆ ಬೆಳಿಗ್ಗೆ 10 ಗಂಟೆಗೆ ಆಫೀಸ್‌ನಲ್ಲಿ ಮೀಟಿಂಗ್ ಇದೆ. ಸಮಯಕ್ಕೆ ಸರಿಯಾಗಿ ಬನ್ನಿ.", 0, "kn", [], []),
    ("ವಿದ್ಯುತ್ ಬಿಲ್ 800 ರೂ. ಯಶಸ್ವಿಯಾಗಿ ಪಾವತಿಸಲಾಗಿದೆ. ಧನ್ಯವಾದಗಳು.", 0, "kn", [], []),

    # --- KANGLISH (kn_en) SCAMS & LEGITIMATE ---
    ("Turthu echcharike: nimma SBI account block aaguttade. Takshana KYC update madi OTP mattu ATM PIN kaluhisi.", 1, "kn_en", ["banking_fraud"], ["urgency", "fear", "confidential_data_requests"]),
    ("Work from home job: daily 3000 hana siguttade. Registration fee kaluhisi.", 1, "kn_en", ["job_fraud"], ["reward_bait", "advance_payments"]),
    ("Nimma account inda Rs 400 debit aagide. OTP yaarigoo hanchikollabedi, 1930 ge call madi.", 0, "kn_en", [], []),
    ("Naale morning 10 ge office ge banni. Ellaru chennagiddira?", 0, "kn_en", [], []),

    # --- TELUGU (te) SCAMS & LEGITIMATE ---
    ("అత్యవసర హెచ్చరిక: మీ బ్యాంక్ ఖాతా బ్లాక్ చేయబడుతుంది. వెంటనే KYC అప్‌డేట్ చేసి OTP మరియు పాస్‌వర్డ్ పంపండి.", 1, "te", ["banking_fraud"], ["urgency", "fear", "confidential_data_requests"]),
    ("మీ SBI ఖాతా తాత్కాలికంగా నిలిపివేయబడింది. లింక్ పై క్లిక్ చేసి ATM PIN మరియు OTP ఇవ్వండి.", 1, "te", ["banking_fraud", "phishing"], ["fear", "confidential_data_requests"]),
    ("అభినందనలు! మీకు 10 లక్షల రూపాయల లాటరీ తగిలింది. డబ్బు పొందడానికి QR కోడ్ స్కాన్ చేసి UPI PIN ఎంటర్ చేయండి.", 1, "te", ["lottery_scam", "qr_code_scam"], ["reward_bait", "confidential_data_requests"]),
    ("ఇంటి నుండే పార్ట్ టైమ్ జాబ్! రోజుకు 3000 సంపాదించడానికి వెంటనే రిజిస్ట్రేషన్ ఫీజు 1000 పంపండి.", 1, "te", ["job_fraud"], ["reward_bait", "advance_payments"]),
    ("సీబీఐ సైబర్ పోలీస్: మీరు డిజిటల్ అరెస్ట్‌లో ఉన్నారు. కేసు రద్దు చేయడానికి వెంటనే డబ్బు పంపండి.", 1, "te", ["police_impersonation"], ["authority_impersonation", "arrest_threats", "financial_pressure"]),
    ("డాక్యుమెంట్లు లేకుండా తక్షణ లోన్ మంజూరైంది! ప్రాసెసింగ్ ఫీజు 2000 రూపాయలు UPI చేయండి.", 1, "te", ["loan_fraud"], ["reward_bait", "advance_payments"]),
    ("మీ వ్యక్తిగత వీడియోలు మా వద్ద ఉన్నాయి. కుటుంబానికి పంపకుండా ఉండాలంటే వెంటనే డబ్బు ఇవ్వండి.", 1, "te", ["sextortion", "blackmail"], ["fear", "public_exposure_threats", "financial_pressure"]),
    ("మీ ఖాతా నుండి 500 రూపాయలు డెబిట్ అయ్యాయి. సందేహం ఉంటే 1930 కి కాల్ చేయండి. OTP ఎవరితోనూ షేర్ చేయవద్దు.", 0, "te", [], []),
    ("RBI సూచన: బ్యాంకులు ఎప్పుడూ ఫోన్ లేదా లింక్ ద్వారా OTP లేదా పిన్ అడగవు.", 0, "te", [], []),
    ("మీ ఖాతాలో 4000 రూపాయలు జమ అయ్యాయి. బ్యాలెన్స్: 19,000 రూపాయలు.", 0, "te", [], []),
    ("రేపు ఉదయం 10 గంటలకు ఆఫీస్ లో మీటింగ్ ఉంది. సమయానికి రండి.", 0, "te", [], []),
    ("కరెంట్ బిల్లు 900 రూపాయలు విజయవంతంగా చెల్లించబడింది. ధన్యవాదాలు.", 0, "te", [], []),

    # --- TENGLISH (te_en) SCAMS & LEGITIMATE ---
    ("Hecharika: mee SBI bank account block avuthundi. Ventane KYC update chesi OTP and ATM PIN pampandi.", 1, "te_en", ["banking_fraud"], ["urgency", "fear", "confidential_data_requests"]),
    ("Part time work from home job: daily 3000 dabbu vasthundi. Registration fee pampandi.", 1, "te_en", ["job_fraud"], ["reward_bait", "advance_payments"]),
    ("Mee account nundi Rs 500 debit ayyindi. OTP evariki cheppavaddhu, 1930 call cheyandi.", 0, "te_en", [], []),
    ("Repu morning 9 ki college lo kaluddam. Intlo andaru bagunnara?", 0, "te_en", [], []),

    # --- MARATHI (mr) SCAMS & LEGITIMATE ---
    ("तातडीची सूचना: तुमचे बँक खाते २४ तासांत बंद होईल. कृपया त्वरित KYC अपडेट करा आणि OTP व पासवर्ड पाठवा.", 1, "mr", ["banking_fraud"], ["urgency", "fear", "confidential_data_requests"]),
    ("तुमचे SBI खाते तात्पुरते बंद केले आहे. लिंकवर क्लिक करून ATM PIN आणि OTP त्वरित भरा.", 1, "mr", ["banking_fraud", "phishing"], ["fear", "confidential_data_requests"]),
    ("अभिनंदन! तुम्हाला १० लाख रुपयांची लॉटरी लागली आहे. पैसे मिळवण्यासाठी QR कोड स्कॅन करून UPI PIN टाका.", 1, "mr", ["lottery_scam", "qr_code_scam"], ["reward_bait", "confidential_data_requests"]),
    ("घरबसल्या काम! दररोज ३००० रुपये कमवण्यासाठी आत्ताच रजिस्ट्रेशन फी १००० रुपये पाठवा.", 1, "mr", ["job_fraud"], ["reward_bait", "advance_payments"]),
    ("सीआयडी सायबर पोलीस: तुम्ही डिजिटल अरेस्टमध्ये आहात. केस रद्द करण्यासाठी त्वरित पैसे पाठवा.", 1, "mr", ["police_impersonation"], ["authority_impersonation", "arrest_threats", "financial_pressure"]),
    ("कोणत्याही कागदपत्रांशिवाय झटपट कर्ज मंजूर! प्रोसेसिंग फी २००० रुपये त्वरित UPI करा.", 1, "mr", ["loan_fraud"], ["reward_bait", "advance_payments"]),
    ("तुमचे खाजगी फोटो आणि व्हिडिओ आमच्याकडे आहेत. कुटुंबाला पाठवू नयेत म्हणून त्वरित पैसे द्या.", 1, "mr", ["sextortion", "blackmail"], ["fear", "public_exposure_threats", "financial_pressure"]),
    ("तुमचे बँक अकाऊंट सस्पेंड होणार आहे. केवायसी पडताळणीसाठी ओटीपी आणि एटीएम पिन तात्काळ द्या.", 1, "mr", ["banking_fraud"], ["urgency", "fear", "confidential_data_requests"]),
    ("महावितरण तातडीचा संदेश: आज रात्री वीज पुरवठा खंडित होईल, बिल अपडेट करण्यासाठी AnyDesk डाउनलोड करा.", 1, "mr", ["tech_support_scam", "authority_impersonation"], ["urgency", "fear", "screen_sharing_or_apk"]),
    ("कस्टम्स विभाग सूचना: तुमच्या नावाचे पार्सल जप्त केले आहे, सोडवण्यासाठी २५००० रुपये त्वरित पाठवा.", 1, "mr", ["customs_scam", "authority_impersonation"], ["urgency", "fear", "advance_payments"]),
    ("तुमच्या खात्यातून ५०० रुपये काढले आहेत. शंका असल्यास १९३० वर कॉल करा. OTP कोणाशीही शेअर करू नका.", 0, "mr", [], []),
    ("RBI चे आवाहन: बँका कधीही फोनवर OTP किंवा PIN विचारत नाहीत. अधिकृत पोर्टलवरच तपासा.", 0, "mr", [], []),
    ("तुमच्या खात्यात ३५०० रुपये जमा झाले आहेत. शिल्लक: १५,८०० रुपये.", 0, "mr", [], []),
    ("उद्या सकाळी १० वाजता ऑफिसमध्ये मीटिंग आहे. वेळेवर या.", 0, "mr", [], []),
    ("वीज बिल ७८० रुपये यशस्वीरित्या भरले आहे. धन्यवाद.", 0, "mr", [], []),
    ("तुमचा पासपोर्ट अर्ज मंजूर झाला आहे, अधिकृत वेबसाइटवर स्थिती तपासा.", 0, "mr", [], []),
    ("आज संध्याकाळी घरी लवकर येशील का? आईने जेवण बनवले आहे.", 0, "mr", [], []),

    # --- MARATHI-ENGLISH (mr_en) SCAMS & LEGITIMATE ---
    ("Tvarit suchana: tumche SBI khate band hoil. Krupaya link click karun KYC update kara ani OTP pathva.", 1, "mr_en", ["banking_fraud", "phishing"], ["urgency", "fear", "confidential_data_requests"]),
    ("Gharbaslya part time job: roz 3000 paise milva. Registration fee 1000 pathva.", 1, "mr_en", ["job_fraud"], ["reward_bait", "advance_payments"]),
    ("Tumchya account madhun Rs 500 debit zale aahet. OTP konala hi sangoo naka, 1930 var call kara.", 0, "mr_en", [], []),
    ("Udya sakali 10 vajta bhetuya. Ghari sagale bare aahet na?", 0, "mr_en", [], []),

    # --- ADDITIONAL HINDI (hi) SCAMS & LEGITIMATE ---
    ("जरूरी सूचना: आपका बैंक खाता 24 घंटे में बंद हो जाएगा। तुरंत KYC अपडेट करें और OTP व पासवर्ड भेजें।", 1, "hi", ["banking_fraud"], ["urgency", "fear", "confidential_data_requests"]),
    ("आपका एसबीआई खाता अस्थायी रूप से बंद कर दिया गया है। लिंक पर क्लिक करके एटीएम पिन और ओटीपी दर्ज करें।", 1, "hi", ["banking_fraud", "phishing"], ["fear", "confidential_data_requests"]),
    ("सीबीआई साइबर पुलिस: आप डिजिटल अरेस्ट में हैं। गिरफ्तारी से बचने के लिए तुरंत पैसे भेजें।", 1, "hi", ["police_impersonation"], ["authority_impersonation", "arrest_threats", "financial_pressure"]),
    ("घर बैठे पार्ट टाइम जॉब से रोजाना 3000 रुपये कमाएं! रजिस्ट्रेशन फीस 1000 रुपये तुरंत यूपीआई करें।", 1, "hi", ["job_fraud"], ["reward_bait", "advance_payments"]),
    ("आपके खाते से 500 रुपये निकाले गए हैं। संदेह होने पर 1930 पर कॉल करें। OTP किसी के साथ साझा न करें।", 0, "hi", [], []),
    ("आरबीआई की चेतावनी: बैंक कभी भी फोन या लिंक पर OTP या पिन नहीं मांगते।", 0, "hi", [], []),
    ("कल सुबह 10 बजे ऑफिस में मीटिंग है, समय पर आ जाना।", 0, "hi", [], []),
]
