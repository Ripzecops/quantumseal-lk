"""All visible UI strings, in English, Sinhala and Tamil."""
from __future__ import annotations

LANGS = {"en": "English", "si": "සිංහල", "ta": "தமிழ்"}
# Language name passed to Gemini so its output follows the sidebar choice.
GEMINI_LANG = {"en": "English", "si": "Sinhala", "ta": "Tamil"}

S: dict[str, dict[str, str]] = {
    # --- App shell ---------------------------------------------------------
    "app_tagline": {
        "en": "Quantum-safe trust for Sri Lankan government documents",
        "si": "ශ්‍රී ලංකා රජයේ ලේඛන සඳහා ක්වොන්ටම්-ආරක්ෂිත විශ්වාසය",
        "ta": "இலங்கை அரசு ஆவணங்களுக்கு குவாண்டம்-பாதுகாப்பான நம்பிக்கை",
    },
    "language": {"en": "Language", "si": "භාෂාව", "ta": "மொழி"},
    "tab_officer": {"en": "🛡️ Officer", "si": "🛡️ නිලධාරී", "ta": "🛡️ அலுவலர்"},
    "tab_head": {
        "en": "✍️ Head of office",
        "si": "✍️ කාර්යාල ප්‍රධානී",
        "ta": "✍️ அலுவலகத் தலைவர்",
    },
    "tab_citizen": {"en": "👤 Citizen", "si": "👤 පුරවැසි", "ta": "👤 குடிமக்கள்"},
    "status_title": {"en": "System status", "si": "පද්ධති තත්ත්වය", "ta": "அமைப்பு நிலை"},
    "status_gemini_ok": {
        "en": "Gemini connected",
        "si": "Gemini සම්බන්ධයි",
        "ta": "Gemini இணைக்கப்பட்டது",
    },
    "status_gemini_off": {
        "en": "Gemini not connected",
        "si": "Gemini සම්බන්ධ නැත",
        "ta": "Gemini இணைக்கப்படவில்லை",
    },
    "status_kms_ok": {
        "en": "Cloud KMS connected",
        "si": "Cloud KMS සම්බන්ධයි",
        "ta": "Cloud KMS இணைக்கப்பட்டது",
    },
    "status_kms_off": {
        "en": "Cloud KMS not connected",
        "si": "Cloud KMS සම්බන්ධ නැත",
        "ta": "Cloud KMS இணைக்கப்படவில்லை",
    },
    "mode_cloud": {
        "en": "Cloud mode – signing with Cloud KMS ML-DSA-65",
        "si": "Cloud ප්‍රකාරය – Cloud KMS ML-DSA-65 මගින් අත්සන් කරයි",
        "ta": "Cloud முறை – Cloud KMS ML-DSA-65 மூலம் கையொப்பம்",
    },
    "mode_local": {
        "en": "Local PQC mode – not using Cloud KMS",
        "si": "දේශීය PQC ප්‍රකාරය – Cloud KMS භාවිත නොකරයි",
        "ta": "உள்ளூர் PQC முறை – Cloud KMS பயன்படுத்தப்படவில்லை",
    },
    "privacy_note": {
        "en": "Personal data (NIC, phone, email, card numbers) is redacted before any text goes to Gemini. Uploaded files are not stored, except the fingerprint (SHA-256) of documents you sign.",
        "si": "Gemini වෙත යැවීමට පෙර පුද්ගලික දත්ත (NIC, දුරකථන, ඊමේල්, කාඩ්පත් අංක) ඉවත් කරයි. ඔබ අත්සන් කරන ලේඛනවල ඇඟිලි සලකුණ (SHA-256) හැර, උඩුගත කළ ගොනු ගබඩා නොකරයි.",
        "ta": "Gemini-க்கு அனுப்பும் முன் தனிப்பட்ட தரவு (NIC, தொலைபேசி, மின்னஞ்சல், அட்டை எண்கள்) மறைக்கப்படும். நீங்கள் கையொப்பமிடும் ஆவணங்களின் கைரேகை (SHA-256) தவிர, பதிவேற்றிய கோப்புகள் சேமிக்கப்படுவதில்லை.",
    },
    "agents_note": {
        "en": "AI agents only explain and recommend. Signing, revoking and scanning happen only when you click a button.",
        "si": "AI නියෝජිතයන් පැහැදිලි කිරීම සහ නිර්දේශ කිරීම පමණක් කරයි. අත්සන් කිරීම, අවලංගු කිරීම සහ ස්කෑන් කිරීම සිදුවන්නේ ඔබ බොත්තමක් එබූ විට පමණි.",
        "ta": "AI முகவர்கள் விளக்கி பரிந்துரைக்க மட்டுமே செய்கின்றன. கையொப்பமிடல், ரத்து செய்தல், ஸ்கேன் செய்தல் நீங்கள் பொத்தானை அழுத்தும்போது மட்டுமே நடக்கும்.",
    },
    "thinking": {
        "en": "Gemini is preparing an explanation…",
        "si": "Gemini පැහැදිලි කිරීමක් සකසමින්…",
        "ta": "Gemini விளக்கத்தைத் தயாரிக்கிறது…",
    },
    "gemini_unavailable": {
        "en": "Gemini is not available right now, so only the checked results are shown.",
        "si": "Gemini දැනට ලබා ගත නොහැක, එබැවින් පරීක්ෂා කළ ප්‍රතිඵල පමණක් පෙන්වයි.",
        "ta": "Gemini இப்போது கிடைக்கவில்லை, எனவே சரிபார்க்கப்பட்ட முடிவுகள் மட்டுமே காட்டப்படுகின்றன.",
    },
    "error_generic": {
        "en": "Something went wrong. Please try again.",
        "si": "යමක් වැරදී ඇත. කරුණාකර නැවත උත්සාහ කරන්න.",
        "ta": "ஏதோ தவறு நடந்தது. மீண்டும் முயற்சிக்கவும்.",
    },
    "file_too_big": {
        "en": "This file is too large (limit {limit}).",
        "si": "මෙම ගොනුව විශාල වැඩියි (සීමාව {limit}).",
        "ta": "இந்தக் கோப்பு மிகப் பெரியது (வரம்பு {limit}).",
    },
    "bad_file_type": {
        "en": "This file type is not supported.",
        "si": "මෙම ගොනු වර්ගයට සහාය නොදක්වයි.",
        "ta": "இந்தக் கோப்பு வகை ஆதரிக்கப்படவில்லை.",
    },
    "redacted_n": {
        "en": "🔒 {n} personal data item(s) redacted before AI analysis",
        "si": "🔒 AI විශ්ලේෂණයට පෙර පුද්ගලික දත්ත {n}ක් ඉවත් කරන ලදී",
        "ta": "🔒 AI பகுப்பாய்வுக்கு முன் {n} தனிப்பட்ட தரவு உருப்படிகள் மறைக்கப்பட்டன",
    },
    # --- Officer tab -------------------------------------------------------
    "officer_intro": {
        "en": "Find cryptography that a future quantum computer could break, get a readiness score and a CBOM, and a plain-language fix plan.",
        "si": "අනාගත ක්වොන්ටම් පරිගණකයකට බිඳිය හැකි ගුප්තකේතනය සොයා, සූදානම් ලකුණක්, CBOM එකක් සහ සරල භාෂාවෙන් විසඳුම් සැලැස්මක් ලබා ගන්න.",
        "ta": "எதிர்கால குவாண்டம் கணினி உடைக்கக்கூடிய குறியாக்கத்தைக் கண்டறிந்து, தயார்நிலை மதிப்பெண், CBOM மற்றும் எளிய மொழியில் தீர்வுத் திட்டத்தைப் பெறுங்கள்.",
    },
    "scan_input_cert": {
        "en": "Certificate or public key (.pem, .crt, .cer)",
        "si": "සහතිකය හෝ පොදු යතුර (.pem, .crt, .cer)",
        "ta": "சான்றிதழ் அல்லது பொது விசை (.pem, .crt, .cer)",
    },
    "scan_input_text": {
        "en": "Paste a config or code snippet (nginx, Apache, sshd_config, Python, Java, PHP)",
        "si": "වින්‍යාස හෝ කේත කොටසක් අලවන්න (nginx, Apache, sshd_config, Python, Java, PHP)",
        "ta": "கட்டமைப்பு அல்லது குறியீட்டுப் பகுதியை ஒட்டவும் (nginx, Apache, sshd_config, Python, Java, PHP)",
    },
    "scan_input_textfile": {
        "en": "…or upload a config / code file (max 200 KB)",
        "si": "…නැතහොත් වින්‍යාස / කේත ගොනුවක් උඩුගත කරන්න (උපරිම 200 KB)",
        "ta": "…அல்லது கட்டமைப்பு / குறியீட்டுக் கோப்பைப் பதிவேற்றவும் (அதிகபட்சம் 200 KB)",
    },
    "scan_remote_header": {
        "en": "Fetch the TLS certificate from a server (optional)",
        "si": "සේවාදායකයකින් TLS සහතිකය ලබා ගන්න (විකල්ප)",
        "ta": "சேவையகத்திலிருந்து TLS சான்றிதழைப் பெறவும் (விருப்பம்)",
    },
    "scan_authorised": {
        "en": "I own this system or am authorised to test it.",
        "si": "මෙම පද්ධතිය මට අයිතියි, නැතහොත් එය පරීක්ෂා කිරීමට මට අවසර ඇත.",
        "ta": "இந்த அமைப்பு எனக்குச் சொந்தமானது அல்லது அதைச் சோதிக்க எனக்கு அனுமதி உள்ளது.",
    },
    "scan_host": {"en": "Host", "si": "ධාරකය", "ta": "ஹோஸ்ட்"},
    "scan_port": {"en": "Port", "si": "පෝට්", "ta": "போர்ட்"},
    "scan_button": {"en": "Scan", "si": "ස්කෑන් කරන්න", "ta": "ஸ்கேன் செய்"},
    "scan_no_input": {
        "en": "Add a certificate, a snippet or an authorised host first.",
        "si": "පළමුව සහතිකයක්, කේත කොටසක් හෝ අවසර ලත් ධාරකයක් එක් කරන්න.",
        "ta": "முதலில் சான்றிதழ், குறியீட்டுப் பகுதி அல்லது அனுமதிக்கப்பட்ட ஹோஸ்டைச் சேர்க்கவும்.",
    },
    "scan_fetch_failed": {
        "en": "Could not fetch a certificate from {target}: {error}",
        "si": "{target} වෙතින් සහතිකය ලබා ගත නොහැකි විය: {error}",
        "ta": "{target} இலிருந்து சான்றிதழைப் பெற முடியவில்லை: {error}",
    },
    "scan_parse_failed": {
        "en": "Could not read this certificate or key: {error}",
        "si": "මෙම සහතිකය හෝ යතුර කියවිය නොහැකි විය: {error}",
        "ta": "இந்தச் சான்றிதழ் அல்லது விசையைப் படிக்க முடியவில்லை: {error}",
    },
    "score_label": {
        "en": "Quantum Readiness Score",
        "si": "ක්වොන්ටම් සූදානම් ලකුණ",
        "ta": "குவாண்டம் தயார்நிலை மதிப்பெண்",
    },
    "score_help": {
        "en": "100 − 20 per classically weak algorithm − 15 per quantum-vulnerable algorithm (each distinct algorithm counted once), floor 0.",
        "si": "100 − සම්ප්‍රදායිකව දුර්වල ඇල්ගොරිතමයකට 20 − ක්වොන්ටම්-අවදානම් ඇල්ගොරිතමයකට 15 (එක් ඇල්ගොරිතමයක් එක් වරක්), අවම 0.",
        "ta": "100 − பாரம்பரியமாக பலவீனமான ஒவ்வொரு வழிமுறைக்கும் 20 − குவாண்டம்-பாதிப்புள்ள ஒவ்வொரு வழிமுறைக்கும் 15 (ஒவ்வொன்றும் ஒருமுறை), குறைந்தபட்சம் 0.",
    },
    "findings_title": {"en": "Findings", "si": "සොයාගැනීම්", "ta": "கண்டுபிடிப்புகள்"},
    "no_findings": {
        "en": "No cryptography was detected in this input.",
        "si": "මෙම ආදානයේ ගුප්තකේතනයක් හමු නොවීය.",
        "ta": "இந்த உள்ளீட்டில் குறியாக்கம் எதுவும் கண்டறியப்படவில்லை.",
    },
    "cat_quantum_vulnerable": {
        "en": "🟠 Quantum-vulnerable",
        "si": "🟠 ක්වොන්ටම්-අවදානම්",
        "ta": "🟠 குவாண்டம்-பாதிப்பு",
    },
    "cat_classically_weak": {
        "en": "🔴 Classically weak",
        "si": "🔴 දැනටමත් දුර්වල",
        "ta": "🔴 ஏற்கனவே பலவீனம்",
    },
    "cat_quantum_safe": {
        "en": "🟢 Quantum-safe / OK",
        "si": "🟢 ක්වොන්ටම්-ආරක්ෂිත / හරි",
        "ta": "🟢 குவாண்டம்-பாதுகாப்பு / சரி",
    },
    "col_algorithm": {"en": "Algorithm", "si": "ඇල්ගොරිතමය", "ta": "வழிமுறை"},
    "col_category": {"en": "Category", "si": "වර්ගය", "ta": "வகை"},
    "col_where": {"en": "Where", "si": "කොතැනද", "ta": "எங்கே"},
    "col_fix": {"en": "Recommended fix", "si": "නිර්දේශිත විසඳුම", "ta": "பரிந்துரைக்கப்பட்ட தீர்வு"},
    "cbom_download": {
        "en": "⬇️ Download CBOM (CycloneDX 1.6 JSON)",
        "si": "⬇️ CBOM බාගන්න (CycloneDX 1.6 JSON)",
        "ta": "⬇️ CBOM பதிவிறக்கவும் (CycloneDX 1.6 JSON)",
    },
    "explain_title": {
        "en": "Explanation and fix plan",
        "si": "පැහැදිලි කිරීම සහ විසඳුම් සැලැස්ම",
        "ta": "விளக்கம் மற்றும் தீர்வுத் திட்டம்",
    },
    "explain_button": {
        "en": "Explain in my language",
        "si": "මගේ භාෂාවෙන් පැහැදිලි කරන්න",
        "ta": "என் மொழியில் விளக்கவும்",
    },
    # --- Head of office tab -----------------------------------------------
    "head_intro": {
        "en": "Sign an official document with a post-quantum signature (ML-DSA-65, NIST FIPS 204). Citizens can then verify it with the QR seal.",
        "si": "පශ්චාත්-ක්වොන්ටම් අත්සනකින් (ML-DSA-65, NIST FIPS 204) නිල ලේඛනයක් අත්සන් කරන්න. පුරවැසියන්ට QR මුද්‍රාවෙන් එය තහවුරු කළ හැක.",
        "ta": "பிந்தைய-குவாண்டம் கையொப்பத்துடன் (ML-DSA-65, NIST FIPS 204) அதிகாரப்பூர்வ ஆவணத்தில் கையொப்பமிடுங்கள். குடிமக்கள் QR முத்திரை மூலம் சரிபார்க்கலாம்.",
    },
    "sign_upload": {
        "en": "Document to sign (PDF, image or text, max 10 MB)",
        "si": "අත්සන් කළ යුතු ලේඛනය (PDF, රූපය හෝ පෙළ, උපරිම 10 MB)",
        "ta": "கையொப்பமிட வேண்டிய ஆவணம் (PDF, படம் அல்லது உரை, அதிகபட்சம் 10 MB)",
    },
    "sign_office": {"en": "Issuing office", "si": "නිකුත් කරන කාර්යාලය", "ta": "வழங்கும் அலுவலகம்"},
    "sign_title": {"en": "Document title", "si": "ලේඛනයේ මාතෘකාව", "ta": "ஆவணத் தலைப்பு"},
    "sign_ref": {"en": "Reference number", "si": "යොමු අංකය", "ta": "குறிப்பு எண்"},
    "sign_button": {
        "en": "Sign with ML-DSA-65",
        "si": "ML-DSA-65 මගින් අත්සන් කරන්න",
        "ta": "ML-DSA-65 மூலம் கையொப்பமிடு",
    },
    "sign_missing": {
        "en": "Upload a document and fill in all three fields.",
        "si": "ලේඛනයක් උඩුගත කර ක්ෂේත්‍ර තුනම පුරවන්න.",
        "ta": "ஆவணத்தைப் பதிவேற்றி மூன்று புலங்களையும் நிரப்பவும்.",
    },
    "sign_done": {
        "en": "Signed. Document ID: **{doc_id}**",
        "si": "අත්සන් කළා. ලේඛන හැඳුනුම්පත: **{doc_id}**",
        "ta": "கையொப்பமிடப்பட்டது. ஆவண ID: **{doc_id}**",
    },
    "seal_download": {
        "en": "⬇️ Download QR seal (PNG)",
        "si": "⬇️ QR මුද්‍රාව බාගන්න (PNG)",
        "ta": "⬇️ QR முத்திரையைப் பதிவிறக்கவும் (PNG)",
    },
    "seal_note": {
        "en": "Print or attach this seal to the document. Share the original file unchanged: any edit, even one character, makes it fail verification.",
        "si": "මෙම මුද්‍රාව ලේඛනයට මුද්‍රණය කරන්න හෝ අමුණන්න. මුල් ගොනුව වෙනස් නොකර බෙදාගන්න: එක අකුරක් වෙනස් කළත් තහවුරු කිරීම අසාර්ථක වේ.",
        "ta": "இந்த முத்திரையை ஆவணத்துடன் அச்சிடவும் அல்லது இணைக்கவும். மூலக் கோப்பை மாற்றாமல் பகிரவும்: ஒரு எழுத்து மாறினாலும் சரிபார்ப்பு தோல்வியடையும்.",
    },
    "issued_title": {"en": "Issued documents", "si": "නිකුත් කළ ලේඛන", "ta": "வழங்கப்பட்ட ஆவணங்கள்"},
    "issued_none": {
        "en": "No documents signed yet.",
        "si": "තවම ලේඛන අත්සන් කර නැත.",
        "ta": "இன்னும் ஆவணங்கள் கையொப்பமிடப்படவில்லை.",
    },
    "revoke_button": {"en": "Revoke", "si": "අවලංගු කරන්න", "ta": "ரத்து செய்"},
    "revoke_confirm": {
        "en": "Yes, revoke {doc_id}",
        "si": "ඔව්, {doc_id} අවලංගු කරන්න",
        "ta": "ஆம், {doc_id} ஐ ரத்து செய்",
    },
    "revoked_label": {"en": "⛔ Revoked", "si": "⛔ අවලංගුයි", "ta": "⛔ ரத்து செய்யப்பட்டது"},
    "active_label": {"en": "✅ Active", "si": "✅ සක්‍රියයි", "ta": "✅ செயலில்"},
    # --- Citizen tab -------------------------------------------------------
    "verify_title": {
        "en": "Verify a government document",
        "si": "රජයේ ලේඛනයක් තහවුරු කරන්න",
        "ta": "அரசு ஆவணத்தைச் சரிபார்க்கவும்",
    },
    "verify_intro": {
        "en": "Upload the document and a photo of its QR seal (or type the document ID). The result comes from a cryptographic check, not from AI.",
        "si": "ලේඛනය සහ එහි QR මුද්‍රාවේ ඡායාරූපයක් උඩුගත කරන්න (හෝ ලේඛන හැඳුනුම්පත ටයිප් කරන්න). ප්‍රතිඵලය ලැබෙන්නේ ගුප්තකේතන පරීක්ෂාවකින් මිස AI මගින් නොවේ.",
        "ta": "ஆவணத்தையும் அதன் QR முத்திரையின் புகைப்படத்தையும் பதிவேற்றவும் (அல்லது ஆவண ID ஐ உள்ளிடவும்). முடிவு AI அல்ல, குறியாக்கச் சரிபார்ப்பிலிருந்து வருகிறது.",
    },
    "verify_upload_doc": {
        "en": "The document file you received",
        "si": "ඔබට ලැබුණු ලේඛන ගොනුව",
        "ta": "நீங்கள் பெற்ற ஆவணக் கோப்பு",
    },
    "verify_upload_qr": {
        "en": "Photo or screenshot of the QR seal",
        "si": "QR මුද්‍රාවේ ඡායාරූපය හෝ තිර රුව",
        "ta": "QR முத்திரையின் புகைப்படம் அல்லது திரைப்பிடிப்பு",
    },
    "verify_or_id": {
        "en": "…or type the document ID (e.g. QS-AB12-CD34)",
        "si": "…නැතහොත් ලේඛන හැඳුනුම්පත ටයිප් කරන්න (උදා. QS-AB12-CD34)",
        "ta": "…அல்லது ஆவண ID ஐ உள்ளிடவும் (எ.கா. QS-AB12-CD34)",
    },
    "verify_button": {"en": "Verify", "si": "තහවුරු කරන්න", "ta": "சரிபார்"},
    "verify_need_file": {
        "en": "Upload the document file first.",
        "si": "පළමුව ලේඛන ගොනුව උඩුගත කරන්න.",
        "ta": "முதலில் ஆவணக் கோப்பைப் பதிவேற்றவும்.",
    },
    "verify_need_id": {
        "en": "Add a QR photo or type the document ID.",
        "si": "QR ඡායාරූපයක් එක් කරන්න හෝ ලේඛන හැඳුනුම්පත ටයිප් කරන්න.",
        "ta": "QR புகைப்படத்தைச் சேர்க்கவும் அல்லது ஆவண ID ஐ உள்ளிடவும்.",
    },
    "qr_not_found": {
        "en": "No QuantumSeal QR code was found in that image. Try a sharper photo or type the document ID.",
        "si": "එම රූපයේ QuantumSeal QR කේතයක් හමු නොවීය. වඩා පැහැදිලි ඡායාරූපයක් උත්සාහ කරන්න හෝ හැඳුනුම්පත ටයිප් කරන්න.",
        "ta": "அந்தப் படத்தில் QuantumSeal QR குறியீடு கிடைக்கவில்லை. தெளிவான புகைப்படத்தை முயற்சிக்கவும் அல்லது ID ஐ உள்ளிடவும்.",
    },
    "verdict_GENUINE": {
        "en": "✅ Genuine – this document is exactly as the office signed it.",
        "si": "✅ සත්‍යයි – මෙම ලේඛනය කාර්යාලය අත්සන් කළ ආකාරයටම ඇත.",
        "ta": "✅ உண்மையானது – இந்த ஆவணம் அலுவலகம் கையொப்பமிட்டபடியே உள்ளது.",
    },
    "verdict_TAMPERED": {
        "en": "⚠️ Tampered – this file is different from the one the office signed.",
        "si": "⚠️ වෙනස් කර ඇත – මෙම ගොනුව කාර්යාලය අත්සන් කළ ගොනුවට වඩා වෙනස්.",
        "ta": "⚠️ மாற்றப்பட்டது – இந்தக் கோப்பு அலுவலகம் கையொப்பமிட்டதிலிருந்து வேறுபட்டது.",
    },
    "verdict_REVOKED": {
        "en": "⛔ Revoked – the office has cancelled this document.",
        "si": "⛔ අවලංගුයි – කාර්යාලය මෙම ලේඛනය අවලංගු කර ඇත.",
        "ta": "⛔ ரத்து செய்யப்பட்டது – அலுவலகம் இந்த ஆவணத்தை ரத்து செய்துள்ளது.",
    },
    "verdict_UNKNOWN": {
        "en": "❓ Unknown – no document with this ID is in the registry.",
        "si": "❓ නොදනී – මෙම හැඳුනුම්පත සහිත ලේඛනයක් ලේඛනාගාරයේ නැත.",
        "ta": "❓ தெரியவில்லை – இந்த ID உடைய ஆவணம் பதிவேட்டில் இல்லை.",
    },
    "verdict_INVALID_SIGNATURE": {
        "en": "❌ Invalid signature – the registry record does not carry a valid signature.",
        "si": "❌ වලංගු නොවන අත්සන – ලේඛනාගාර වාර්තාවේ වලංගු අත්සනක් නැත.",
        "ta": "❌ செல்லாத கையொப்பம் – பதிவேட்டுப் பதிவில் செல்லுபடியான கையொப்பம் இல்லை.",
    },
    "verify_details": {"en": "Technical details", "si": "තාක්ෂණික විස්තර", "ta": "தொழில்நுட்ப விவரங்கள்"},
    "scam_title": {
        "en": "Check a suspicious notice",
        "si": "සැක සහිත දැන්වීමක් පරීක්ෂා කරන්න",
        "ta": "சந்தேகமான அறிவிப்பைச் சரிபார்க்கவும்",
    },
    "scam_intro": {
        "en": "Got a WhatsApp forward or a letter with no QR seal? Upload a screenshot or paste the text for a quick risk check.",
        "si": "QR මුද්‍රාවක් නැති WhatsApp පණිවිඩයක් හෝ ලිපියක් ලැබුණාද? ඉක්මන් අවදානම් පරීක්ෂාවක් සඳහා තිර රුවක් උඩුගත කරන්න හෝ පෙළ අලවන්න.",
        "ta": "QR முத்திரை இல்லாத WhatsApp செய்தி அல்லது கடிதம் வந்ததா? விரைவான அபாயச் சோதனைக்கு திரைப்பிடிப்பைப் பதிவேற்றவும் அல்லது உரையை ஒட்டவும்.",
    },
    "scam_upload": {
        "en": "Screenshot or photo (PNG, JPG)",
        "si": "තිර රුව හෝ ඡායාරූපය (PNG, JPG)",
        "ta": "திரைப்பிடிப்பு அல்லது புகைப்படம் (PNG, JPG)",
    },
    "scam_paste": {"en": "…or paste the message text", "si": "…නැතහොත් පණිවිඩයේ පෙළ අලවන්න", "ta": "…அல்லது செய்தி உரையை ஒட்டவும்"},
    "scam_button": {"en": "Check risk", "si": "අවදානම පරීක්ෂා කරන්න", "ta": "அபாயத்தைச் சரிபார்"},
    "scam_need_input": {
        "en": "Upload a screenshot or paste the text first.",
        "si": "පළමුව තිර රුවක් උඩුගත කරන්න හෝ පෙළ අලවන්න.",
        "ta": "முதலில் திரைப்பிடிப்பைப் பதிவேற்றவும் அல்லது உரையை ஒட்டவும்.",
    },
    "risk_low": {"en": "🟢 Low risk", "si": "🟢 අඩු අවදානම", "ta": "🟢 குறைந்த அபாயம்"},
    "risk_medium": {"en": "🟠 Medium risk", "si": "🟠 මධ්‍යම අවදානම", "ta": "🟠 நடுத்தர அபாயம்"},
    "risk_high": {"en": "🔴 High risk", "si": "🔴 ඉහළ අවදානම", "ta": "🔴 அதிக அபாயம்"},
    "reasons": {"en": "Why", "si": "හේතු", "ta": "காரணங்கள்"},
    "red_flags": {"en": "Red flags found", "si": "හමු වූ අනතුරු ඇඟවීම්", "ta": "கண்டறிந்த எச்சரிக்கைகள்"},
    "advice": {"en": "What to do", "si": "කළ යුත්තේ", "ta": "என்ன செய்ய வேண்டும்"},
    "links_found": {"en": "Links found", "si": "හමු වූ සබැඳි", "ta": "கண்டறிந்த இணைப்புகள்"},
    "scam_disclaimer": {
        "en": "This is a risk estimate, not an official decision. Confirm with the issuing office.",
        "si": "මෙය අවදානම් ඇස්තමේන්තුවක් මිස නිල තීරණයක් නොවේ. නිකුත් කළ කාර්යාලය සමඟ තහවුරු කරගන්න.",
        "ta": "இது ஒரு அபாய மதிப்பீடு மட்டுமே, அதிகாரப்பூர்வ முடிவு அல்ல. வழங்கிய அலுவலகத்துடன் உறுதிப்படுத்தவும்.",
    },
    "scam_needs_gemini": {
        "en": "The risk check needs Gemini, which is not available right now.",
        "si": "අවදානම් පරීක්ෂාවට Gemini අවශ්‍යයි, එය දැනට ලබා ගත නොහැක.",
        "ta": "அபாயச் சோதனைக்கு Gemini தேவை, அது இப்போது கிடைக்கவில்லை.",
    },
}


def t(key: str, lang: str, **kwargs) -> str:
    entry = S.get(key)
    if entry is None:
        return key
    text = entry.get(lang) or entry["en"]
    return text.format(**kwargs) if kwargs else text
