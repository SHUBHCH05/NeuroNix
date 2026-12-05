const Map<String, String> enStrings = <String, String>{
  'app_name': 'NeuroNix',
  'app_tagline': 'Digital Security',
  'footer_disclaimer':
      'Security assessments highlight risk signals only and do not guarantee safety.',
  'zero_detection_disclaimer':
      'Zero detections or a Low Risk rating do not guarantee a message, call, or file is safe. Always verify requests independently through official channels.',
  'inconclusive_disclaimer':
      'Assessment is Inconclusive because full verification could not be completed. Exercise caution until you confirm authenticity independently.',
  'nav_home': 'Home',
  'nav_home_short': 'Home',
  'nav_messages': 'Message Protection',
  'nav_messages_short': 'Messages',
  'nav_files': 'File Scanner',
  'nav_files_short': 'Files',
  'nav_calls': 'Call Protection',
  'nav_calls_short': 'Calls',
  'nav_threat_intel': 'Threat Intelligence',
  'nav_threat_intel_short': 'Intel',
  'nav_history': 'Security History',
  'nav_history_short': 'History',
  'nav_training': 'Security Training',
  'nav_training_short': 'Training',
  'nav_settings': 'Privacy Settings',
  'nav_settings_short': 'Privacy',
  'language_label': 'Language',
  'status_checking': 'Checking...',
  'status_connected': 'Service Connected',
  'status_offline': 'Service Offline',
  'retry': 'Retry',
  'cancel': 'Cancel',
  'clear': 'Clear',
  'dashboard_title': 'Security Overview',
  'dashboard_subtitle':
      'Inspect suspicious messages, files, and links with transparent risk scoring and local-first history.',
  'metric_total': 'Total Assessments',
  'metric_high_critical': 'High / Critical Alerts',
  'metric_suspicious': 'Suspicious Items',
  'quick_actions_title': 'Quick Protection Actions',
  'quick_actions_subtitle':
      'Choose an inspection workflow to verify suspicious content',
  'qa_message_title': 'Analyze Message',
  'qa_message_desc':
      'Check SMS, chat, or email text for fraud patterns and links.',
  'qa_file_title': 'Scan File',
  'qa_file_desc':
      'Compute SHA-256 locally and check threat intelligence before upload.',
  'qa_call_title': 'Analyze Call Recording',
  'qa_call_desc':
      'Inspect uploaded call audio for impersonation and urgency tactics.',
  'qa_history_title': 'Review History',
  'qa_history_desc': 'Browse past local and synced security assessments.',
  'qa_settings_title': 'Privacy Settings',
  'qa_settings_desc': 'Manage consent defaults, retention, and service URL.',
  'service_status_title': 'Security Service Status',
  'service_endpoint': 'Endpoint: {url}',
  'check_health': 'Check Health',
  'service_version': 'Service version {version}',
  'web_mode_notice':
      'Running in Web mode. Message analysis, file scanning, local history, and report export are active. Device-level Android file-opening and folder monitoring are available on Android builds only.',
  'device_mode_notice':
      'Running on mobile/desktop. Assessments rely on security indicators and never claim absolute safety.',
  'recent_assessments': 'Recent Assessments',
  'recent_assessments_sub': 'Latest local and synced incident records',
  'view_all': 'View All',
  'no_assessments_title': 'No assessments recorded yet',
  'no_assessments_msg':
      'Analyze a suspicious message or scan a file to build your local security timeline.',
  'analyze_first_msg': 'Analyze First Message',
  'msg_card_title': 'Message Risk Assessment',
  'msg_card_sub':
      'Paste a suspicious SMS, chat message, email, or payment notice for AI Security Analysis and indicator extraction.',
  'msg_content_label': 'Message Content *',
  'msg_content_hint':
      'Paste the full message text, link, OTP request, or urgent claim here...',
  'msg_content_required':
      'Please paste or enter the message content to analyze.',
  'source_platform': 'Source Platform',
  'sender_name': 'Sender Name / Display Label',
  'sender_name_hint': 'e.g. Bank Support, Unknown',
  'sender_phone': 'Sender Phone Number',
  'sender_phone_hint': 'e.g. +1-555-0199',
  'sender_email': 'Sender Email',
  'sender_email_hint': 'e.g. alerts@example.com',
  'included_urls': 'Included URLs (optional)',
  'included_urls_hint': 'Separate multiple links with commas or spaces',
  'situation_context': 'Situation / Context (optional)',
  'situation_context_hint':
      'e.g. Received unexpectedly after an online order or job application',
  'save_msg_history': 'Save assessment to Security History',
  'save_msg_history_sub':
      'Stored locally first and synced with the security service when enabled.',
  'analyzing_message': 'Analyzing Message...',
  'analyze_message_btn': 'Analyze Message',
  'report_exported': 'Report exported ({path}).',
  'report_ready': 'Report ready for export.',
  'file_card_title': 'Privacy-First File Scanner',
  'file_card_sub':
      'Supported formats: PDF, APK, ZIP, DOC/DOCX, XLS/XLSX, PNG, JPG, WEBP (up to 25 MB). Files are hashed locally before any upload.',
  'file_pick_web': 'Click to select a file or drag and drop anywhere here',
  'file_pick_device': 'Tap to choose a document, archive, image, or APK',
  'file_pick_sub':
      'SHA-256 fingerprint is computed locally first. Unknown files ask for explicit consent before external scanning.',
  'save_file_history': 'Save file scan to Security History',
  'scanning_file': 'Scanning File...',
  'check_hash_scan': 'Check Hash & Scan',
  'clear_selection': 'Clear Selection',
  'open_with_app': 'Open With App',
  'step_hash_check':
      'Checking SHA-256 fingerprint against File Threat Intelligence...',
  'step_upload_scan':
      'Uploading file for static inspection and File Threat Intelligence...',
  'step_local_scan':
      'Running local static file inspection without external upload...',
  'consent_file_title': 'External Threat Scan Consent',
  'consent_file_unknown':
      'This file fingerprint was not found in known threat intelligence records.',
  'consent_file_allow':
      'Choose whether to upload the file for external File Threat Intelligence scanning, or restrict analysis to local static inspection only.',
  'consent_file_disabled':
      'External file uploads are disabled in Privacy Settings. You can still run local static inspection without external upload.',
  'static_only_btn': 'Static Inspection Only',
  'consent_scan_btn': 'Consent & Scan File',
  'call_card_title': 'Call Recording Analysis',
  'call_card_sub':
      'Upload an existing call recording (MP3, WAV, M4A, AAC) to inspect metadata, transcription, and social-engineering tactics.',
  'call_never_records':
      'NeuroNix never records phone calls directly. Voice alone cannot verify caller identity—always confirm financial or urgent requests through an official number.',
  'call_pick_hint': 'Select an audio recording (.mp3, .wav, .m4a, .aac)',
  'caller_phone': 'Caller Phone Number (optional)',
  'caller_name': 'Claimed Caller / Organization',
  'call_context': 'Call Context (optional)',
  'call_context_hint':
      'e.g. Caller asked to install a remote support app or share an OTP',
  'caller_saved_contact': 'Caller is in saved contacts',
  'save_call_history': 'Save call assessment to Security History',
  'analyzing_call': 'Analyzing Call Audio...',
  'analyze_recording': 'Analyze Recording',
  'call_consent_title': 'Audio Transcription & Analysis Consent',
  'call_consent_body':
      'To transcribe and analyze "{name}" for impersonation, urgency, or credential requests, the audio must be processed by AI Security Analysis.',
  'call_consent_sub':
      'You can also choose metadata & context inspection only without uploading audio for transcription.',
  'metadata_only_btn': 'Metadata Only',
  'consent_audio_btn': 'Consent & Analyze Audio',
  'audio_details_title': 'Audio Details & Transcript',
  'transcription_status': 'Transcription status: {status}',
  'transcript_label': 'Transcript',
  'suspicious_statements': 'Suspicious Statements Highlighted',
  'threat_title': 'Cross-Incident Threat Correlation',
  'threat_sub':
      'Find shared phone numbers, links, domains, hashes, emails, and impersonated organizations across past incidents.',
  'threat_disclaimer_default':
      'Correlation surfaces shared technical indicators and evidence timelines. Shared wording or formatting never proves two incidents come from the same actor.',
  'correlate_from_incident': 'Correlate From Recorded Incident (optional)',
  'manual_indicator_query': 'Manual indicator query',
  'phones_label': 'Phone Numbers',
  'urls_label': 'URLs',
  'domains_label': 'Domains',
  'emails_label': 'Emails',
  'hashes_label': 'File SHA-256 Hashes (optional)',
  'orgs_label': 'Impersonated Organizations (comma-separated)',
  'text_excerpt_label': 'Message / Call Excerpt (optional)',
  'text_excerpt_hint':
      'Paste suspicious text to extract and correlate indicators automatically.',
  'correlating': 'Correlating...',
  'correlate_btn': 'Correlate Indicators',
  'threat_input_required':
      'Select a recorded incident or enter at least one indicator or text snippet to correlate.',
  'correlation_summary': 'Correlation Summary',
  'correlation_summary_sub':
      'Overall similarity: {similarity} · Related incidents: {count}',
  'no_overlap':
      'No overlapping technical indicators were found across stored incidents.',
  'related_incidents': 'Related Incidents',
  'no_matching_incidents': 'No matching incidents found',
  'no_matching_incidents_msg':
      'Analyze additional messages, files, or calls to build cross-incident indicator coverage.',
  'indicator_timeline': 'Indicator Timeline',
  'indicator_timeline_sub': 'Chronological view of matched incidents',
  'history_title': 'Local-First Security History',
  'history_sub':
      'Assessments are persisted on your device first and optionally synchronized with the security service.',
  'sync_btn': 'Sync',
  'clear_all_btn': 'Clear All',
  'clear_history_title': 'Clear Security History',
  'clear_history_msg':
      'This removes all locally stored assessments (and synced service history when enabled). This action cannot be undone.',
  'back_to_history': 'Back to History',
  'delete_record': 'Delete Record',
  'sync_history_toggle': 'Sync assessments with security service',
  'sync_history_sub':
      'When disabled, history remains strictly local on this browser or device.',
  'filter_hint': 'Filter by title, summary, or risk level...',
  'filter_all': 'All',
  'filter_message': 'Message',
  'filter_file': 'File',
  'filter_call': 'Call',
  'no_history_title': 'No matching security records',
  'no_history_msg':
      'Run a message check or file scan, or adjust your search filters.',
  'synced_label': 'Synced',
  'local_only_label': 'Local only',
  'training_title': 'Interactive Security Training',
  'training_sub':
      'Practice identifying social engineering, phishing links, fake authority pressure, and risky attachments.',
  'training_score': 'Completed: {done} · Score: {score}',
  'all_categories': 'All Categories',
  'no_scenarios_title': 'No training scenarios available',
  'no_scenarios_msg':
      'Connect to the NeuroNix security service to load interactive defense scenarios.',
  'reload_scenarios': 'Reload Scenarios',
  'scenario_progress':
      'Scenario {current} of {total} · {category} · {difficulty}',
  'choose_safest': 'Choose the safest response:',
  'checking': 'Checking...',
  'check_answer': 'Check Answer',
  'previous': 'Previous',
  'next_scenario': 'Next Scenario',
  'red_flags_notice': 'Red Flags to Notice',
  'key_takeaway': 'Key takeaway: {text}',
  'answer_correct': 'Correct (+{score} pts): {explanation}',
  'answer_review': 'Needs review: {explanation}',
  'settings_conn_title': 'Service Connection',
  'settings_conn_sub':
      'Configure the NeuroNix security service endpoint used for assessments and sync.',
  'settings_url_label': 'Security Service Base URL',
  'test_connection': 'Test Connection',
  'reset_default': 'Reset to Default',
  'conn_ok': 'Security service responded successfully.',
  'conn_fail': 'Could not reach the security service at this URL.',
  'settings_pref_title': 'Consent, Language, Retention & Monitoring Preferences',
  'settings_pref_sub':
      'Control language, local-first defaults, external scan consent, and call monitoring preferences.',
  'settings_lang_label': 'App & Analysis Language',
  'settings_sync_toggle': 'Sync assessment history with service',
  'settings_sync_sub':
      'Turn off to keep incident history strictly on this device.',
  'settings_save_default': 'Save new analyses to history by default',
  'settings_ext_file': 'Allow external file scanning when consented',
  'settings_ext_file_sub':
      'When disabled, file scans stay restricted to hash checks and static inspection.',
  'settings_ext_call':
      'Default consent for call audio transcription & AI analysis',
  'settings_ext_call_sub':
      'When off, you are prompted before sending call audio for transcription.',
  'settings_redact': 'Redact sensitive previews in summaries',
  'settings_call_mode': 'Preferred Call Recording Scope (Android)',
  'mode_unsaved_only': 'Unsaved numbers only',
  'mode_all_calls': 'All recordings in selected folder',
  'mode_selected_only': 'Selected numbers only',
  'mode_disabled': 'Disabled',
  'settings_retention': 'Local History Retention Period',
  'days_suffix': '{days} days',
  'saving': 'Saving...',
  'save_preferences': 'Save Preferences',
  'prefs_saved_synced':
      'Privacy preferences saved locally and synced with the security service.',
  'prefs_saved_local':
      'Privacy preferences saved locally (service unreachable for remote sync).',
  'report_default_title': 'Security Assessment Report',
  'report_assessed_meta': 'Assessed {time} · Confidence: {confidence}',
  'export_report': 'Export Report',
  'threat_explanation': 'Threat Explanation',
  'ai_security_analysis': 'AI Security Analysis',
  'confirmed_findings': 'Confirmed Findings',
  'confirmed_findings_sub': 'Verified static or threat intelligence detections',
  'no_confirmed': 'No confirmed threat intelligence detections were reported.',
  'suspicious_signals': 'Suspicious Signals',
  'suspicious_signals_sub': 'Heuristic or behavioral risk indicators',
  'no_suspicious': 'No suspicious behavioral indicators detected.',
  'extracted_indicators': 'Extracted Indicators',
  'extracted_indicators_sub':
      'Phones, links, domains, and identifiers found in input',
  'file_intel_inspection': 'File Threat Intelligence & Inspection',
  'file_intel_inspection_sub': 'Metadata and threat intelligence summary',
  'recommended_next_steps': 'Recommended Next Steps',
  'android_guard_title': 'Pre-Open Security Assessment',
  'android_apk_warning':
      'Android Package (APK) file detected. NeuroNix never silently installs APKs. Only proceed if you completely trust the publisher.',
  'android_high_warning':
      'Elevated security risk detected. Opening this file in another app may expose your device or account.',
  'android_confirm_high':
      'I understand the High/Critical Risk warning and choose to open this file.',
  'android_confirm_std':
      'I want to choose an external application to open this file.',
  'keep_closed': 'Keep Closed',
  'choose_app_open': 'Choose App to Open',
  'android_call_title': 'Call Recording Folder Monitor (Android)',
  'android_call_sub':
      'Monitor a user-selected folder where your call recorder saves audio files, using Storage Access Framework.',
  'android_call_web_title': 'Android Call Recording Folder Monitor',
  'android_call_web_sub': 'Available on Android devices only',
  'android_call_web_msg':
      'Storage Access Framework folder monitoring runs on Android builds only. On Web, use manual audio upload above.',
  'android_call_limitation':
      'Platform limitation: NeuroNix never records calls directly and cannot guarantee real-time scanning. Periodic background checks depend on your recorder saving audio to the selected folder and device battery settings.',
  'select_folder': 'Select Folder',
  'change_folder': 'Change Folder',
  'no_saf_folder': 'No SAF recording folder selected yet',
  'monitoring_rule': 'Monitoring Rule',
  'all_audio_in_folder': 'All audio files in folder',
  'require_confirm_audio':
      'Require confirmation before analyzing discovered audio',
  'delete_temp_copies': 'Delete temporary inspection copies immediately',
  'selected_numbers': 'Selected Numbers (comma-separated, optional)',
  'excluded_numbers': 'Excluded Numbers (comma-separated, optional)',
  'save_rules': 'Save Rules',
  'check_folder_now': 'Check Folder Now',
  'pending_recordings': 'Discovered Recordings Pending Review',
  'inspect_btn': 'Inspect',
  'android_msg_title': 'Android Message Integration',
  'android_msg_sub':
      'Share suspicious text directly to NeuroNix from any messaging app.',
  'android_msg_notice':
      'Android & store permission notice: NeuroNix never reads private messaging databases (such as encrypted chat apps) and does not request restricted background SMS inbox access. Use the system Share menu to send suspicious messages for analysis.',
  'accept_share_intents': 'Accept Android Share-to-NeuroNix text intents',
  'accept_share_intents_sub':
      'Pre-fills this form when you share a message from another app.',
};
