"""Interactive security training scenarios across all 7 scam categories."""

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from app.i18n import normalize_language
from app.i18n_training import TRAINING_TRANSLATIONS
from app.schemas.intel_training import (
    TrainingOption,
    TrainingScenarioItem,
    TrainingScenariosResponse,
    TrainingSubmitResponse,
)


@dataclass(frozen=True)
class _ScenarioSpec:
    id: str
    category: str
    category_label: str
    title: str
    difficulty: str
    channel: str
    sender_display: str
    prompt_content: str
    options: Tuple[Tuple[str, str], ...]
    correct_option_id: str
    explanation: str
    red_flags: Tuple[str, ...]
    safety_takeaway: str


SCENARIOS: Tuple[_ScenarioSpec, ...] = (
    _ScenarioSpec(
        id="scn_banking_kyc",
        category="banking_kyc_fraud",
        category_label="Fake Bank KYC & Account Block",
        title="Urgent Account Suspension SMS",
        difficulty="Beginner",
        channel="SMS",
        sender_display="+91-98XXX-11220",
        prompt_content=(
            "Dear Customer, your bank account KYC has expired today. Your account will be "
            "permanently blocked within 2 hours. Click http://bit.ly/bank-kyc-99 to update PAN immediately."
        ),
        options=(
            ("opt_click", "Click the link and submit PAN details before the 2-hour deadline."),
            ("opt_reply", "Reply to the SMS asking which branch sent it."),
            ("opt_official", "Ignore the link and check KYC status directly inside your official banking app or branch."),
            ("opt_forward", "Forward the SMS link to family members to check if it loads."),
        ),
        correct_option_id="opt_official",
        explanation=(
            "Banks do not send shortened links from personal mobile numbers threatening a 2-hour shutdown."
        ),
        red_flags=(
            "Personal 10-digit sender number instead of verified bank sender ID.",
            "Shortened URL (bit.ly) hiding the real destination domain.",
            "Artificial 2-hour urgency threat.",
        ),
        safety_takeaway="Always verify account notices directly through your bank's official app or published helpline.",
    ),
    _ScenarioSpec(
        id="scn_otp_theft",
        category="otp_credential_theft",
        category_label="OTP & Credential Theft",
        title="Card Reward Points Expiry Call",
        difficulty="Beginner",
        channel="Phone Call",
        sender_display="Caller claiming Card Services",
        prompt_content=(
            "Your credit card reward points worth Rs 4,500 expire tonight. I have sent a 6-digit "
            "verification code to your phone—read it back to me so I can credit the cash value."
        ),
        options=(
            ("opt_share_otp", "Read out the 6-digit OTP since you did not give them your card number."),
            ("opt_refuse", "Refuse to share the OTP and hang up immediately."),
            ("opt_cvv", "Offer only the card expiry date instead of the OTP."),
            ("opt_callback", "Call back the same unknown mobile number later."),
        ),
        correct_option_id="opt_refuse",
        explanation=(
            "An OTP authorizes a transaction or login—never a reward credit. Sharing it lets the attacker complete fraud."
        ),
        red_flags=(
            "Unsolicited caller asking for an incoming 6-digit OTP.",
            "Same-night expiration pressure to prevent checking.",
        ),
        safety_takeaway="Never read or forward OTPs, PINs, or CVVs to anyone over calls or messages.",
    ),
    _ScenarioSpec(
        id="scn_digital_arrest",
        category="digital_arrest_impersonation",
        category_label="Digital Arrest & Authority Impersonation",
        title="Courier Seizure & Video-Call Warrant",
        difficulty="Intermediate",
        channel="Phone Call",
        sender_display="Unknown Caller (\"Cyber Branch\")",
        prompt_content=(
            "An illegal parcel under your Aadhaar was seized at customs. A digital arrest warrant "
            "has been issued. Stay on this Skype video call, tell no one, and transfer a refundable "
            "clearance deposit to verify your innocence."
        ),
        options=(
            ("opt_pay", "Transfer the clearance deposit to close the case quietly."),
            ("opt_stay", "Stay on the video call for hours without telling family."),
            ("opt_disconnect", "Disconnect immediately; law enforcement never conducts 'digital arrests' or demands clearance payments."),
            ("opt_id", "Send a photo of your Aadhaar and bank statement over chat."),
        ),
        correct_option_id="opt_disconnect",
        explanation=(
            "'Digital arrest' is a well-known impersonation scam combining fear, isolation, and fake clearance deposits."
        ),
        red_flags=(
            "Claims of 'digital arrest' over Skype/WhatsApp video.",
            "Secrecy instruction ('tell no one') to isolate the victim.",
            "Demand for a 'refundable clearance deposit'.",
        ),
        safety_takeaway="Real police or courts never arrest people over video calls or ask for money to clear a case.",
    ),
    _ScenarioSpec(
        id="scn_remote_support",
        category="remote_access_support",
        category_label="Fake Support & Remote-Access Apps",
        title="Screen-Sharing App for Refund",
        difficulty="Intermediate",
        channel="WhatsApp",
        sender_display="Support_Desk_Help",
        prompt_content=(
            "To process your pending ticket refund, install AnyDesk or QuickSupport from this APK link "
            "and share the 9-digit session code with our agent."
        ),
        options=(
            ("opt_install", "Install the APK and share the 9-digit session code."),
            ("opt_decline", "Decline installing any remote-access app or APK and use the official merchant support portal."),
            ("opt_grant", "Install it temporarily and uninstall it after the refund."),
            ("opt_pin", "Enter your banking PIN while screen sharing so they can verify."),
        ),
        correct_option_id="opt_decline",
        explanation=(
            "Remote-access tools let attackers view your screen, intercept OTPs, and control banking apps."
        ),
        red_flags=(
            "Requests installing a remote-access tool or third-party APK for a routine refund.",
            "Asks for a 9-digit remote control session code.",
        ),
        safety_takeaway="Never install remote-access apps or sideload APKs at a stranger's request.",
    ),
    _ScenarioSpec(
        id="scn_payment_manip",
        category="payment_manipulation",
        category_label="UPI / Payment Manipulation",
        title="QR Code to 'Receive' Marketplace Payment",
        difficulty="Beginner",
        channel="WhatsApp",
        sender_display="Buyer_Marketplace",
        prompt_content=(
            "I am ready to buy your sofa! Scan this QR code and enter your UPI PIN to receive Rs 12,000 "
            "directly into your bank account."
        ),
        options=(
            ("opt_scan", "Scan the QR code and enter your UPI PIN to accept the Rs 12,000."),
            ("opt_small", "Test it first with a Rs 1 QR scan."),
            ("opt_reject", "Reject the request—UPI PINs and QR scans authorize outgoing payments, never incoming receipts."),
            ("opt_collect", "Approve the incoming collect notification with your PIN."),
        ),
        correct_option_id="opt_reject",
        explanation=(
            "Entering a UPI PIN after scanning a QR code or approving a collect request sends money OUT of your account."
        ),
        red_flags=(
            "Claims you must scan a QR code or enter a PIN to receive money.",
            "Pressures quick approval via collect request.",
        ),
        safety_takeaway="You never scan a QR code or enter a UPI PIN to receive money.",
    ),
    _ScenarioSpec(
        id="scn_fake_job",
        category="fake_job_task_scam",
        category_label="Fake Job & Prepaid Task Scam",
        title="Telegram Like-and-Earn Prepaid Tasks",
        difficulty="Intermediate",
        channel="Telegram",
        sender_display="HR_Recruiter_Tasks",
        prompt_content=(
            "Earn Rs 3,000–8,000 daily liking videos from home! First 3 tasks paid Rs 150. "
            "To unlock VIP task level 4, deposit Rs 5,000 to our merchant account and receive Rs 6,500 back."
        ),
        options=(
            ("opt_deposit", "Deposit Rs 5,000 since the first Rs 150 payout actually arrived."),
            ("opt_stop", "Stop engaging—small initial payouts are bait before escalating prepaid deposit losses."),
            ("opt_loan", "Borrow money to unlock the higher VIP tier faster."),
            ("opt_docs", "Send passport and bank passbook to prove you are a serious candidate."),
        ),
        correct_option_id="opt_stop",
        explanation=(
            "Task scams pay small amounts initially to build trust, then trap victims with escalating 'prepaid task' deposits."
        ),
        red_flags=(
            "Unsolicited Telegram job offering high daily pay for trivial likes.",
            "Requires depositing your own money to unlock 'VIP' earnings.",
        ),
        safety_takeaway="Legitimate employers never ask you to deposit money to earn wages.",
    ),
    _ScenarioSpec(
        id="scn_investment_crypto",
        category="investment_crypto_fraud",
        category_label="Investment & Crypto Fraud",
        title="Guaranteed 30% Weekly Trading Group",
        difficulty="Advanced",
        channel="WhatsApp",
        sender_display="VIP_Alpha_Signals",
        prompt_content=(
            "Join our institutional VIP trading group! Our AI bot guarantees 30% weekly risk-free "
            "profits in crypto and pre-IPO allotments. Download our exclusive trading APK to start."
        ),
        options=(
            ("opt_join", "Download the APK and invest a test amount."),
            ("opt_avoid", "Avoid the group—guaranteed high risk-free returns and sideloaded trading APKs are classic investment fraud."),
            ("opt_referral", "Invite friends to earn referral bonuses."),
            ("opt_screenshot", "Trust the group because members post profit screenshots."),
        ),
        correct_option_id="opt_avoid",
        explanation=(
            "No legitimate investment guarantees 30% weekly risk-free returns. Fake trading APKs fabricate profit dashboards."
        ),
        red_flags=(
            "Promises guaranteed risk-free high returns.",
            "Distributes an unofficial trading APK outside verified app stores.",
            "Uses social proof screenshots in a closed chat group.",
        ),
        safety_takeaway="Verify brokers with official financial regulators and reject guaranteed-return schemes.",
    ),
)

_SCENARIO_BY_ID: Dict[str, _ScenarioSpec] = {s.id: s for s in SCENARIOS}


class ScenarioNotFoundError(LookupError):
    """Raised when a scenario ID does not exist."""


class InvalidOptionError(ValueError):
    """Raised when the selected option ID does not belong to the scenario."""


def _localized_spec(spec: _ScenarioSpec, language: str) -> Dict[str, object]:
    norm = normalize_language(language)
    base: Dict[str, object] = {
        "category_label": spec.category_label,
        "title": spec.title,
        "difficulty": spec.difficulty,
        "channel": spec.channel,
        "sender_display": spec.sender_display,
        "prompt_content": spec.prompt_content,
        "options": spec.options,
        "explanation": spec.explanation,
        "red_flags": spec.red_flags,
        "safety_takeaway": spec.safety_takeaway,
    }
    if norm == "en":
        return base
    override = TRAINING_TRANSLATIONS.get(spec.id, {}).get(norm, {})
    return {**base, **override}


def list_training_scenarios(
    category: Optional[str] = None,
    language: str = "en",
) -> TrainingScenariosResponse:
    """Return training scenarios (optionally filtered by scam category) in target language."""
    norm = normalize_language(language)
    filtered = [
        s for s in SCENARIOS if category is None or s.category == category
    ]
    items: List[TrainingScenarioItem] = []
    for s in filtered:
        loc = _localized_spec(s, norm)
        opts = loc["options"]
        items.append(
            TrainingScenarioItem(
                id=s.id,
                category=s.category,
                category_label=str(loc["category_label"]),
                title=str(loc["title"]),
                difficulty=str(loc["difficulty"]),
                channel=str(loc["channel"]),
                sender_display=str(loc["sender_display"]),
                prompt_content=str(loc["prompt_content"]),
                options=[TrainingOption(id=oid, label=olabel) for oid, olabel in opts],  # type: ignore[misc]
            )
        )
    categories = list(dict.fromkeys(s.category for s in SCENARIOS))
    return TrainingScenariosResponse(
        scenarios=items,
        total=len(items),
        categories=categories,
    )


def evaluate_training_submission(
    scenario_id: str,
    selected_option_id: str,
    language: str = "en",
) -> TrainingSubmitResponse:
    """Grade a user's training scenario choice and return localized educational feedback."""
    spec = _SCENARIO_BY_ID.get(scenario_id)
    if spec is None:
        raise ScenarioNotFoundError(f"Training scenario '{scenario_id}' not found.")

    valid_ids = {oid for oid, _ in spec.options}
    if selected_option_id not in valid_ids:
        raise InvalidOptionError(
            f"Option '{selected_option_id}' is not valid for scenario '{scenario_id}'."
        )

    loc = _localized_spec(spec, language)
    is_correct = selected_option_id == spec.correct_option_id
    return TrainingSubmitResponse(
        scenario_id=spec.id,
        category=spec.category,
        is_correct=is_correct,
        selected_option_id=selected_option_id,
        correct_option_id=spec.correct_option_id,
        score_awarded=100 if is_correct else 0,
        explanation=str(loc["explanation"]),
        red_flags=list(loc["red_flags"]),  # type: ignore[arg-type]
        safety_takeaway=str(loc["safety_takeaway"]),
    )
