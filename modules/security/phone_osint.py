"""
Phone Number Intelligence (OSINT)
==================================
Looks up what can be learned from a phone number ITSELF: whether it is a
validly-formed number, which country/region issued it, which carrier range
it was originally allocated to, landline vs mobile vs VoIP, likely timezone,
and standard formatting (E.164 / international / national).

What this tool deliberately does NOT do
----------------------------------------
It does not try to resolve a number to a person's name, address, social
media accounts, or any other personal record (no "reverse lookup", no
scraping of leaked databases, no people-search). That crosses from
analysing a number into profiling a person, which this toolkit does not do.
Use it to vet a suspicious number that contacted you, sanity-check a
contact list, or as part of authorized recon -- not to track someone.

Standalone module: only the Python standard library is used. If the
`phonenumbers` package (Google libphonenumber) happens to be installed, it
is used for far more accurate validation/formatting; otherwise a built-in
fallback (good for Iranian numbers especially, decent elsewhere) kicks in.

Wire it into your menu with:
    from security.phone_osint import phone_osint
"""
from __future__ import annotations

import csv
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

try:
    import phonenumbers  # type: ignore
    from phonenumbers import geocoder, carrier as pn_carrier, timezone as pn_timezone
    HAVE_PHONENUMBERS = True
except ImportError:
    HAVE_PHONENUMBERS = False


# ---------- Public numbering-plan data ----------
# All of this is publicly published allocation/dialing-plan data (ITU calling
# codes, national regulators' operator block assignments, city area codes).
# None of it is personal data about any individual.

CALLING_CODES: dict[str, str] = {
    "1": "United States / Canada", "7": "Russia / Kazakhstan", "20": "Egypt",
    "27": "South Africa", "30": "Greece", "31": "Netherlands", "32": "Belgium",
    "33": "France", "34": "Spain", "36": "Hungary", "39": "Italy", "40": "Romania",
    "41": "Switzerland", "43": "Austria", "44": "United Kingdom", "45": "Denmark",
    "46": "Sweden", "47": "Norway", "48": "Poland", "49": "Germany", "51": "Peru",
    "52": "Mexico", "53": "Cuba", "54": "Argentina", "55": "Brazil", "56": "Chile",
    "57": "Colombia", "58": "Venezuela", "60": "Malaysia", "61": "Australia",
    "62": "Indonesia", "63": "Philippines", "64": "New Zealand", "65": "Singapore",
    "66": "Thailand", "81": "Japan", "82": "South Korea", "84": "Vietnam",
    "86": "China", "90": "Turkey", "91": "India", "92": "Pakistan",
    "93": "Afghanistan", "94": "Sri Lanka", "95": "Myanmar", "98": "Iran",
    "211": "South Sudan", "212": "Morocco", "213": "Algeria", "216": "Tunisia",
    "218": "Libya", "220": "Gambia", "221": "Senegal", "233": "Ghana",
    "234": "Nigeria", "237": "Cameroon", "244": "Angola", "249": "Sudan",
    "251": "Ethiopia", "254": "Kenya", "255": "Tanzania", "256": "Uganda",
    "260": "Zambia", "263": "Zimbabwe", "264": "Namibia", "27 ": "South Africa",
    "351": "Portugal", "352": "Luxembourg", "353": "Ireland", "354": "Iceland",
    "355": "Albania", "356": "Malta", "357": "Cyprus", "358": "Finland",
    "359": "Bulgaria", "370": "Lithuania", "371": "Latvia", "372": "Estonia",
    "373": "Moldova", "374": "Armenia", "375": "Belarus", "376": "Andorra",
    "380": "Ukraine", "381": "Serbia", "382": "Montenegro", "385": "Croatia",
    "386": "Slovenia", "387": "Bosnia and Herzegovina", "389": "North Macedonia",
    "420": "Czech Republic", "421": "Slovakia", "423": "Liechtenstein",
    "852": "Hong Kong", "853": "Macau", "855": "Cambodia", "856": "Laos",
    "880": "Bangladesh", "886": "Taiwan", "960": "Maldives", "961": "Lebanon",
    "962": "Jordan", "963": "Syria", "964": "Iraq", "965": "Kuwait",
    "966": "Saudi Arabia", "967": "Yemen", "968": "Oman", "970": "Palestine",
    "971": "United Arab Emirates", "972": "Israel", "973": "Bahrain",
    "974": "Qatar", "975": "Bhutan", "976": "Mongolia", "977": "Nepal",
    "992": "Tajikistan", "993": "Turkmenistan", "994": "Azerbaijan",
    "995": "Georgia", "996": "Kyrgyzstan", "998": "Uzbekistan",
}
# Sorted longest-prefix-first so e.g. "994" is tried before "9".
_SORTED_CALLING_CODES = sorted(CALLING_CODES.keys(), key=len, reverse=True)

# Rough timezone guess per calling code (many countries span several zones;
# this gives the most common/capital one, clearly labelled as approximate).
APPROX_TIMEZONE = {
    "98": "Asia/Tehran (UTC+03:30)", "1": "varies (UTC-10..-4, US/Canada)",
    "44": "Europe/London (UTC+00:00 / +01:00 DST)", "49": "Europe/Berlin (UTC+01:00/+02:00)",
    "33": "Europe/Paris (UTC+01:00/+02:00)", "90": "Europe/Istanbul (UTC+03:00)",
    "971": "Asia/Dubai (UTC+04:00)", "91": "Asia/Kolkata (UTC+05:30)",
    "86": "Asia/Shanghai (UTC+08:00)", "81": "Asia/Tokyo (UTC+09:00)",
    "61": "varies (UTC+08:00..+11:00, Australia)", "7": "varies (UTC+02:00..+12:00)",
}

# ---------- Iran-specific numbering plan ----------
# Source: public operator block allocations published by Iran's CRA (Sazman
# Tanzim Moghararat). Mobile Number Portability (MNP) means a prefix is only
# the ORIGINAL allocation, not proof of the current carrier.

IRAN_MOBILE_PREFIXES: dict[str, str] = {
    "910": "Hamrah-e-Avval (MCI)", "911": "Hamrah-e-Avval (MCI)",
    "912": "Hamrah-e-Avval (MCI)", "913": "Hamrah-e-Avval (MCI)",
    "914": "Hamrah-e-Avval (MCI)", "915": "Hamrah-e-Avval (MCI)",
    "916": "Hamrah-e-Avval (MCI)", "917": "Hamrah-e-Avval (MCI)",
    "918": "Hamrah-e-Avval (MCI)", "919": "Hamrah-e-Avval (MCI)",
    "990": "Hamrah-e-Avval (MCI)", "991": "Hamrah-e-Avval (MCI)",
    "992": "Hamrah-e-Avval (MCI)", "994": "Hamrah-e-Avval (MCI)",
    "901": "Irancell", "902": "Irancell", "903": "Irancell", "905": "Irancell",
    "930": "Irancell", "933": "Irancell", "934": "Irancell", "935": "Irancell",
    "936": "Irancell", "937": "Irancell", "938": "Irancell", "939": "Irancell",
    "941": "Irancell",
    "920": "RighTel", "921": "RighTel", "922": "RighTel",
    "932": "Taliya (fixed-mobile)", "931": "Spadan",
    "995": "Lotus Telecom", "996": "Samantel",
    "999": "Shatel Mobile", "993": "Azartel/Samantel block",
    "904": "Tamin Telecom", "909": "Tamin Telecom",
}

IRAN_AREA_CODES: dict[str, str] = {
    "21": "Tehran", "26": "Alborz (Karaj)", "25": "Qom", "28": "Qazvin",
    "24": "Zanjan", "31": "Isfahan", "32": "Chaharmahal and Bakhtiari (Shahrekord)",
    "34": "Kerman", "35": "Yazd", "36": "Markazi south (Mahallat area)",
    "38": "Semnan", "41": "East Azerbaijan (Tabriz)", "44": "West Azerbaijan (Urmia)",
    "45": "Ardabil", "51": "Khorasan Razavi (Mashhad)", "56": "South Khorasan (Birjand)",
    "58": "North Khorasan (Bojnourd)", "61": "Khuzestan (Ahvaz)",
    "66": "Lorestan (Khorramabad)", "71": "Fars (Shiraz)", "74": "Kohgiluyeh and Boyer-Ahmad (Yasuj)",
    "76": "Hormozgan / South Kerman", "77": "Bushehr", "81": "Hamadan",
    "83": "Kermanshah", "84": "Ilam", "86": "Markazi (Arak)",
    "87": "Kurdistan (Sanandaj)", "88": "Tehran region alt range",
    "13": "Gilan (Rasht)", "11": "Mazandaran (Sari)", "17": "Golestan (Gorgan)",
    "23": "Semnan alt",
}

VOIP_OR_TOLLFREE_HINTS = {
    "800": "toll-free range", "900": "premium-rate range",
}

E164_RE = re.compile(r"^\+?[0-9()\-.\s]{5,20}$")


@dataclass
class PhoneReport:
    raw_input: str
    normalized_e164: str | None = None
    valid: bool = False
    country: str | None = None
    calling_code: str | None = None
    national_number: str | None = None
    line_type: str = "unknown"
    carrier_guess: str | None = None
    region_guess: str | None = None
    timezone_guess: str | None = None
    formats: dict = field(default_factory=dict)
    source: str = "builtin"        # "phonenumbers" or "builtin"
    warnings: list = field(default_factory=list)
    reported_spam: bool | None = None  # only set if a local blocklist was checked


# ---------- Normalisation ----------

def normalize(raw: str) -> str:
    """Strip everything but digits and a single leading '+', expand a leading 00."""
    text = raw.strip()
    text = re.sub(r"[\s().\-]", "", text)
    if text.startswith("00"):
        text = "+" + text[2:]
    if not text.startswith("+") and text.startswith("0"):
        # Local-format number with no country code: caller must supply one.
        return text  # left as-is; caller decides what default country to assume
    if not text.startswith("+"):
        text = "+" + text
    return text


def _match_calling_code(digits: str) -> str | None:
    for code in _SORTED_CALLING_CODES:
        if digits.startswith(code):
            return code
    return None


# ---------- Builtin (no-dependency) analysis ----------

def _analyze_builtin(raw: str, default_country_code: str | None) -> PhoneReport:
    report = PhoneReport(raw_input=raw, source="builtin")
    normalized = normalize(raw)

    if normalized.startswith("0") and default_country_code:
        # Local/national format: assume it belongs to `default_country_code`.
        normalized = "+" + default_country_code + normalized.lstrip("0")

    if not normalized.startswith("+"):
        report.warnings.append("No country code given and no default assumed; cannot fully analyze.")
        report.normalized_e164 = normalized
        return report

    digits = normalized[1:]
    if not digits.isdigit() or not (6 <= len(digits) <= 15):
        report.warnings.append("Does not look like a valid phone number (wrong length or non-digit characters).")
        report.normalized_e164 = normalized
        return report

    code = _match_calling_code(digits)
    if code is None:
        report.warnings.append("Unrecognized country calling code.")
        report.normalized_e164 = normalized
        return report

    national = digits[len(code):]
    report.normalized_e164 = f"+{code}{national}"
    report.calling_code = code
    report.country = CALLING_CODES.get(code, "Unknown")
    report.national_number = national
    report.timezone_guess = APPROX_TIMEZONE.get(code, "unknown (not in lookup table)")
    report.formats = {
        "e164": f"+{code}{national}",
        "international": f"+{code} {national}",
        "national": "0" + national if code != "1" else national,
    }

    if code == "98":
        _enrich_iran(report, national)
    else:
        for hint_prefix, label in VOIP_OR_TOLLFREE_HINTS.items():
            if national.startswith(hint_prefix):
                report.line_type = "toll-free/premium (heuristic)"
                report.carrier_guess = label
        report.warnings.append(
            "Detailed carrier/line-type data is only built in for Iran; "
            "for other countries only country + basic validity are shown "
            "(install the 'phonenumbers' package for full worldwide support)."
        )

    # Basic plausibility: valid if length is in a sane range for the country.
    report.valid = 6 <= len(national) <= 12
    return report


def _enrich_iran(report: PhoneReport, national: str) -> None:
    if national.startswith("9") and len(national) == 10:
        prefix = national[:3]
        report.line_type = "mobile"
        report.carrier_guess = IRAN_MOBILE_PREFIXES.get(
            prefix, f"unknown/newer block ({prefix})"
        )
        report.region_guess = "nationwide (mobile)"
        report.valid = True
        report.warnings.append(
            "Carrier is the ORIGINAL allocation only. Mobile Number Portability "
            "(MNP) lets a subscriber move to another carrier and keep the number, "
            "so the current carrier may differ."
        )
    elif len(national) in (9, 10) and not national.startswith("9"):
        area_len = 2 if national[:2] in IRAN_AREA_CODES else 0
        area = national[:area_len] if area_len else None
        report.line_type = "landline"
        report.region_guess = IRAN_AREA_CODES.get(area, "unknown area code") if area else "unknown area code"
        report.valid = True
    else:
        report.line_type = "unknown"
        report.warnings.append("Number length does not match a known Iranian mobile or landline pattern.")
        report.valid = False


# ---------- phonenumbers-backed analysis (used when the package is installed) ----------

def _analyze_with_phonenumbers(raw: str, default_region: str | None) -> PhoneReport:
    report = PhoneReport(raw_input=raw, source="phonenumbers")
    try:
        parsed = phonenumbers.parse(raw, default_region)
    except phonenumbers.NumberParseException as error:
        report.warnings.append(f"Could not parse: {error}")
        return report

    report.valid = phonenumbers.is_valid_number(parsed)
    report.calling_code = str(parsed.country_code)
    report.country = geocoder.description_for_number(parsed, "en") or CALLING_CODES.get(report.calling_code)
    report.national_number = str(parsed.national_number)
    report.normalized_e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    report.formats = {
        "e164": report.normalized_e164,
        "international": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
        "national": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL),
    }
    number_type = phonenumbers.number_type(parsed)
    type_map = {
        phonenumbers.PhoneNumberType.MOBILE: "mobile",
        phonenumbers.PhoneNumberType.FIXED_LINE: "landline",
        phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "landline or mobile",
        phonenumbers.PhoneNumberType.VOIP: "VoIP",
        phonenumbers.PhoneNumberType.TOLL_FREE: "toll-free",
        phonenumbers.PhoneNumberType.PREMIUM_RATE: "premium-rate",
        phonenumbers.PhoneNumberType.PERSONAL_NUMBER: "personal number service",
        phonenumbers.PhoneNumberType.PAGER: "pager",
        phonenumbers.PhoneNumberType.UAN: "UAN",
        phonenumbers.PhoneNumberType.UNKNOWN: "unknown",
    }
    report.line_type = type_map.get(number_type, "unknown")
    report.carrier_guess = pn_carrier.name_for_number(parsed, "en") or None
    if not report.carrier_guess:
        report.warnings.append("No carrier name available (common for ported numbers or this region).")
    zones = pn_timezone.time_zones_for_number(parsed)
    report.timezone_guess = ", ".join(zones) if zones else "unknown"
    return report


def analyze(raw: str, default_country_code: str | None = "98") -> PhoneReport:
    """
    Analyze one phone number.
    default_country_code: calling code (e.g. "98") assumed when the number is
    given in local/national format without a '+'. Pass None to require '+'.
    """
    if HAVE_PHONENUMBERS:
        default_region = _code_to_region_guess(default_country_code)
        return _analyze_with_phonenumbers(raw, default_region)
    return _analyze_builtin(raw, default_country_code)


def _code_to_region_guess(code: str | None) -> str | None:
    # phonenumbers wants an ISO region ("IR"), not a calling code; this tiny
    # map covers the handful of defaults this tool actually offers.
    return {"98": "IR", "1": "US", "44": "GB", "49": "DE", "90": "TR"}.get(code or "")


# ---------- Optional local spam/report blocklist (self-hosted, no 3rd-party lookup) ----------

def check_local_blocklist(e164_number: str, blocklist_path: Path) -> bool | None:
    """
    Check a number against a CSV the user maintains themselves (e.g. numbers
    THEY personally reported). Returns None if the file doesn't exist --
    this never calls out to a third-party "who called me" service.
    """
    if not blocklist_path.exists():
        return None
    try:
        with open(blocklist_path, newline="", encoding="utf-8") as handle:
            for row in csv.reader(handle):
                if row and normalize(row[0]) == e164_number:
                    return True
    except OSError:
        return None
    return False


# ---------- Presentation ----------

def print_report(report: PhoneReport) -> None:
    def line(label, value):
        if value not in (None, ""):
            print(f"  {label:<18}: {value}")

    print(f"\nInput: {report.raw_input}")
    print("-" * 50)
    if not report.normalized_e164 or (not report.country and not report.valid):
        print("  Could not confidently analyze this number.")
    line("Valid-looking", "yes" if report.valid else "no")
    line("E.164", report.formats.get("e164") if report.formats else report.normalized_e164)
    line("International", report.formats.get("international") if report.formats else None)
    line("National", report.formats.get("national") if report.formats else None)
    line("Country", report.country)
    line("Calling code", f"+{report.calling_code}" if report.calling_code else None)
    line("Line type", report.line_type)
    line("Original carrier", report.carrier_guess)
    line("Region (within country)", report.region_guess)
    line("Timezone (approx.)", report.timezone_guess)
    if report.reported_spam is not None:
        line("In your local report list", "YES" if report.reported_spam else "no")
    line("Data source", "phonenumbers library (high accuracy)" if report.source == "phonenumbers"
         else "built-in table (Iran: detailed · elsewhere: basic)")
    for warning in report.warnings:
        print(f"  [!] {warning}")


def build_report_dict(report: PhoneReport) -> dict:
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "raw_input": report.raw_input,
        "normalized_e164": report.normalized_e164,
        "valid": report.valid,
        "country": report.country,
        "calling_code": report.calling_code,
        "line_type": report.line_type,
        "carrier_guess": report.carrier_guess,
        "region_guess": report.region_guess,
        "timezone_guess": report.timezone_guess,
        "formats": report.formats,
        "source": report.source,
        "reported_spam": report.reported_spam,
        "warnings": report.warnings,
    }


def export_report(report: PhoneReport, path: Path, fmt: str) -> None:
    data = build_report_dict(report)
    if fmt == "json":
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    elif fmt == "csv":
        with open(path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(list(data.keys()))
            writer.writerow([json.dumps(v, ensure_ascii=False) if isinstance(v, (list, dict)) else v
                              for v in data.values()])
    else:
        lines = [f"{k}: {v}" for k, v in data.items()]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------- Menu ----------

def _ask(prompt: str, default: str = "") -> str:
    value = input(prompt).strip()
    return value or default


def phone_osint() -> None:
    """Entry point: analyze one or more phone numbers' public metadata."""
    print("\n=== Phone Number Intelligence (metadata only) ===")
    if not HAVE_PHONENUMBERS:
        print("[i] 'phonenumbers' package not found -- using the built-in table")
        print("    (best coverage for Iranian numbers; basic elsewhere).")
    print("This tool reads only what the number format itself reveals: country,")
    print("carrier block, line type, timezone. It does NOT look up the owner's")
    print("name, address, or social media.\n")

    default_cc = _ask("Default country code to assume for local numbers [Enter = 98]: ", "98") or None

    raw = _ask("Phone number (e.g. +989123456789 or 0912xxxxxxx): ")
    if not raw:
        print("[!] No number entered.")
        return

    report = analyze(raw, default_country_code=default_cc)

    blocklist_choice = _ask("Check against your own local report list file? (y/N): ").lower()
    if blocklist_choice == "y":
        path_str = _ask("Path to CSV (one number per line) [Enter = ~/.terminal_toolkit/reported_numbers.csv]: ",
                         str(Path.home() / ".terminal_toolkit" / "reported_numbers.csv"))
        if report.normalized_e164:
            report.reported_spam = check_local_blocklist(report.normalized_e164, Path(path_str).expanduser())

    print_report(report)

    choice = _ask("\nExport report? (json/csv/txt/Enter = skip): ").lower()
    if choice in ("json", "csv", "txt"):
        safe_name = re.sub(r"[^0-9A-Za-z+]", "_", report.normalized_e164 or raw)
        default_name = f"phone_{safe_name}.{choice}"
        filename = _ask(f"File name [Enter = {default_name}]: ", default_name)
        try:
            export_report(report, Path(filename).expanduser(), choice)
            print(f"[+] Saved to {filename}")
        except OSError as error:
            print(f"[!] Could not write file: {error}")


run_phone_osint = phone_osint


if __name__ == "__main__":
    phone_osint()
