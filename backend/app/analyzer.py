import re

SEVERITY_WEIGHT = {"high": 3, "medium": 2, "low": 1}

DEFAULT_RULES = [
    {
        "title": "استفاده از enable secret به‌جای enable password",
        "pattern": r'^enable secret\s',
        "match_type": "must_contain",
        "severity": "high",
        "recommendation": "دستور «enable secret <رمز قوی>» را تنظیم کنید تا رمز مدیریتی به‌صورت هش‌شده ذخیره شود، نه متن ساده.",
    },
    {
        "title": "استفاده از SSH نسخه ۲",
        "pattern": r'^ip ssh version 2',
        "match_type": "must_contain",
        "severity": "high",
        "recommendation": "دستور «ip ssh version 2» را تنظیم کنید؛ نسخه ۱ آسیب‌پذیری‌های شناخته‌شده دارد.",
    },
    {
        "title": "غیرفعال بودن Telnet روی خطوط مدیریتی (VTY)",
        "pattern": r'transport input (telnet|all)',
        "match_type": "must_not_contain",
        "severity": "high",
        "recommendation": "روی خطوط vty دستور «transport input ssh» را تنظیم کنید تا Telnet غیرفعال شود.",
    },
    {
        "title": "عدم استفاده از SNMP community پیش‌فرض",
        "pattern": r'snmp-server community (public|private)\b',
        "match_type": "must_not_contain",
        "severity": "high",
        "recommendation": "رشته‌های SNMP پیش‌فرض (public/private) ناامن هستند؛ با مقادیر اختصاصی جایگزین کنید.",
    },
    {
        "title": "رمزگذاری پسوردهای ذخیره‌شده در کانفیگ",
        "pattern": r'^service password-encryption',
        "match_type": "must_contain",
        "severity": "medium",
        "recommendation": "دستور «service password-encryption» را فعال کنید.",
    },
    {
        "title": "عدم استفاده از exec-timeout نامحدود",
        "pattern": r'exec-timeout 0 0',
        "match_type": "must_not_contain",
        "severity": "medium",
        "recommendation": "از «exec-timeout 0 0» خودداری کنید؛ مقدار مناسبی مثل «exec-timeout 5 0» تنظیم کنید.",
    },
    {
        "title": "غیرفعال بودن سرور HTTP مدیریتی رمزنگاری‌نشده",
        "pattern": r'^ip http server',
        "match_type": "must_not_contain",
        "severity": "medium",
        "recommendation": "با «no ip http server» رابط وب مدیریتی رمزنگاری‌نشده را غیرفعال کنید.",
    },
    {
        "title": "فعال بودن AAA برای مدیریت متمرکز احراز هویت",
        "pattern": r'^aaa new-model',
        "match_type": "must_contain",
        "severity": "medium",
        "recommendation": "فعال‌سازی «aaa new-model» و اتصال به سرور RADIUS/TACACS+ توصیه می‌شود.",
    },
    {
        "title": "فعال بودن ثبت لاگ (logging)",
        "pattern": r'^logging (host|buffered|trap)',
        "match_type": "must_contain",
        "severity": "medium",
        "recommendation": "حداقل یک مقصد لاگ (مثل «logging buffered» یا «logging host») تنظیم کنید.",
    },
    {
        "title": "وجود بنر هشدار ورود (banner motd)",
        "pattern": r'^banner (motd|login)',
        "match_type": "must_contain",
        "severity": "low",
        "recommendation": "یک «banner motd» برای اعلام هشدار قانونی دسترسی غیرمجاز تنظیم کنید.",
    },
    {
        "title": "تنظیم بودن سرور زمان (NTP)",
        "pattern": r'^ntp server',
        "match_type": "must_contain",
        "severity": "low",
        "recommendation": "حداقل یک «ntp server» تنظیم کنید.",
    },
    {
        "title": "غیرفعال بودن جستجوی خودکار DNS در کنسول",
        "pattern": r'^no ip domain[- ]lookup',
        "match_type": "must_contain",
        "severity": "low",
        "recommendation": "دستور «no ip domain-lookup» را تنظیم کنید.",
    },
]


def analyze_cisco_config(config_text: str, rules: list):
    findings = []
    earned = 0
    total = 0

    for rule in rules:
        weight = SEVERITY_WEIGHT.get(rule.get("severity", "medium"), 2)
        total += weight
        try:
            matched = bool(re.search(rule["pattern"], config_text, re.M | re.I))
        except re.error:
            matched = False

        if rule.get("match_type") == "must_not_contain":
            passed = not matched
        else:
            passed = matched

        if passed:
            earned += weight

        findings.append({
            "id": rule.get("id"),
            "title": rule.get("title"),
            "severity": rule.get("severity", "medium"),
            "passed": passed,
            "recommendation": None if passed else rule.get("recommendation"),
        })

    score = round((earned / total) * 100) if total else 0
    return score, findings
