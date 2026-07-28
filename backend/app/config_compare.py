import re
import difflib

VOLATILE_PATTERNS = [
    r'^Building configuration.*$',
    r'^Current configuration.*$',
    r'^!\s*Last configuration change.*$',
    r'^!\s*NVRAM config last updated.*$',
    r'^ntp clock-period.*$',
]


def normalize_config(text: str):
    lines = text.splitlines()
    cleaned = []
    for line in lines:
        stripped = line.rstrip()
        if not stripped.strip():
            continue
        skip = False
        for pattern in VOLATILE_PATTERNS:
            if re.match(pattern, stripped.strip(), re.IGNORECASE):
                skip = True
                break
        if not skip:
            cleaned.append(stripped)
    return cleaned


def compare_configs(running_text: str, startup_text: str):
    running_lines = normalize_config(running_text)
    startup_lines = normalize_config(startup_text)
    if running_lines == startup_lines:
        return False, None
    diff = list(difflib.unified_diff(
        startup_lines, running_lines,
        fromfile="startup-config", tofile="running-config", lineterm=""
    ))
    diff_text = "\n".join(diff)
    if len(diff_text) > 50000:
        diff_text = diff_text[:50000] + "\n... (خروجی طولانی است، بخشی از آن نمایش داده شد)"
    return True, diff_text
