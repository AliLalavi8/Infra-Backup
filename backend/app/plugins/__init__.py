from .cisco import CiscoPlugin
from .fortigate import FortigatePlugin

# برای اضافه کردن دستگاه جدید در آینده: یک فایل پلاگین جدید در همین پوشه بساز
# و یک خط اینجا اضافه کن. نیازی به تغییر بقیه کدها نیست.
PLUGIN_MAP = {
    "cisco": CiscoPlugin,
    "fortigate": FortigatePlugin,
}
