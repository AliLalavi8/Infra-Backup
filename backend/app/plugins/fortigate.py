import requests

from .base import BackupPlugin


class FortigatePlugin(BackupPlugin):
    def get_config(self) -> bytes:
        url = f"https://{self.host}:{self.port}/api/v2/monitor/system/config/backup"
        params = {"access_token": self.api_token, "scope": "global"}
        response = requests.get(url, params=params, verify=False, timeout=30)
        response.raise_for_status()
        return response.content
