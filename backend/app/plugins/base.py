from abc import ABC, abstractmethod
from typing import Optional


class BackupPlugin(ABC):
    def __init__(self, host: str, port: int, username: str, password: str,
                 api_token: Optional[str] = None, enable_password: Optional[str] = None):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.api_token = api_token
        self.enable_password = enable_password

    @abstractmethod
    def get_config(self) -> bytes:
        raise NotImplementedError
