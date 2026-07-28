from netmiko import ConnectHandler

from .base import BackupPlugin


class CiscoPlugin(BackupPlugin):
    def _connect(self):
        device = {
            "device_type": "cisco_ios",
            "host": self.host,
            "port": self.port,
            "username": self.username,
            "password": self.password,
        }
        if self.enable_password:
            device["secret"] = self.enable_password
        connection = ConnectHandler(**device)
        if self.enable_password:
            try:
                connection.enable()
            except Exception:
                pass
        return connection

    def get_config(self) -> bytes:
        connection = self._connect()
        output = connection.send_command("show running-config")
        connection.disconnect()
        return output.encode("utf-8")

    def get_startup_config(self) -> bytes:
        connection = self._connect()
        output = connection.send_command("show startup-config")
        connection.disconnect()
        return output.encode("utf-8")

    def get_neighbors(self) -> dict:
        connection = self._connect()
        cdp_output = ""
        lldp_output = ""
        try:
            cdp_output = connection.send_command("show cdp neighbors detail")
        except Exception:
            pass
        try:
            lldp_output = connection.send_command("show lldp neighbors detail")
        except Exception:
            pass
        connection.disconnect()
        return {"cdp": cdp_output, "lldp": lldp_output}
