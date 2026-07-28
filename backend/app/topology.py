"""
تحلیل متن خروجی دستورات show cdp neighbors detail و
show lldp neighbors detail سیسکو و استخراج اطلاعات همسایگان.
"""
import re


def parse_cdp_neighbors(text: str):
    neighbors = []
    if not text:
        return neighbors
    blocks = re.split(r'-{5,}', text)
    for block in blocks:
        if "Device ID" not in block:
            continue
        name_match = re.search(r'Device ID:\s*(\S+)', block)
        ip_match = re.search(r'IP address:\s*([\d.]+)', block)
        platform_match = re.search(r'Platform:\s*([^,]+),', block)
        local_intf_match = re.search(r'Interface:\s*([^\s,]+)', block)
        remote_intf_match = re.search(r'Port ID \(outgoing port\):\s*(\S+)', block)
        if name_match:
            neighbors.append({
                "neighbor_name": name_match.group(1).split(".")[0],
                "neighbor_ip": ip_match.group(1) if ip_match else None,
                "neighbor_platform": platform_match.group(1).strip() if platform_match else None,
                "local_interface": local_intf_match.group(1) if local_intf_match else None,
                "remote_interface": remote_intf_match.group(1) if remote_intf_match else None,
                "protocol": "cdp",
            })
    return neighbors


def parse_lldp_neighbors(text: str):
    neighbors = []
    if not text:
        return neighbors
    blocks = re.split(r'-{5,}', text)
    for block in blocks:
        if "Local Intf" not in block and "System Name" not in block:
            continue
        name_match = re.search(r'System Name:\s*(\S+)', block)
        local_intf_match = re.search(r'Local Intf:\s*(\S+)', block)
        remote_intf_match = re.search(r'Port id:\s*(\S+)', block)
        ip_match = re.search(r'IP:\s*([\d.]+)', block)
        if name_match or local_intf_match:
            neighbors.append({
                "neighbor_name": (name_match.group(1).split(".")[0] if name_match else None),
                "neighbor_ip": ip_match.group(1) if ip_match else None,
                "neighbor_platform": None,
                "local_interface": local_intf_match.group(1) if local_intf_match else None,
                "remote_interface": remote_intf_match.group(1) if remote_intf_match else None,
                "protocol": "lldp",
            })
    return neighbors
