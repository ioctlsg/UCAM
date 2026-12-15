# Small OUI (MAC prefix) -> vendor table for common vendors / hypervisors.
# Extend freely; unknown prefixes just stay NULL.
OUI_VENDORS = {
    "00:0C:29": "VMware",
    "00:05:69": "VMware",
    "00:15:5D": "Microsoft Hyper-V",
    "00:50:56": "VMware",
    "00:1C:42": "Parallels",
    "08:00:27": "VirtualBox",
    "00:16:3E": "Xen",
    "00:0D:3A": "Microsoft Hyper-V",
    "DC:A6:32": "Raspberry Pi Trading",
    "B8:27:EB": "Raspberry Pi Foundation",
    "E4:5F:01": "Raspberry Pi Trading",
    "00:1B:21": "Intel",
    "00:1A:4A": "Intel",
    "3C:7C:3F": "Intel",
    "00:15:17": "Intel",
    "F0:18:98": "Apple",
    "A4:83:E7": "Apple",
    "3C:22:FB": "Apple",
    "B0:B9:8A": "Apple",
    "00:1C:B3": "Apple",
    "AC:BC:32": "Apple",
    "00:1D:4F": "Apple",
    "00:25:00": "Apple",
    "D0:16:07": "Samsung",
    "5C:0A:5B": "Samsung",
    "28:2C:02": "IEEE Registration",
    "B0:4E:26": "HPE",
    "3C:D9:2B": "HPE",
    "00:17:A4": "HPE",
    "00:0F:EA": "Meru Networks",
    "40:4D:8E": "Nintendo",
    "00:25:D3": "Broadcom",
    "00:04:75": "3Com",
    "94:C6:91": "Nouveau Limes",
    "AC:84:C6": "D-Link",
    "C8:D7:19": "Dell",
    "18:66:DA": "Dell",
    "F8:BC:12": "Dell",
    "00:14:22": "DECKtron",
    "64:31:50": "Hewlett Packard",
    "00:1E:C9": "Dell",
    "90:B1:1C": "Nakayco",
    "00:50:43": "Marvell",
    "34:17:EB": "D-Link",
    "1C:39:03": "BBK",
}


def vendor_from_mac(mac: str | None) -> str | None:
    if not mac:
        return None
    oui = mac.upper()[:8]  # first three octets, e.g. "00:0C:29"
    return OUI_VENDORS.get(oui)
