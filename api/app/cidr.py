import ipaddress

MIN_PREFIXLEN = 16  # largest network we allow is a /16
MAX_PREFIXLEN = 24  # the scanner works in /24 units


def parse_target(target: str) -> tuple[ipaddress.IPv4Network, list[str]]:
    """Validate a target CIDR (up to /16) and split it into /24 strings.

    Raises ValueError with a user-facing message when invalid.
    """
    try:
        net = ipaddress.ip_network(target.strip(), strict=False)
    except ValueError:
        raise ValueError(f"'{target}' is not a valid IPv4 CIDR (e.g. 10.0.0.0/16)")

    if net.version != 4:
        raise ValueError("Only IPv4 targets are supported")
    if net.prefixlen < MIN_PREFIXLEN:
        raise ValueError(
            f"Target /{net.prefixlen} is larger than a /{MIN_PREFIXLEN}; split it into smaller ranges"
        )
    if net.prefixlen > MAX_PREFIXLEN:
        raise ValueError(f"Target /{net.prefixlen} is smaller than a /{MAX_PREFIXLEN}; use /24 or larger")

    subnets = [str(s) for s in net.subnets(new_prefix=MAX_PREFIXLEN)]
    return net, subnets
