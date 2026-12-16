import ipaddress

MIN_PREFIXLEN = 16  # largest network we allow is a /16
MAX_PREFIXLEN = 24  # the scanner works in /24 units


def parse_target(target: str) -> tuple[ipaddress.IPv4Network, list[str]]:
    """Validate a target and split it into scan-unit strings.

    Targets between /16 and /24 expand into /24 units (the normal bulk scan).
    Targets finer than /24 - a single address ('10.0.5.64', which is /32) or a
    small range like /25 - become one scan unit addressed exactly: a pinpoint
    probe that finishes in seconds even when the enclosing /24 takes hours
    behind firewalls that drop probes. Raises ValueError with a user-facing
    message when invalid.
    """
    try:
        net = ipaddress.ip_network(target.strip(), strict=False)
    except ValueError:
        raise ValueError(f"'{target}' is not a valid IPv4 address or CIDR (e.g. 10.0.0.0/16)")

    if net.version != 4:
        raise ValueError("Only IPv4 targets are supported")
    if net.prefixlen < MIN_PREFIXLEN:
        raise ValueError(
            f"Target /{net.prefixlen} is larger than a /{MIN_PREFIXLEN}; split it into smaller ranges"
        )

    if net.prefixlen > MAX_PREFIXLEN:
        return net, [str(net)]
    subnets = [str(s) for s in net.subnets(new_prefix=MAX_PREFIXLEN)]
    return net, subnets
