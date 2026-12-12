"""Hostname validation and registrable-domain (eTLD+1) computation.

This module is the single source of truth for what a hostname is and what a
single DNS label is. Every stage that reads or writes a domain-derived string
validates through it: :mod:`extract_domains` (step 1, Certificate Transparency
input), :mod:`preprocess` (step 2), :mod:`similarity` (step 3),
:mod:`clustering` (step 4), :mod:`base_domain` (step 5) and :mod:`detect_new`
(step 6, analyst-supplied seed list).

Keeping one definition is what makes the project's security invariant checkable:
because every reader validates and every writer also runs :func:`safe_cell`, no
cell reaching a generated CSV or a line-oriented format can start with a
spreadsheet formula prefix, and no input cell can inject an extra record.
"""

import re

import idna
from publicsuffixlist import PublicSuffixList

# A hostname: dot-separated labels of letters/digits/hyphens ending in an
# alphabetic TLD or an internationalized TLD in its punycode form. Deliberately
# stricter than RFC 1123 - it exists to reject the prose, URLs and disclaimer
# text that crt.sh mixes into ``name_value``.
_LABEL = r"[a-z0-9]([a-z0-9-]*[a-z0-9])?"
_TLD = r"(?:[a-z]{2,}|xn--[a-z0-9-]*[a-z0-9])"
_FQDN_RE = re.compile(rf"^{_LABEL}(\.{_LABEL})*\.{_TLD}$")
_LABEL_RE = re.compile(rf"^{_LABEL}$")

# DNS limits from RFC 1035. A label longer than 63 octets is invalid, and the
# full textual hostname is capped at 253 octets (255 including length bytes).
_MAX_LABEL_LENGTH = 63
_MAX_HOSTNAME_LENGTH = 253

# UTS #46 maps these ideographic/full-width full stops to an ASCII dot. The
# mapping happens before splitting, otherwise ``example。<tld>`` would be treated
# as one label.
_DOT_VARIANTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})

# The Public Suffix List, bundled with the package so the lookup is offline and
# deterministic. ``accept_unknown=True`` treats an unlisted final label as a
# suffix, which keeps newly delegated TLDs working without a code change.
_PSL = PublicSuffixList(accept_unknown=True)

# Characters that would either end a line early or make a spreadsheet evaluate a
# cell as a formula. ``=`` ``+`` ``-`` ``@`` are the classic CSV injection
# prefixes; the C0 range covers embedded newlines and NUL, which would otherwise
# let one input cell forge extra records in a line-oriented format such as
# clusters.txt.
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f\u0085\u2028\u2029]")
DANGEROUS_PREFIXES = ("=", "+", "-", "@")

# Public suffixes made of more than one label. This curated set takes precedence
# over the PSL for the suffixes it contains: it needs no list lookup, and it
# pins the behaviour the project already documents for cases such as ``sch.uk``,
# where the PSL's ``*.sch.uk`` wildcard would otherwise treat each school as a
# public suffix instead of the registrable domain an analyst cares about. Every
# other suffix is resolved through the bundled PSL, so exotic multi-label and
# private suffixes (``com.ar``, ``github.io``, ``ide.kyoto.jp``) are covered
# without maintaining this table by hand. Add entries here only when a concrete
# case needs to override the PSL.
MULTI_LABEL_SUFFIXES = frozenset(
    {
        # United Kingdom
        "co.uk",
        "org.uk",
        "me.uk",
        "ltd.uk",
        "plc.uk",
        "net.uk",
        "sch.uk",
        "ac.uk",
        "gov.uk",
        "nhs.uk",
        "police.uk",
        # Australia / New Zealand
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "gov.au",
        "id.au",
        "asn.au",
        "co.nz",
        "net.nz",
        "org.nz",
        "govt.nz",
        "ac.nz",
        # Americas
        "com.br",
        "net.br",
        "org.br",
        "gov.br",
        "edu.br",
        "com.mx",
        "org.mx",
        "gob.mx",
        "edu.mx",
        "com.ar",
        "com.co",
        "com.pe",
        "com.ve",
        "com.uy",
        "com.ec",
        "co.cr",
        "co.in",
        # Asia / Middle East / Africa
        "com.cn",
        "net.cn",
        "org.cn",
        "gov.cn",
        "edu.cn",
        "com.hk",
        "com.tw",
        "com.sg",
        "com.my",
        "com.ph",
        "com.vn",
        "com.pk",
        "com.sa",
        "com.eg",
        "com.ng",
        "com.gh",
        "co.za",
        "co.ke",
        "co.jp",
        "co.kr",
        "co.il",
        "co.th",
        "com.tr",
        "com.bh",
        "com.kw",
        "com.qa",
    }
)


def _ascii_label(label: str) -> str | None:
    """Return ``label`` as a lowercase ASCII DNS label, or ``None``.

    Non-ASCII labels go through IDNA2008 with UTS #46 mapping (the ``idna``
    package), which is what turns ``münchen`` into ``xn--mnchen-3ya``. The
    stdlib ``idna`` codec is deliberately not used: it implements IDNA2003,
    which maps ``faß`` to ``fass`` and would silently rewrite a real IDN
    registrable domain (``xn--fa-hia``) into a different one.

    ASCII labels are validated locally. A label that already starts with
    ``xn--`` is decoded and re-encoded, so a malformed A-label is rejected
    rather than trusted just because it looks like punycode.
    """
    if not label:
        return None
    if label.isascii():
        lowered = label.lower()
        if lowered.startswith("xn--"):
            try:
                decoded = idna.decode(lowered)
                if idna.encode(decoded, uts46=True).decode("ascii") != lowered:
                    return None
            except idna.IDNAError:
                return None
        return lowered
    try:
        return idna.encode(label, uts46=True).decode("ascii")
    except idna.IDNAError:
        return None


def _ascii_hostname(value: str) -> str | None:
    """Convert a candidate hostname to lowercase ASCII, or return ``None``.

    Validates label count, per-label length and total length. It does not decide
    whether the final label is a plausible TLD; :func:`normalize` owns that
    policy.
    """
    candidate = value.translate(_DOT_VARIANTS).strip().rstrip(".")
    labels = candidate.split(".")
    if len(labels) < 2:
        return None
    ascii_labels: list[str] = []
    for label in labels:
        encoded = _ascii_label(label)
        if encoded is None or len(encoded) > _MAX_LABEL_LENGTH:
            return None
        ascii_labels.append(encoded)
    hostname = ".".join(ascii_labels)
    if len(hostname) > _MAX_HOSTNAME_LENGTH:
        return None
    return hostname


def normalize(value: str) -> str | None:
    """Return ``value`` as a bare lowercase ASCII hostname, or ``None``.

    Wildcard and leading-dot prefixes are stripped: crt.sh reports wildcard
    certificates as ``*.example.com``, and the wildcard covers the apex domain,
    so the apex is the name worth analysing. A trailing dot is dropped for the
    same reason.

    Unicode labels are converted to their canonical ASCII (punycode) form, so
    ``münchen.de`` and ``xn--mnchen-3ya.de`` converge on the same string. The
    returned value is always ASCII, which keeps every downstream CSV and text
    format unambiguous.

    Args:
        value: One candidate string, typically a line of a ``name_value`` field.

    Returns:
        The normalized hostname, or ``None`` when the input is not a plausible
        hostname (prose, URLs, spreadsheet formulas, bare TLDs, ...).
    """
    candidate = value.strip()
    while candidate.startswith(("*.", ".")):
        candidate = candidate[2:] if candidate.startswith("*.") else candidate[1:]
    candidate = candidate.rstrip(".")
    if not candidate:
        return None
    hostname = _ascii_hostname(candidate)
    if hostname is None or not _FQDN_RE.match(hostname):
        return None
    return hostname


def normalize_label(value: str) -> str | None:
    """Return ``value`` as a bare lowercase ASCII DNS label, or ``None``.

    The similarity, clustering and base-domain stages work on a single label
    (``ad-digital`` from ``ad-digital.com``), not a full hostname, so they need
    their own validator: :func:`normalize` demands a TLD and would reject them.
    Unicode labels are converted to punycode for the same reason as in
    :func:`normalize`.

    Args:
        value: One candidate string, e.g. a ``name`` cell from a stage output.

    Returns:
        The normalized label, or ``None`` when it is not a plausible DNS label.
        Comma, quote, bracket and whitespace characters are all rejected, so a
        validated label is safe to join or to write into a line-oriented file.
    """
    candidate = value.translate(_DOT_VARIANTS).strip()
    if not candidate or "." in candidate:
        return None
    label = _ascii_label(candidate)
    if label is None or len(label) > _MAX_LABEL_LENGTH or not _LABEL_RE.match(label):
        return None
    return label


def safe_cell(value: str) -> str:
    """Neutralize a string that is about to be written to CSV or a line format.

    This is the second of two defences, not the first. Callers should validate at
    the reader boundary with :func:`normalize` or :func:`normalize_label`, which
    reject bad input outright; this exists so that a future writer cannot forget
    that and quietly ship a live formula to an analyst's spreadsheet.

    Control characters are dropped and a ``'`` is prepended to the four
    spreadsheet formula prefixes. Prefixing rather than stripping matters:
    ``-`` is legal inside a real domain label, so silently removing it would
    corrupt legitimate data.

    Args:
        value: The string to be written.

    Returns:
        A string that is inert in a spreadsheet and cannot add lines to a text
        format. For already-validated input this is the identity function.
    """
    cleaned = _CONTROL_RE.sub("", value)
    if cleaned.startswith(DANGEROUS_PREFIXES):
        return "'" + cleaned
    return cleaned


def registrable_domain(value: str) -> str | None:
    """Reduce a hostname to its registrable domain (eTLD+1).

    Multi-label suffixes come from the bundled Public Suffix List, so
    ``www.bank.com.au`` becomes ``bank.com.au``, ``a.b.ide.kyoto.jp`` becomes
    ``b.ide.kyoto.jp`` (PSL wildcard), and ``example.github.io`` stays
    ``example.github.io`` (PSL private suffix). The small curated table above is
    checked first and intentionally overrides the PSL for the suffixes it lists.

    Args:
        value: A hostname, ideally already normalized by :func:`normalize`.

    Returns:
        The registrable domain, or ``None`` if ``value`` is not a usable
        hostname, has no private part (``co.uk``, ``com``), or is an IP-like
        sequence of numeric labels.
    """
    hostname = _ascii_hostname(value)
    if hostname is None or not _FQDN_RE.match(hostname):
        return None
    labels = hostname.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return _PSL.privatesuffix(hostname)
