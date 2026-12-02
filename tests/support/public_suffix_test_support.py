"""A small deterministic PSL for parser and artifact fixtures."""

import hashlib


TEST_PSL = """\
// ===BEGIN ICANN DOMAINS===
ac.uk
app
au
biz
ca
cn
co.jp
co.uk
com
com.au
de
dev
edu
eu
fr
gov
info
io
jp
net
nl
org
ru
uk
xyz
// ===END ICANN DOMAINS===
// ===BEGIN PRIVATE DOMAINS===
blogspot.com
github.io
// ===END PRIVATE DOMAINS===
"""


def fixture_public_suffix_snapshot() -> dict[str, str]:
    """Return the deterministic PSL fixture with its checksum."""
    return {"text": TEST_PSL, "sha256": hashlib.sha256(TEST_PSL.encode()).hexdigest()}
