"""Which EDHOC messages of aiocoap carry an EAD item that means nothing, the same in every run.

aiocoap 0.4.18 adds such an item, of 9 to 40 random bytes under one of four labels, to one message in 64, so that peers
keep ignoring what they do not know (draft-ietf-lake-edhoc-grease, Section 2.1.1). A test that gets one by chance has
another handshake than it had before.
"""

import lakers
from aiocoap.edhoc import GreaseSettings
from aiocoap.numbers.eaditem import EADLabel


def grease_every_message(length):
    """Adds an item with `length` bytes to every EDHOC message with an EAD field, or to none when it is None."""

    def grease_ead(self, eads):
        if length is None:
            return eads
        return [*eads, lakers.EADItem(EADLabel.GREASE4, value=bytes(length), is_critical=False)]

    GreaseSettings.grease_ead = grease_ead
