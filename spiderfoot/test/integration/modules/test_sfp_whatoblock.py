# Copyright 2026 whatoblock.com
# SPDX-License-Identifier: Apache-2.0
import os
import unittest

import pytest

from modules.sfp_whatoblock import sfp_whatoblock
from sflib import SpiderFoot
from spiderfoot import SpiderFootEvent, SpiderFootTarget


@pytest.mark.usefixtures
class TestModuleIntegrationWhatoblock(unittest.TestCase):

    @unittest.skipUnless(os.environ.get("WHATOBLOCK_API_KEY"), "set WHATOBLOCK_API_KEY to run")
    def test_handleEvent_documentation_address(self):
        """A documentation address is answered not_globally_routable and not counted, so this costs no lookup."""
        sf = SpiderFoot(self.default_options)

        module = sfp_whatoblock()
        module.setup(sf, {"api_key": os.environ["WHATOBLOCK_API_KEY"]})
        # The module does not send documentation addresses on its own.
        module.isRoutable = lambda address: True

        target = SpiderFootTarget("192.0.2.1", "IP_ADDRESS")
        module.setTarget(target)

        events = []
        module.notifyListeners = events.append
        requests = []
        fetch = module.fetch

        def counted_fetch(*args, **kwargs):
            requests.append(args[1])
            return fetch(*args, **kwargs)

        module.fetch = counted_fetch

        root = SpiderFootEvent("ROOT", "192.0.2.1", "", "")
        evt = SpiderFootEvent("IP_ADDRESS", "192.0.2.1", "example module", root)
        result = module.handleEvent(evt)

        self.assertIsNone(result)
        # A refused key sets errorState, so this also checks the key.
        self.assertFalse(module.errorState)
        self.assertEqual(module.failures, 0)
        self.assertEqual(len(requests), 1)
        self.assertEqual(events, [])
