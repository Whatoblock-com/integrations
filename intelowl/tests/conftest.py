# Copyright 2026 whatoblock.com
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Small stand ins for the IntelOwl modules the analyzer and its test import.

They let the unit test run here without an IntelOwl checkout. Inside IntelOwl the real modules are used,
and the same test also runs IntelOwl's own base test against the migrated AnalyzerConfig.
"""

import enum
import sys
import types
import unittest

from django.conf import settings

settings.configure(STAGE_CI=False, MOCK_CONNECTIONS=False)


def _module(name, **attributes):
    module = types.ModuleType(name)
    module.__dict__.update(attributes)
    sys.modules[name] = module
    return module


class _Choices(enum.Enum):
    pass


class DataModelEvaluations(_Choices):
    TRUSTED = "trusted"
    MALICIOUS = "malicious"


class DataModelTags(_Choices):
    PHISHING = "phishing"
    MALWARE = "malware"
    SOCIAL_ENGINEERING = "social_engineering"
    ANONYMIZER = "anonymizer"
    TOR_EXIT_NODE = "tor_exit_node"
    SCANNER = "scanner"


class ObservableAnalyzer:
    EVALUATIONS = DataModelEvaluations

    def __init__(self, config, **kwargs):
        self._config = config

    def _do_create_data_model(self):
        return True

    def _update_data_model(self, data_model):
        pass


class AnalyzerRunException(Exception):
    pass


class AnalyzerConfigurationException(Exception):
    pass


class MockUpResponse:
    def __init__(self, json_data, status_code, text="", content=b"", url="", headers=None):
        self.json_data = json_data
        self.status_code = status_code
        self.text = text
        self.content = content
        self.url = url
        self.headers = headers or {}

    def json(self):
        return self.json_data


class BaseAnalyzerTest(unittest.TestCase):
    analyzer_class = None


_module("api_app.analyzers_manager.classes", ObservableAnalyzer=ObservableAnalyzer)
_module(
    "api_app.analyzers_manager.exceptions",
    AnalyzerRunException=AnalyzerRunException,
    AnalyzerConfigurationException=AnalyzerConfigurationException,
)
_module("api_app.data_model_manager", __path__=[])
_module(
    "api_app.data_model_manager.enums",
    DataModelTags=DataModelTags,
    DataModelEvaluations=DataModelEvaluations,
)
_module("tests.mock_utils", MockUpResponse=MockUpResponse)
_module(
    "tests.api_app.analyzers_manager.unit_tests.observable_analyzers.base_test_class",
    BaseAnalyzerTest=BaseAnalyzerTest,
)
