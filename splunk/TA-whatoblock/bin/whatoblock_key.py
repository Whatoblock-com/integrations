"""The API key in storage/passwords and the key holds file, shared by the search commands."""

import configparser
import json
import os

from splunklib.binding import HTTPError

import whatoblock_api

APP = "TA-whatoblock"
CREDENTIAL = "storage/passwords/whatoblock:api_key:"
APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _version():
    """The app version from default/app.conf, the one place it is kept."""
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read(os.path.join(APP_DIR, "default", "app.conf"), encoding="utf-8")
        return parser.get("launcher", "version")
    except (configparser.Error, OSError):
        return "unknown"


VERSION = _version()


class MissingKey(Exception):
    pass


def read(service):
    """The stored API key, read with the session of the user who runs the search."""
    try:
        response = service.get(CREDENTIAL, owner="nobody", app=APP, output_mode="json")
    except HTTPError as err:
        reason = {404: "it is not stored", 403: "the role lacks list_storage_passwords"}
        raise MissingKey(
            f"cannot read the API key from storage/passwords (HTTP {err.status}"
            f"{': ' + reason[err.status] if err.status in reason else ''}), "
            "see the TA-whatoblock README."
        ) from None
    try:
        key = json.loads(response.body.read())["entry"][0]["content"]["clear_password"].strip()
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        raise MissingKey("the stored API key could not be read, store it again.") from None
    if not whatoblock_api.valid_key(key):
        # A pasted typographic quote or a line break would otherwise fail in the HTTP library.
        raise MissingKey("the stored API key holds characters no key has, store it again.")
    return key


def holds():
    """Keys held after 401 or quota_exhausted, kept in the app's own folder."""
    return whatoblock_api.Holds(os.path.join(APP_DIR, "var", "holds.json"))
