# Copyright (c) 2026 Splunk Inc.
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
import json
import re
from html.parser import HTMLParser

import requests


BASE_URL = "https://malshare.com/api.php?"
REQUEST_TIMEOUT_SECONDS = 30
_RAW_HASH_ROW_LENGTHS = {1: (32,), 3: (32, 40, 64)}
_HTML_MARKUP = re.compile(r"</?[a-z][^<>\r\n]*>|<!doctype\s+html\b|<!--", re.I)


class MalshareError(Exception):
    """A sanitized error returned by the MalShare request boundary."""


class _VisibleTextParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._ignored: list[str] = []
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style", "footer", "nav"}:
            self._ignored.append(tag)

    def handle_endtag(self, tag: str) -> None:
        if self._ignored and tag == self._ignored[-1]:
            self._ignored.pop()

    def handle_data(self, data: str) -> None:
        if not self._ignored:
            self.parts.append(data)


def request(
    action: str,
    api_key: str,
    query_parameters: list[tuple[str, str]] | None = None,
) -> requests.Response:
    """Call MalShare while keeping API-key-bearing URLs out of errors."""
    try:
        return requests.get(
            BASE_URL.rstrip("?"),
            params=[
                ("api_key", api_key),
                ("action", action),
                *(query_parameters or []),
            ],
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    except Exception as error:
        raise MalshareError(
            f"Error connecting to server: {type(error).__name__}"
        ) from None


def request_api(
    method: str,
    api_key: str,
    query_parameters: list[tuple[str, object]],
    headers: dict[str, str],
    body: str | None,
    timeout: int,
    verify_ssl: bool,
) -> requests.Response:
    """Call the MalShare API endpoint with sanitized transport failures."""
    try:
        return requests.request(
            method,
            BASE_URL.rstrip("?"),
            params=[("api_key", api_key), *query_parameters],
            headers=headers,
            data=body,
            timeout=timeout,
            verify=verify_ssl,
        )
    except requests.RequestException as error:
        raise MalshareError(
            f"Error connecting to server: {type(error).__name__}"
        ) from None


def parse_response(response: requests.Response, action: str) -> object:
    if response.status_code == 200:
        if action == "details" and "sample not found by hash" in response.text.lower():
            return None
        if action == "getfile":
            return response.content
        if action == "type":
            body = response.text
            if body.lstrip().startswith(("{", "[")):
                try:
                    return json.loads(body)
                except json.JSONDecodeError:
                    raise MalshareError(
                        "Could not decode the response from MalShare"
                    ) from None
            entries = body.split()
            if entries:
                return entries
            raise MalshareError("Did not receive the expected MD5 hash list")
        if not response.text:
            if action == "getsourcesraw":
                return []
            if "html" not in response.headers.get("Content-Type", "").lower():
                return {}
        if action == "details" and response.text[:1] in {"{", "["}:
            try:
                return json.loads(response.text)
            except json.JSONDecodeError:
                raise MalshareError(
                    "Could not decode the response from MalShare"
                ) from None
        if action == "getsourcesraw":
            if not response.text:
                return []
            if "http" in response.text[:5].strip():
                return response.text.split()

    if "html" in response.headers.get("Content-Type", "").lower():
        parser = _VisibleTextParser()
        try:
            parser.feed(response.text)
            error_text = "\n".join(
                line.strip()
                for part in parser.parts
                for line in part.splitlines()
                if line.strip()
            )
        except Exception:
            error_text = "Cannot parse error details"
        error_text = error_text.replace("{", "{{").replace("}", "}}")
        raise MalshareError(
            f"Status Code: {response.status_code}. Data from server:\n{error_text}\n"
        )

    if not response.text:
        if response.status_code == 200:
            return {}
        raise MalshareError("Empty response and no information in the header")

    safe_text = response.text.replace("{", "{{").replace("}", "}}")
    raise MalshareError(
        f"Can't process response from server. Status Code: {response.status_code} Data from server: {safe_text}"
    )


def is_hex_digest(value: object, length: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == length
        and all(character in "0123456789abcdefABCDEF" for character in value)
    )


def parse_raw_hash_list(body: str, *, status_code: int) -> tuple[list[str], int]:
    """Return one MD5 per valid feed row and the number of malformed rows."""
    if status_code != 200:
        raise MalshareError(f"Did not receive expected hash list (HTTP {status_code})")

    # MalShare also serves the plain-text feed with a text/html header.
    if _HTML_MARKUP.search(body):
        raise MalshareError("Did not receive expected hash list (HTML response body)")

    hashes = []
    malformed_rows = 0
    for line in body.splitlines():
        columns = line.split()
        if not columns:
            continue
        lengths = _RAW_HASH_ROW_LENGTHS.get(len(columns))
        if lengths is None or not all(
            is_hex_digest(column, length)
            for column, length in zip(columns, lengths, strict=True)
        ):
            malformed_rows += 1
            continue
        hashes.append(columns[0])

    if not hashes:
        raise MalshareError(
            f"Did not receive expected hash list (malformed rows={malformed_rows})"
        )
    return hashes, malformed_rows
