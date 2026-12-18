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
from urllib.parse import parse_qsl

from pydantic import model_validator  # pylint: disable=no-name-in-module
from soar_sdk.action_results import MakeRequestOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams

from ..asset import Asset
from ..client import MalshareError, request_api

_ALLOWED_HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
_ACTION_REQUIRED = "Query parameters must include exactly one MalShare action"


class MalshareMakeRequestParams(MakeRequestParams):
    @model_validator(mode="before")
    @classmethod
    def reject_boolean_timeout(cls, values: object) -> object:
        if isinstance(values, dict) and isinstance(values.get("timeout"), bool):
            raise ValueError("Timeout must be a positive integer")
        return values


def _parse_headers(headers: str | None) -> dict[str, str]:
    if not headers:
        return {}
    try:
        parsed = json.loads(headers)
    except json.JSONDecodeError:
        raise ActionFailure("Invalid JSON headers") from None
    if not isinstance(parsed, dict) or any(
        not isinstance(key, str) or not isinstance(value, str)
        for key, value in parsed.items()
    ):
        raise ActionFailure("Headers must be a JSON object of string values")
    return parsed


def _query_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    # Reject duplicate action keys before the JSON decoder collapses them.
    result: dict[str, object] = {}
    for key, value in pairs:
        if key == "action" and key in result:
            raise ActionFailure(_ACTION_REQUIRED)
        result[key] = value
    return result


def _parse_query_parameters(query_parameters: str | None) -> list[tuple[str, object]]:
    query = query_parameters or ""
    if query.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(query, object_pairs_hook=_query_object)
        except json.JSONDecodeError:
            raise ActionFailure("Invalid JSON query parameters") from None
        if not isinstance(parsed, dict):
            raise ActionFailure("Query parameters must be a JSON object")
        parameters: list[tuple[str, object]] = []
        for key, value in parsed.items():
            if not isinstance(key, str) or not key or isinstance(value, dict):
                raise ActionFailure("Query parameters must contain scalar values")
            if isinstance(value, list):
                if key == "action" and len(value) != 1:
                    raise ActionFailure(_ACTION_REQUIRED)
                if any(isinstance(item, (dict, list)) for item in value):
                    raise ActionFailure("Query parameters must contain scalar values")
                parameters.extend((key, item) for item in value if item is not None)
            elif value is not None:
                parameters.append((key, value))
    else:
        parameters = parse_qsl(query.lstrip("?"), keep_blank_values=True)

    if any(key.casefold() == "api_key" for key, _ in parameters):
        raise ActionFailure("The API key is supplied by the MalShare asset")
    actions = [value for key, value in parameters if key == "action"]
    if len(actions) != 1 or not isinstance(actions[0], str) or not actions[0].strip():
        raise ActionFailure(_ACTION_REQUIRED)
    return parameters


def make_request(params: MalshareMakeRequestParams, asset: Asset) -> MakeRequestOutput:
    """Call MalShare's api.php endpoint using the asset's API key.

    Set query_parameters to a JSON object or query string that includes the
    MalShare action and any action-specific parameters.
    """
    if params.endpoint not in {"api.php", "/api.php"}:
        raise ActionFailure("Only the MalShare api.php endpoint is supported")
    if params.http_method not in _ALLOWED_HTTP_METHODS:
        raise ActionFailure("HTTP method must be one of the supported methods")

    timeout = params.timeout if params.timeout is not None else 30
    if isinstance(timeout, bool) or timeout <= 0:
        raise ActionFailure("Timeout must be a positive integer")

    headers = _parse_headers(params.headers)
    query_parameters = _parse_query_parameters(params.query_parameters)
    try:
        response = request_api(
            method=params.http_method,
            api_key=asset.api_key,
            query_parameters=query_parameters,
            headers=headers,
            body=params.body,
            timeout=timeout,
            verify_ssl=params.verify_ssl,
        )
    except MalshareError as error:
        raise ActionFailure(str(error)) from None

    return MakeRequestOutput(
        status_code=response.status_code, response_body=response.text
    )
