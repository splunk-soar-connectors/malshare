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
from soar_sdk.abstract import SOARClient
from soar_sdk.app import App
from soar_sdk.params import Param, Params
from soar_sdk.action_results import ActionOutput, OutputField
from soar_sdk.asset import BaseAsset, AssetField
from soar_sdk.logging import getLogger

logger = getLogger()


class Asset(BaseAsset):
    api_key: str = AssetField(description="MalShare API key", sensitive=True)


app = App(
    name="MalShare",
    app_type="information",
    logo="logo_malshare.svg",
    logo_dark="logo_malshare_dark.svg",
    product_vendor="MalShare",
    product_name="MalShare",
    publisher="Splunk",
    appid="7729b756-27d2-4d46-87e2-443c9aad6813",
    fips_compliant=True,
    encrypt_cache_state=True,
    encrypt_ingest_state=True,
    asset_cls=Asset,
)


@app.test_connectivity()
def test_connectivity(soar: SOARClient, asset: Asset) -> None:
    raise NotImplementedError()


class ListHashesParams(Params):
    file_type: str | None = Param(description="The file type to retrieve hashes for")


class Md5Output(ActionOutput):
    md5: str = OutputField(example_values=["8b61ca6d1254da43b8643d478acf485f"])
    sha1: str = OutputField(example_values=["7d6f0f1f281bbc1446fcb8f42213c0d542557375"])
    sha256: str = OutputField(
        example_values=[
            "bdf3eac218cda881ec145d4b3c650fc26b5fe434dcefc971686819f85447f334"
        ]
    )


class ListHashesOutput(ActionOutput):
    md5: Md5Output


@app.action(
    description="List the MD5 hashes from the past 24 hours", action_type="investigate"
)
def list_hashes(
    params: ListHashesParams, soar: SOARClient, asset: Asset
) -> ListHashesOutput:
    raise NotImplementedError()


class ListUrlsOutput(ActionOutput):
    source: str = OutputField(
        cef_types=["url", "file name"],
        example_values=["http://trelawnyrose.com/immcld.exe"],
    )


@app.action(
    description="List the sample sources from the past 24 hours",
    action_type="investigate",
)
def list_urls(params: Params, soar: SOARClient, asset: Asset) -> ListUrlsOutput:
    raise NotImplementedError()


class GetFileInfoParams(Params):
    hash: str = Param(
        description="The hash of the file to be queried",
        primary=True,
        cef_types=["sha256", "sha1", "md5"],
    )


class GetFileInfoOutput(ActionOutput):
    SHA1: str = OutputField(
        cef_types=["sha1"],
        example_values=[
            "a4a0a781622de17cb20c4982d5e24efd674627d9",
            "2c31bbb3a0fcbfc0052ee75f649be4313480b739",
            "f78c091a623c605e74511dd80d1a48376c2c4145",
        ],
    )
    SOURCES: str = OutputField(
        cef_types=["file name", "url"],
        example_values=[
            "http://top-rank.eu/dll.exe",
            "http://oyasinsaat.com.tr/86hHYU6",
            "http://shiftspace.ro/87wifhFsdf",
        ],
    )
    F_TYPE: str = OutputField(example_values=["PE32"])
    SSDEEP: str = OutputField(
        example_values=[
            "768:CnIhn202izqt/rngcsP2u5BFs7PEA+NTIbBdz/7+0g8YaAAaiOIEOf3yb1f:Cni2ezMsums4A+Ns1Fq0a2ywf3c1f",
            "6144:z/wRc2KcrO6z6DuINvYRC+bBRkSDWE0veY6g6FjcvDvOh6Iis2fhBLF3a0tH+R:Em2ZrO6zLVS48WY6g6d6IiLflqI",
            "6144:DyjTcM92KcrO6z6DuINvYRC+bBRkSDWE0veY6g6FjcvDvOh6Iis2fhBLF3a0tH+y:jo2ZrO6zLVS48WY6g6d6IiLflqI",
        ]
    )
    SHA256: str = OutputField(
        cef_types=["sha256"],
        example_values=[
            "dd598071d081d02bde1aadf7fcadd59c78e30a8307b552da8f6cce6c5c39fa78",
            "6d5d672d9e8402a4e6a2309c71443e93efccccee8f9959afc24ae9a89fe2935c",
            "3d653771933422f9a081ea122865da76edde83cdeb41b8b8e377833e75e21aca",
        ],
    )
    MD5: str = OutputField(
        cef_types=["md5"],
        example_values=[
            "637015ee34d7a22de65b9eb24ed75105",
            "e35c9d795e7fb1db54465ef46d70efe6",
            "91a61e3be9cc7251972f6ee8d4836cb4",
        ],
    )


@app.action(
    description="Get the file details associated with a hash", action_type="investigate"
)
def get_file_info(
    params: GetFileInfoParams, soar: SOARClient, asset: Asset
) -> GetFileInfoOutput:
    raise NotImplementedError()


class GetFileParams(Params):
    hash: str = Param(
        description="The hash of the file to be queried",
        primary=True,
        cef_types=["sha256", "sha1", "md5"],
    )


class GetFileOutput(ActionOutput):
    vault_id: str = OutputField(
        cef_types=["sha1", "vault id"],
        example_values=[
            "db0680862044d6c60a410388c93955c2c757002f",
            "51fbcaba1f6832dae1d3b8060a874e71c52e93c8",
        ],
    )
    name: str = OutputField(
        cef_types=["md5"],
        example_values=[
            "c1736b814389cb6602329186c8181b35",
            "ec091d840d8e6e179804cf5a2ea81e58",
        ],
    )


@app.action(
    description="Get the file associated with a hash",
    action_type="investigate",
    read_only=False,
)
def get_file(params: GetFileParams, soar: SOARClient, asset: Asset) -> GetFileOutput:
    raise NotImplementedError()


if __name__ == "__main__":
    app.cli()
