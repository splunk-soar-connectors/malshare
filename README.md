# MalShare

Publisher: Splunk <br>
Connector Version: 2.1.12 <br>
Product Vendor: MalShare <br>
Product Name: MalShare <br>
Minimum Product Version: 7.0.0

This app integrates with MalShare to provide several investigative actions

### Configuration variables

This table lists the configuration variables required to operate MalShare. These variables are specified when configuring a MalShare asset in Splunk SOAR.

VARIABLE | REQUIRED | TYPE | DESCRIPTION
-------- | -------- | ---- | -----------
**api_key** | required | password | MalShare API key |

### Supported Actions

[test connectivity](#action-test-connectivity) - Validate the asset configuration for connectivity using supplied configuration. <br>
[list hashes](#action-list-hashes) - List the MD5 hashes from the past 24 hours <br>
[list urls](#action-list-urls) - List the sample sources from the past 24 hours <br>
[get file info](#action-get-file-info) - Get the file details associated with a hash <br>
[get file](#action-get-file) - Get the file associated with a hash

## action: 'test connectivity'

Validate the asset configuration for connectivity using supplied configuration.

Type: **test** <br>
Read only: **True**

Basic test for app.

#### Action Parameters

No parameters are required for this action

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'list hashes'

List the MD5 hashes from the past 24 hours

Type: **investigate** <br>
Read only: **True**

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**file_type** | optional | The file type to retrieve hashes for | string | |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.file_type | string | | |
action_result.data.\*.md5 | string | `md5` | 64584e3e6a53cf2b078f363575826c8b |
action_result.data.\*.md5.md5 | string | `md5` | 8b61ca6d1254da43b8643d478acf485f |
action_result.data.\*.md5.sha1 | string | `sha1` | 7d6f0f1f281bbc1446fcb8f42213c0d542557375 |
action_result.data.\*.md5.sha256 | string | `sha256` | bdf3eac218cda881ec145d4b3c650fc26b5fe434dcefc971686819f85447f334 |
action_result.summary.hash_count | numeric | | 485 0 |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'list urls'

List the sample sources from the past 24 hours

Type: **investigate** <br>
Read only: **True**

#### Action Parameters

No parameters are required for this action

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.data.\*.source | string | `url` `file name` | http://trelawnyrose.com/immcld.exe |
action_result.summary.source_count | numeric | | 862 0 |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'get file info'

Get the file details associated with a hash

Type: **investigate** <br>
Read only: **True**

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**hash** | required | The hash of the file to be queried | string | `sha256` `sha1` `md5` |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.hash | string | `sha256` `sha1` `md5` | |
action_result.data.\*.SHA1 | string | `sha1` | a4a0a781622de17cb20c4982d5e24efd674627d9 |
action_result.data.\*.SOURCES | string | `file name` `url` | http://top-rank.eu/dll.exe |
action_result.data.\*.F_TYPE | string | | PE32 |
action_result.data.\*.SSDEEP | string | | 768:CnIhn202izqt/rngcsP2u5BFs7PEA+NTIbBdz/7+0g8YaAAaiOIEOf3yb1f:Cni2ezMsums4A+NTs1Fq0a2ywf3c1f |
action_result.data.\*.SHA256 | string | `sha256` | dd598071d081d02bde1aadf7fcadd59c78e30a8307b552da8f6cce6c5c39fa78 |
action_result.data.\*.MD5 | string | `md5` | 637015ee34d7a22de65b9eb24ed75105 |
action_result.summary.file_info_found | boolean | | True False |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'get file'

Get the file associated with a hash

Type: **investigate** <br>
Read only: **False**

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**hash** | required | The hash of the file to be queried | string | `sha256` `sha1` `md5` |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.hash | string | `sha256` `sha1` `md5` | |
action_result.data.\*.vault_id | string | `sha1` `vault id` | db0680862044d6c60a410388c93955c2c757002f |
action_result.data.\*.name | string | `md5` | c1736b814389cb6602329186c8181b35 |
action_result.data.\*.\* | boolean | | False |
action_result.summary.file_found | boolean | | True False |
action_result.summary.vault_id | string | `sha1` `vault id` | 51fbcaba1f6832dae1d3b8060a874e71c52e93c8 |
action_result.summary.name | string | `md5` | ec091d840d8e6e179804cf5a2ea81e58 |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

______________________________________________________________________

Auto-generated Splunk SOAR Connector documentation.

Copyright 2026 Splunk Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and limitations under the License.
