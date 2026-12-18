**Unreleased**

* Ported MalShare actions to the Splunk SOAR SDK while preserving summaries, read-only metadata, and vault behavior.
* Playbook datapaths: `list_hashes` moves `data.*.md5.{md5,sha1,sha256}` to `data.*.{md5,sha1,sha256}`; `get_file` miss rows move from hash-keyed `data.*.<hash>` to `data.*.file_found=false` and `summary.file_found=false`.
* Added SDK Make Request for MalShare's `api.php` endpoint. It uses the asset API key and requires exactly one nonblank MalShare action.
* Restored legacy table column labels for the `get_file` and `get_file_info` actions in SDK output metadata.
* Test Connectivity and List Hashes now validate complete MalShare hash rows, including feeds with MD5, SHA-1, and SHA-256 columns.
* Filtered List Hashes recognizes JSON with leading whitespace and rejects JSON objects as invalid response shapes.
