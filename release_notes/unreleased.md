**Unreleased**

* Ported MalShare actions to the Splunk SOAR SDK while preserving summaries, read-only metadata, and vault behavior.
* Playbook datapaths: `list_hashes` moves `data.*.md5.{md5,sha1,sha256}` to `data.*.{md5,sha1,sha256}`; `get_file` miss rows move from hash-keyed `data.*.<hash>` to `data.*.file_found=false` and `summary.file_found=false`.
* Added the SDK Make Request action for MalShare's `api.php` endpoint; the asset supplies the API key, and requests must include a MalShare action parameter.
* Restored legacy table column labels for the `get_file` and `get_file_info` actions in SDK output metadata.
* Test Connectivity and List Hashes now validate complete MalShare hash rows, including feeds with MD5, SHA-1, and SHA-256 columns.
