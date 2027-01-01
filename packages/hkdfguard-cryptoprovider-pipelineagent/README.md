# hkdfguard-cryptoprovider-pipelineagent

Encrypts a pipeline's secrets under a DEK held by the native hkdfguard-pipeline agent, never by the Python process (Linux).

This is one distribution of [HkdfGuard for Python](https://github.com/runsecure/hkdfguard-python), the
Python port of hkdfguard-dotnet and hkdfguard-java: values encrypted by any of the three decrypt with
the others. Every distribution installs one subpackage of the shared `hkdfguard` namespace package.

```
pip install hkdfguard-cryptoprovider-pipelineagent hkdfguard-pipeline-awssecretsmanager
```

```python
from datetime import timedelta

from hkdfguard.abstractions import AeadAlgorithm
from hkdfguard.cryptoprovider.pipelineagent import PipelineAgent
from hkdfguard.pipeline.awssecretsmanager import AwsSecretsManagerSecretPipelineWriter

with PipelineAgent("com.company.orders", "deploy/hosts.toml", 3, AeadAlgorithm.AES_256_GCM) as agent:
    with AwsSecretsManagerSecretPipelineWriter(agent, ["prod/orders#db-password"]) as writer:
        writer.pull_secrets()
        writer.write_json_secrets("out/secrets.json")
    # Last: the agent ends with its one export. out/release must not exist yet.
    release = agent.export_sealed("out/release", expires_in=timedelta(minutes=15), signing_key_file="signer.key")
for host in release.hosts:
    ...  # deliver host.envelope_file and out/secrets.json to host.name, for hkdfguard wrap --dek-envelope-file
```

`PipelineAgent` drives `hkdfguard-pipeline`, the native library's pipeline tool (0.9.5 or later). The
tool generates the DEK in an agent process of its own, in locked memory, encrypts the values it is sent,
and seals the DEK to each host itself, signed. Python never holds the DEK. `PipelineAgent` is a
`PipelineValueEncryptor`, so every `hkdfguard-pipeline-*` writer takes one where it takes a
`PipelineDataProtector`.

It needs:

- Linux. Elsewhere it raises `PlatformNotSupportedError`: use `hkdfguard-cryptoprovider-managed`.
- `hkdfguard-pipeline`, in `/usr/local/bin` or at `tool_path`. It is never looked up on `PATH`.
- 4 MiB of lockable memory (`ulimit -l`).
- A folder for the agent's socket that only this user or root can change, all the way up:
  `$XDG_RUNTIME_DIR`, or `agent_folder`. Nothing beneath `/tmp` will do.

A value goes to the tool on its standard input, and the tool is given none of the pipeline's
environment but `PATH`, `HOME`, `LANG` and `TZ`. A secret's *name* is one of the tool's arguments, which
other accounts on the machine may be able to read while it runs, and the release's `manifest.json` lists
every name: put nothing secret in one.

When the tool refuses a call it raises `PipelineToolError`, with the tool's `command`, `exit_code` and
`message`. See
[Deliver a DEK from a pipeline to a host](https://github.com/runsecure/hkdfguard-python/blob/main/docs/how-to/deliver-a-dek.md#keep-the-dek-out-of-the-pipelines-process-linux).

Requires Python 3.12 or later. See the
[repository README](https://github.com/runsecure/hkdfguard-python#readme) for the full package list,
an example, configuration, the differences from the .NET library, and the security notes.

Licensed under the Mozilla Public License 2.0.
