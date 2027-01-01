# hkdfguard-pipeline-awssecretsmanager

The end of a provisioning pipeline over AWS Secrets Manager: pulls a fixed list of secrets, taking each out of the response before botocore can make it a str, encrypts it at once with a pipeline data protector and writes one encrypted file per secret.

This is one distribution of [HkdfGuard for Python](https://github.com/runsecure/hkdfguard-python), the
Python port of hkdfguard-dotnet and hkdfguard-java: values encrypted by any of the three decrypt with
the others. Every distribution installs one subpackage of the shared `hkdfguard` namespace package.

```
pip install hkdfguard-pipeline-awssecretsmanager hkdfguard-cryptoprovider-managed hkdfguard-dataencryptionkey
```

```python
from hkdfguard.abstractions import AeadAlgorithm
from hkdfguard.cryptoprovider.managed import PipelineDataProtector
from hkdfguard.dataencryptionkey import DefaultFormatProvider
from hkdfguard.pipeline.awssecretsmanager import AwsSecretsManagerSecretPipelineWriter

with (PipelineDataProtector(DefaultFormatProvider(), 3, AeadAlgorithm.AES_256_GCM) as protector,
      AwsSecretsManagerSecretPipelineWriter(protector, ["prod/app#username", "prod/app#password", "prod/api-key"]) as writer):
    writer.pull_secrets()                                    # or: await writer.pull_secrets_async()
    writer.write_protected_secret_files("/etc/myapp/secrets")  # prod__app__username, prod__app__password, prod__api-key
    # Then pipe the DEK to hkdfguard - wrap --dek-stdin on the host, or seal-dek --dek-stdin here
    # for signed delivery - with protector.write_dek(stdin), and deploy the host's key_files
    # entry with it: version 3, the key file's path, and algorithm protector.algorithm.
    # The DEK goes nowhere else: never to a secret store, a pipeline variable, an artifact or a log.
```

No key ring is involved, and the writer is independent of `hkdfguard-cache-awssecretsmanager`.
Naming, encrypting, keeping and writing are `SecretPipelineWriter`'s (`hkdfguard-pipeline`); this
package only reads.

- **Names.** `name` reads a secret's whole `SecretString`; `name#key` the `key` member of a
  key/value secret (a `SecretString` holding a JSON object, as the console stores one), from the same
  single call. Each secret's `AWSCURRENT` version is read with `GetSecretValue`, so the principal
  needs only `secretsmanager:GetSecretValue` on them (and `kms:Decrypt` on a customer managed key
  that encrypts them); the writer never lists secrets. A name Secrets Manager can't hold - anything
  but 1-512 ASCII letters, digits and `/_+=.@-` - or holding `+`, `=` or `@`, which no file name can,
  is refused with `ValueError` when the writer is made.
- **Values.** A `SecretBinary` is refused with `InvalidSecretDataError`: the protector encrypts text.
  A secret that doesn't exist (`ResourceNotFoundException`) or is empty is reported missing (`KeyNotFoundError`), and then nothing is written unless the writer was made with `allow_partial=True`.
- **Failures.** Anything else - access denied, a secret scheduled for deletion, AWS unreachable, no
  credentials - raises botocore's exception (`ClientError`, or the client's modeled subclass, or a
  `BotoCoreError`), and nothing is kept; a response body that can't be trusted as Secrets Manager's
  raises `InvalidSecretDataError`.
- **The client.** Without one, the writer makes its own -
  `botocore.session.get_session().create_client("secretsmanager")`, with the region and credentials
  from the environment or profile (IRSA or EKS Pod Identity on EKS) - and closes it on `close()`.
  Its endpoint and trust come from there too: `AWS_ENDPOINT_URL` (or
  `AWS_ENDPOINT_URL_SECRETS_MANAGER`), the profile's `endpoint_url`, and `AWS_CA_BUNDLE`. Whoever
  sets the pipeline's environment chooses where its credentials go and whose answers it trusts, so
  treat those like credentials. botocore also writes its TLS session keys to the file `SSLKEYLOGFILE`
  names, with which captured traffic can be decrypted: never set it in production. An endpoint that isn't https is refused with `ValueError`.
  Pass `client=` to use your own (`boto3.client("secretsmanager", region_name=...)`), configured with
  its own timeouts and retries; the writer leaves it open. One with a plain http endpoint anywhere but
  this machine, or made with `verify=False`, is refused. botocore is synchronous, so
  `pull_secrets_async` makes each call in a worker thread.

**A secret never becomes a `str`.** As `hkdfguard-cache-awssecretsmanager` does, the writer
registers one handler on the client's event system, `before-parse.secrets-manager.GetSecretValue`,
ahead of any registered before it. For the writer's own calls only - tracked per thread with a
`ContextVar` - it takes the `SecretString` out of a successful response's body with `SecretJsonBody`,
encrypts it, and hands botocore's parser the body with `SecretString` and `SecretBinary` replaced by
`""`. Every bytearray of HkdfGuard's that held the value is zeroed. Out of reach: botocore reads the
whole body into an immutable `bytes` before any hook runs, and that copy lives until it is collected.
A client whose responses never reach the endpoint - a `botocore.stub.Stubber`, say - is refused with
`RuntimeError` rather than read, since its value would already be a `str`.

Requires Python 3.12 or later. See the
[repository README](https://github.com/runsecure/hkdfguard-python#readme) for the full package list,
an example, configuration, the differences from the .NET library, and the security notes.

Licensed under the Mozilla Public License 2.0.
