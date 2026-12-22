# hkdfguard-pipeline

The shared base of the secret pipeline writers: pull a fixed list of secrets, encrypt each at once with a pipeline data protector bound to its file name, and write one encrypted file per secret, the layout `FilePerSecretCache` reads.

This is one distribution of [HkdfGuard for Python](https://github.com/runsecure/hkdfguard-python), the
Python port of hkdfguard-dotnet and hkdfguard-java: values encrypted by any of the three decrypt with
the others. Every distribution installs one subpackage of the shared `hkdfguard` namespace package.

```
pip install hkdfguard-pipeline
```

```python
import hkdfguard.pipeline
```

A provisioning pipeline runs before a durable KEK exists. It reads the secrets an application needs
from a secret store, encrypts each one at once with an `AesGcmPipelineDataProtector` (one in-memory
key, no key ring), keeps only the ciphertext, and writes one file per secret into a folder - the
folder `FilePerSecretCache` (`hkdfguard-cache`) reads at runtime. The protector's key is then handed
to the native platform's wrap process (`get_key_as_base64()`, on standard input) and registered on
the application's key ring at the protector's version.

`SecretPipelineWriter` is the shared base of the store writers - `hkdfguard-pipeline-awssecretsmanager`,
`-azurekeyvault`, `-googlesecretmanager` and `-hashicorpvault` - which never depend on the runtime
caches:

- **Names.** A secret name is the store's name for a secret, optionally followed by `#` and a key
  it holds: `prod/app#password` is the `password` member of the JSON object the secret `prod/app`
  holds. A name without a key reads the store's default key, if it has one (HashiCorp Vault's
  `value`), or else the secret's whole value. The names are grouped by secret, so each secret is
  read once however many of its keys are listed.
- **Files.** A secret's file name is its name with every `/` and `#` replaced by `__`
  (`SecretPipelineWriter.get_file_name`): `prod/app#password` is written as `prod__app__password`.
  Each value is encrypted bound to its file name - the name `FilePerSecretCache` decrypts it under,
  so a renamed file fails authentication. A name whose file name `FilePerSecretCache` couldn't read
  (1-255 ASCII letters, digits, `-`, `_` and `.`, not starting with `.`), or two names whose file
  names differ only in case, are refused with `ValueError` when the writer is made. So that a file
  name comes from only one secret name, a name is also refused if it holds `__`, has `_` beside a
  `/` or `#`, has an empty part (a leading or trailing `/`, or `//`), or has `/` or `#` in its key.
  The one pair left, `a/b` and `a#b`, both write `a__b`: one writer refuses the two together, and
  `replace_existing=False` (below) keeps separate runs from replacing each other's file.
- **Values.** A string member is read as its text; a number, `true` or `false` as its JSON text; a
  null, object, array or empty value is missing. A value that isn't UTF-8 text is refused with
  `InvalidSecretDataError`, since the protector encrypts text, as is a JSON object naming a key twice.
- **Pulling.** `pull_secrets()` reads every secret, then reports every missing one at once with
  `KeyNotFoundError`, keeping the rest; a pull again replaces what the last kept. Any other failure
  propagates, and nothing is kept. `pull_secrets_async()` does the same without blocking the event
  loop. `protected_secrets` maps each file name (found ignoring case) to its encrypted value.
- **Writing.** `write_protected_secret_files(folder)` creates the folder if need be and writes each
  value as UTF-8, with no byte order mark, replacing a file of the same name and leaving every other
  file alone; before a pull it raises `RuntimeError`. Each file is written to a temporary file beside
  it and renamed over it, so a failed or interrupted write never leaves a half-written file, and is
  created `rw-r--r--` less the umask. For a folder more than one run or writer writes into, pass
  `write_protected_secret_files(folder, replace_existing=False)`: then nothing is written if any of
  the files is already there, in any case, and a file that appears while it writes isn't replaced
  either; it raises `FileExistsError` naming them. The tar archive from
  `write_protected_secret_files_to_stream` has no such guard, since the remote `tar` replaces files
  itself: unpack it into a folder just emptied, or use GNU tar's `--keep-old-files`. Write where the
  deployment can make the folder
  and files modifiable only by administrators and the principals `FilePerSecretCache` trusts.
  `write_json_secrets(path)` writes them all as one JSON object instead - each file name mapped to
  its value, in file-name order, laid out byte for byte as .NET's `WriteJsonSecrets` writes it - the
  file `JsonSecretsFileReadOnlyCache` (`hkdfguard-cache-jsonsecretsfile`) reads.
- **Streaming.** Each also goes to a process's standard input, flushed and left open for the caller
  to close: `write_protected_secret_files_to_stream` as a PAX tar archive of the files (one regular
  file per secret, mode 0644, for `ssh -T host sudo -n tar -x --no-same-owner -f - -C folder`), and
  `write_json_secrets_to_stream` as the JSON (for `... tee /etc/app/secrets.json`), to a binary
  file-like object such as `Popen.stdin`; or `write_protected_secret_files_async` and
  `write_json_secrets_async` to an asyncio stream such as `asyncio.create_subprocess_exec(...).stdin`,
  drained rather than flushed. The protector's key goes to the wrap tool the same way, with
  `PipelineDataProtector.write_dek` or `write_dek_async`.

**A secret never becomes a `str`.** A store's writer takes the value out of the raw response with
`SecretJsonBody` (from `hkdfguard-cache`), as the runtime caches do, into a bytearray it zeroes; a
JSON object's keys are unescaped one by one into bytearrays of their own, also zeroed; and the bytes
go to `PipelineDataProtector.encrypt`, which checks they are UTF-8 where they lie and encrypts from a
copy of its own that it zeroes. The protector is the caller's and is never closed by a writer; closing
the writer (or leaving its `with` block) releases its connection to the store. A writer isn't
thread-safe.

Another store needs only a subclass, whose `_read_secret` reads one secret and hands its values over:

```python
from collections.abc import MutableMapping, Sequence

from hkdfguard.abstractions import ArrayUtility, PipelineDataProtector
from hkdfguard.pipeline import SecretPipelineWriter, SecretRequest


class InMemoryStore:
    def __init__(self, secrets: dict[str, bytes]) -> None:
        self.secrets = secrets

    def read(self, name: str) -> bytearray | None:
        value = self.secrets.get(name)
        return None if value is None else bytearray(value)


class InMemorySecretPipelineWriter(SecretPipelineWriter):
    def __init__(self, store: InMemoryStore, protector: PipelineDataProtector, secret_names: Sequence[str]) -> None:
        super().__init__(protector, secret_names, lambda name: name.isascii() and name.replace("-", "").isalnum())
        self._store = store

    # Hand the values over, or return without doing so if the secret doesn't exist; raise on any other failure.
    def _read_secret(self, name: str, requests: Sequence[SecretRequest], values: MutableMapping[str, str]) -> None:
        secret = self._store.read(name)
        if secret is None:
            return
        try:
            self._protect_secret(secret, requests, values)  # the whole value, and the keys asked for
        finally:
            ArrayUtility.zero_memory(secret)
```

For a response body, hand `SecretJsonBody.capture(body, self._receiver(requests, values), "value")`
the body instead, as the store writers do. Override `_read_secret_async` too if the client is
asyncio-based; without it, `pull_secrets_async` runs `_read_secret` in a worker thread.

```python
from hkdfguard.cryptoprovider.aesgcm256 import AesGcmPipelineDataProtector
from hkdfguard.dataencryptionkey import DefaultFormatProvider

store = InMemoryStore({"db-login": b'{"username":"app","password":"s3cret"}', "api-key": b"k3y"})
with (AesGcmPipelineDataProtector(DefaultFormatProvider(), 3) as protector,
      InMemorySecretPipelineWriter(store, protector, ["db-login#username", "db-login#password", "api-key"]) as writer):
    writer.pull_secrets()
    writer.write_protected_secret_files("secrets")  # secrets/db-login__username, db-login__password, api-key
    # Then hand the key to the wrap tool - protector.write_dek(wrap_process.stdin) - and register it at version 3.
```

Requires Python 3.12 or later. See the
[repository README](https://github.com/runsecure/hkdfguard-python#readme) for the full package list,
an example, configuration, the differences from the .NET library, and the security notes.

Licensed under the Mozilla Public License 2.0.
