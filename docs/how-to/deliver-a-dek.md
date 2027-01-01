# Deliver a DEK from a pipeline to a host

A deployment pipeline encrypts an application's secrets under a new data encryption key (DEK).
The DEK then has to reach the host, where the native HkdfGuard library wraps it into a key file
under the service's KEK. This page shows both ways to deliver it:

- **Signed delivery** (recommended). The pipeline seals the DEK into an envelope that only the
  host can open, signed by a key the host's policy pins. No plaintext DEK travels.
- **Plaintext delivery.** The pipeline pipes the DEK straight into `hkdfguard wrap` on the host.

Use signed delivery wherever the host's native library supports it. It works the same whichever
secret store the pipeline reads: AWS Secrets Manager, Azure Key Vault, Google Secret Manager or
HashiCorp Vault.

At the end you have, on the host:

- a key file, wrapped under the service's KEK;
- the encrypted secrets, as one file per secret or one JSON file;
- the key file's entry in the application's configuration (`version`, `path`, `algorithm`),
  written by the pipeline.

## Before you start

On the **host**:

- The native HkdfGuard library and `hkdfguard` tool, 0.9.4 or later.
- A KEK for the service: `sudo hkdfguard provision -sn com.company.orders`.
- An account that may run `wrap`. Under the production security model that is root or a member
  of `hkdfguard-deployers`; the library trusts only key files they write.

In the **pipeline**:

- Python 3.12 or later, with `hkdfguard-cryptoprovider-managed`, `hkdfguard-dataencryptionkey` and
  the `hkdfguard-pipeline-*` distribution for your secret store.
- For signed delivery, the `hkdfguard` tool. Its pipeline commands (`signer-key`, `seal-dek`,
  `attach-signature`) need no policy, provider or KEK.

The examples use the service `com.company.orders`, whose application runs as the `orders` account
in the `orders` group.

## 1. Choose where the key file goes

On Linux, the native library opens a key file only beneath a folder its policy allows, the
`[key_files] roots`. By default those are `/etc/hkdfguard/keys` and `/var/lib/hkdfguard/keys`.
Give each service a folder of its own inside one of them:

```sh
sudo install -d -o root -g hkdfguard-deployers -m 2775 /etc/hkdfguard/keys/com.company.orders
```

A key file anywhere else fails with `FileOutsideRoots` (-40), both when `wrap` writes it and when
the application opens it. To keep key files elsewhere, list that folder in the policy's
`[key_files] roots`. Listing roots replaces the defaults, so list those too if you still use them.

macOS and Windows have key file roots too. On macOS they are the policy's `KeyFileRoots`, by
default `/Library/Application Support/HkdfGuard/keys`. On Windows they are
`HKLM\Software\Policies\HkdfGuard\KeyRootPaths`, by default `%SystemDrive%\HkdfGuardKeys`. Make
that folder, as an administrator, writable by SYSTEM and Administrators only, with deployers
allowed only to create entries in it:

```powershell
New-Item -ItemType Directory -Force C:\HkdfGuardKeys\com.company.orders | Out-Null
icacls C:\HkdfGuardKeys /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" "HkdfGuardDeployers:(CI)(RX,WD,AD)"
icacls C:\HkdfGuardKeys /setowner "*S-1-5-32-544" /T
```

A folder created under `C:\` inherits `Authenticated Users: Modify`, and the Windows library
refuses (-39) a key file beneath any folder that lets an untrusted account create entries in it,
so remove the inherited permissions as above.

> **Security:** the folder, and every folder above it, must be writable only by root or a
> deployer, never by the application's account. Whoever can replace a key file chooses the key
> new data is encrypted under.

## 2. Encrypt the secrets in the pipeline

`PipelineDataProtector` generates a new DEK in memory and encrypts every value under it. Give it
the key version the host will register the key file at, and the algorithm:

```python
from hkdfguard.abstractions import AeadAlgorithm
from hkdfguard.cryptoprovider.managed import PipelineDataProtector
from hkdfguard.dataencryptionkey import DefaultFormatProvider
from hkdfguard.pipeline.awssecretsmanager import AwsSecretsManagerSecretPipelineWriter

KEY_VERSION = 3
with (PipelineDataProtector(DefaultFormatProvider(), KEY_VERSION,
                            AeadAlgorithm.AES_256_GCM) as protector,  # or AeadAlgorithm.CHACHA20_POLY1305
      AwsSecretsManagerSecretPipelineWriter(protector, ["prod/orders#db-password", "prod/orders#api-key"]) as writer):
    writer.pull_secrets()
    writer.write_json_secrets("out/secrets.json")
    ...  # steps 3 and 4, while the protector is open
```

Every pipeline run makes a new DEK. No public API gives the protector one from outside, so no DEK
is ever shared by two runs.

### Name the secrets

Each name is the store's name for a secret, with `#key` after it to read one key of a JSON
secret. The file it's written as, and the name the host reads it by, is that name with each `/`
and `#` replaced by `__`: `prod/orders#db-password` is `prod__orders__db-password`. Each value is
encrypted bound to that file name.

So that one file name can come from only one secret, the writer refuses a name that:

| Rule | Refused | Why: it would be the same file as |
|---|---|---|
| 1. Holds `__` | `prod__orders` | `prod/orders` or `prod#orders` |
| 2. Has `_` beside `/` or `#` | `prod_/orders`, `prod/_orders`, `prod_#key`, `prod#_key` | each other (`prod___orders`) |
| 3. Has an empty part: starts or ends with `/`, or holds `//` | `/prod`, `prod/`, `prod//orders`, `prod/#key` | `__prod`, `prod__`, ... |
| 4. Has `/` or `#` in its key | `prod#orders/key`, `prod#a#b` | `prod/orders#key`, `prod/a#b` |

A `_` anywhere else is fine: `orders_db/api_key#value_1` is `orders_db__api_key__value_1`. The
writer also refuses a name whose file name `FilePerSecretCache` can't read (`[A-Za-z0-9-_.]`, 1 to
255 characters, neither starting nor ending with `.`, and not a Windows device name such as `CON` or `com1.txt`), and any two names in one list with the same file name,
ignoring case.

One pair still makes the same file: `a/b` (the secret at the path `a/b`) and `a#b` (the key `b`
of the secret `a`) are both `a__b`. A single writer refuses the two together. If several runs or
writers write into one folder, pass `replace_existing=False`:

```python
writer.write_protected_secret_files("out/secrets", replace_existing=False)
```

Then the writer writes nothing if any of its files is already in the folder, even in another
case, so one run can't replace another's value; it raises `FileExistsError` naming them. Empty the
folder before writing the next release into it. The default, `True`, replaces each file in place,
which suits a folder only one run writes. A tar archive from
`write_protected_secret_files_to_stream` is unpacked by the remote `tar`, which replaces files too:
unpack into a folder just emptied, or add GNU tar's `--keep-old-files`.

The folder must be one that only the account writing it, and administrators, can change, all the way
up; otherwise nothing is written and the call fails with `PermissionError`. On Windows, a folder made directly
under a drive's root usually lets every signed-in user modify it. Set one up first, from an elevated
prompt, naming the account the pipeline runs as (a group is refused, even one it belongs to):

```powershell
mkdir C:\HkdfGuardSecrets
icacls C:\HkdfGuardSecrets /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "BUILD01\pipeline:(OI)(CI)M"
icacls C:\HkdfGuardSecrets /setowner "*S-1-5-32-544" /T
```

> **Security:** the DEK leaves the protector only through `write_dek` (or `write_dek_async`), to the
> `hkdfguard` tool, as in the next steps. Never write it to a secret store, a pipeline variable, an
> artifact, a cache or a log.

The rest of this page uses one helper, which starts a command and writes the DEK to its standard
input. `write_dek` writes base64 of the DEK, with no line ending, from a `bytearray` it zeroes
afterwards. Open the pipe with `bufsize=0`, so the DEK isn't copied into a buffer of `Popen`'s own:

```python
import subprocess


def run_with_dek(protector: PipelineDataProtector, *command: str) -> None:
    with subprocess.Popen(command, stdin=subprocess.PIPE, bufsize=0) as tool:
        assert tool.stdin is not None
        try:
            protector.write_dek(tool.stdin)
        finally:
            tool.stdin.close()
    if tool.returncode != 0:
        raise RuntimeError(f"{command[0]} {command[1]} failed with exit code {tool.returncode}.")
```

In asyncio code, `await protector.write_dek_async(process.stdin)` does the same for a process from
`asyncio.create_subprocess_exec`. An asyncio transport copies what it is given until it is sent,
which the library can't zero, so prefer `Popen` where you can.

> **Security:** pass the DEK on standard input. Never pass it as a command-line argument or an
> environment variable, and never hold it in a shell variable: process listings, shell history, CI
> logs and crash dumps record those.

## 3a. Deliver it signed (recommended)

### Once per service, on the host and in the pipeline

The host makes a delivery key for the service. The pipeline makes a signer, and the host's policy
pins it:

```sh
# In the pipeline: a signer key pair. Keep signer.key as you would any signing key.
hkdfguard signer-key create --private-key-out signer.key --public-key-out signer.pub

# On the host, as root: the service's delivery key. Prints its fingerprint.
sudo hkdfguard delivery-key create -sn com.company.orders --public-key-out orders.ek

# On the host: the policy line that pins the pipeline's signer for the service.
hkdfguard delivery-signer fingerprint --public-key signer.pub -sn com.company.orders
```

Add the printed line to `/etc/hkdfguard/policy.toml` under `[delivery.pinned_signers]`. Give
`orders.ek` to the pipeline, and send its fingerprint by another channel: the pipeline pins the
host by that fingerprint.

To sign with a key in a KMS or HSM instead of a file, and to rotate the delivery key or the signer,
see [Delivering a DEK in an envelope](https://github.com/runsecure/hkdfguard-native-linux/blob/main/docs/usage.md#delivering-a-dek-in-an-envelope)
in the native library's documentation.

### Each run

Seal the DEK in the pipeline:

```python
run_with_dek(protector, "hkdfguard", "seal-dek",
             "--service-name", "com.company.orders",
             "--to", "orders.ek", "--to-fingerprint", orders_delivery_key_fingerprint,
             "--expires-in", "15m",
             "--dek-stdin", "--sign-key", "signer.key",
             "--out", "out/dek.envelope")
```

Then, on the host, as root or a deployer, wrap the DEK from the envelope:

```sh
sudo hkdfguard wrap -sn com.company.orders \
    -kf /etc/hkdfguard/keys/com.company.orders/v3.key \
    --dek-envelope-file /run/deploy/dek.envelope -g orders
```

The envelope is binary ciphertext. Copy it byte for byte, with any tool that carries files, or pipe
it to `--dek-envelope-stdin` over SSH. `-g orders` lets the application's group read the key file.

Keep `--expires-in` at or below the host's `max_envelope_lifetime_seconds` (one hour by default).
The host can't tell the pipeline its limit, and refuses a longer-lived envelope as
`ENVELOPE_EXPIRED`.

**Retries and clocks.** The host refuses an envelope older than the newest one it has accepted for
the service, as `ENVELOPE_REPLAYED`. That includes this case: after the host accepts an envelope
dated ahead of its clock (within the allowed skew), it refuses a correctly dated one until its own
clock passes the earlier envelope's time. The refusal says when that is. A pipeline that retries
delivery after such a refusal must wait at least that long. Keep the sealing machine's clock
right, and deliver a service's envelopes in the order they were sealed.

### Keep the DEK out of the pipeline's process (Linux)

In the steps above the DEK is in the Python process's memory, which Python can't lock or reliably wipe.
On a Linux runner, the native library's `hkdfguard-pipeline` tool (0.9.5 or later) can hold it instead: an
agent process generates the DEK in locked memory, encrypts each value Python sends it, and seals the DEK
to your hosts itself. This replaces step 2 and the sealing above. The host's side is the same.

You need:

- `hkdfguard-cryptoprovider-pipelineagent`, in the place of `hkdfguard-cryptoprovider-managed`.
- `hkdfguard-pipeline` on the runner. The
  [installation guide](https://github.com/runsecure/hkdfguard-native-linux/blob/main/docs/installation.md)
  puts it in `/usr/local/bin`; otherwise pass `tool_path`.
- 4 MiB of lockable memory (`ulimit -l`; `docker run --ulimit memlock=...`).
- `$XDG_RUNTIME_DIR`, or as `agent_folder` another folder that only this user can change, all the way up.
  Nothing beneath `/tmp` will do.
- A hosts file, committed and changed only through review, since it decides who can read the release:

  ```toml
  # deploy/hosts.toml
  [[hosts]]
  name = "orders-01"
  encapsulation_key = "orders.ek"   # relative to this file
  fingerprint = "<64 hex>"          # what delivery-key create printed on the host
  ```

```python
from datetime import timedelta

from hkdfguard.abstractions import AeadAlgorithm
from hkdfguard.cryptoprovider.pipelineagent import PipelineAgent
from hkdfguard.pipeline.awssecretsmanager import AwsSecretsManagerSecretPipelineWriter

with PipelineAgent("com.company.orders", "deploy/hosts.toml", KEY_VERSION,
                   AeadAlgorithm.AES_256_GCM) as agent:  # or AeadAlgorithm.CHACHA20_POLY1305
    with AwsSecretsManagerSecretPipelineWriter(agent, ["prod/orders#db-password", "prod/orders#api-key"]) as writer:
        writer.pull_secrets()
        writer.write_json_secrets("out/secrets.json")

    # Last: the agent ends with its one export. out/release must not exist yet.
    release = agent.export_sealed("out/release", expires_in=timedelta(minutes=15),
                                  signing_key_file="signer.key")  # or signer_public_key_file, to sign with a KMS or HSM
    for host in release.hosts:
        ...  # deliver host.envelope_file and out/secrets.json to host.name, and run hkdfguard wrap there, as above
```

Leaving the `with` block without exporting ends the agent and wipes the DEK. In step 4, take the entry's
values from `agent.key_version` and `agent.algorithm`.

> **Security:** a secret's name is an argument of the tool's, which other accounts on the runner may be
> able to read while it runs, and `out/release/manifest.json` lists every name. Its value goes only to the
> tool's standard input.

## 3b. Deliver it in plaintext

Where the host can't take envelopes, pipe the DEK straight to `wrap` on the host. Over SSH:

```python
run_with_dek(protector, "ssh", "-T", "deploy@orders-host",
             "sudo", "-n", "hkdfguard", "wrap",
             "-sn", "com.company.orders",
             "-kf", "/etc/hkdfguard/keys/com.company.orders/v3.key",
             "-g", "orders", "--dek-stdin")
```

SSH encrypts the DEK in transit, but it is plaintext at both ends and in anything in between that
reads the stream. A policy can refuse plaintext delivery for a service altogether
(`require_signed_delivery`).

Either way, you can pass `--fingerprint <hex>` to `wrap` as well, with the fingerprint `provision`
printed: `wrap` then writes nothing unless the service's KEK is that one. Do so on macOS
especially.

## 4. Emit the key file's configuration

Neither the key file nor the envelope records the DEK's algorithm. The host has to be told it,
along with the key version, and the pipeline is the only thing that knows both. So have the
pipeline write the host's `key_files` entry, instead of setting it by hand where the two could
drift apart:

```python
import json

entry = {"version": protector.key_version,
         "path": "/etc/hkdfguard/keys/com.company.orders/v3.key",
         "algorithm": protector.algorithm.name}  # "AES_256_GCM" or "CHACHA20_POLY1305"
with open("out/hkdfguard-key-files.json", "w", encoding="utf-8") as file:
    json.dump({"key_files": [entry]}, file)
```

Deploy it with the secrets and the key file, as one unit. `HkdfGuardOptions` reads its keys
ignoring case and underscores, so a .NET `appsettings.json` with `"KeyFiles"` and
`"Algorithm": "Aes256Gcm"` describes the same entry.

## 5. Read the secrets on the host

The application reads the entry into `HkdfGuardOptions` and builds its ring with the native
factory, which opens the key file in the native library:

```python
import json

from hkdfguard.cache.jsonsecretsfile import JsonSecretsFileReadOnlyCache
from hkdfguard.dataencryptionkey import DefaultFormatProvider, KeyRingBuilder
from hkdfguard.native import NativeCryptoProviderFactory
from hkdfguard.options import HkdfGuardOptions
from hkdfguard.securefile import KeyFileTrust

with open("/etc/orders/hkdfguard-key-files.json", encoding="utf-8") as file:
    settings = {"service_name": "com.company.orders", **json.load(file)}
options = HkdfGuardOptions.from_mapping(settings).require_valid()

with (options.apply_to(KeyRingBuilder())
        .with_crypto_provider_factory(NativeCryptoProviderFactory())
        .build()) as ring:
    deployers = KeyFileTrust(unix_user_ids=[1001])  # the account that deploys secrets
    secrets = JsonSecretsFileReadOnlyCache("/etc/orders/secrets.json", deployers, ring, DefaultFormatProvider())
    ...
```

Then read the values with `JsonSecretsFileReadOnlyCache` (or `FilePerSecretCache` for one file per
secret). They decrypt through the native library: on the host, the DEK never enters the
application's memory.

## Rules to keep

- **One DEK, one algorithm.** Every consumer of a key file configures the algorithm that came with
  it. A key configured with the wrong one decrypts nothing: every value fails with an
  `AuthenticationTagMismatchError` that names the key file and the algorithm configured.
- **Rotate by adding a version.** Deploy each run's key file at a new key version. If you replace a
  version's key file in place instead, replace every value under that version in the same
  deployment: the library switches to the new DEK at its next refresh, and values the old DEK wrote
  then fail to decrypt.
- **Deliver key files and values together.** A run's values are readable only with that run's key
  file.
- **Don't let runs share a folder unguarded.** If more than one run or writer writes into one
  folder, write with `replace_existing=False`, so a run can't replace another's file (see
  [Name the secrets](#name-the-secrets)).

## If something goes wrong

| You see | Cause | Fix |
|---|---|---|
| `PermissionError` ... `-40` | The key file isn't beneath a key file root of the policy | Move it into a folder under the root (Linux: `/etc/hkdfguard/keys` or `/var/lib/hkdfguard/keys`; macOS: `/Library/Application Support/HkdfGuard/keys`, or `~/.hkdfguard` with no policy installed; Windows: `%SystemDrive%\HkdfGuardKeys`), or list its folder in the policy |
| `PermissionError` ... `-39` | The key file, or a folder above it, could be replaced by another account | Make the folder writable only by root or a deployer |
| `error: the envelope was not accepted` ... `ENVELOPE_SIGNER_UNTRUSTED` | The pipeline's signer isn't pinned for this service | Add its line under `[delivery.pinned_signers]` |
| ... `ENVELOPE_EXPIRED` | The envelope outlived `--expires-in`, or `--expires-in` is longer than the host allows | Seal again, with `--expires-in` at or below the host's limit |
| ... `ENVELOPE_REPLAYED` | An envelope as new or newer was already accepted for this service | Wait until the time the message names, then seal and deliver again |
| `AuthenticationTagMismatchError` naming a key file and an algorithm | The configured algorithm isn't the one the pipeline used, or the values and the key file come from different runs | Deploy the pipeline's `key_files` entry with its key file and values |
| `PipelineToolError` starting a `PipelineAgent`, naming `--agent-dir` or `RLIMIT_MEMLOCK` | The agent's folder, or one above it, can be changed by others (`/tmp` always can), or too little memory can be locked | Pass a private `agent_folder`; raise the limit |
| `EncryptedFormatError` from `pull_secrets`, with a `PipelineAgent` | The value is over the 4096-character format limit, so no host could read it | Shorten it, or raise the limit in `format_provider` and on every host |

The native library's [troubleshooting guide](https://github.com/runsecure/hkdfguard-native-linux/blob/main/docs/troubleshooting.md)
lists every status and envelope reason code.
