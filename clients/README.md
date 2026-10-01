# Clients

Two clients for the local HTTP API (`cipher serve`), with the same surface and no dependencies:

| | |
|---|---|
| `python/cipher_client.py` | standard library only (`urllib`) |
| `node/cipher.mjs` | `fetch` and `node:fs`; Node 18+ |

Copy the one file into your project. There is no package to install, because a client that talks
to a privacy tool is a bad place to add a dependency tree.

```python
from cipher_client import Cipher

cipher = Cipher.from_token_file("operator")
with cipher.session() as session:
    result = session.run("fix the failing test", approve=["read_file", "edit_file"])
    print(result.reply)                      # CREDENTIAL_01, not the key
    print(session.privacy()["summary"])
```

```js
import { Cipher } from "./cipher.mjs";

const cipher = Cipher.fromTokenFile("operator");
const session = await cipher.session();
try {
  const result = await session.run("fix the failing test", { approve: ["read_file", "edit_file"] });
  console.log(result.reply);                 // CREDENTIAL_01, not the key
} finally {
  await session.delete();
}
```

## What the clients enforce

Everything the API enforces, it enforces on its own side; these two rules are the client's, because
by the time a request is on the wire it is too late for either.

- **A token goes nowhere but loopback.** The API binds `127.0.0.1` and speaks plain HTTP, so a
  token addressed anywhere else is a token in the clear. Both clients refuse a non-loopback URL
  before making any request, which means a stale or edited `api.json` cannot walk your operator
  token off the machine.
- **Scope is explicit.** You name `"operator"` or `"viewer"`. There is no default, because the
  default would be the one that can run things.

They also mirror the API's own defaults rather than smoothing them over: `approve` is empty unless
you fill it, and `rehydrate` is off, so what you get back - and therefore what your program logs -
is references. The value is one argument away when you want it, and that request is recorded in
the session's trail.

## Checking them

Both tests need a live server, because what is worth testing is not the JSON shaping:

```bash
cd some-project
cipher serve &
CIPHER_TEST_SECRET='sk-live-...' python path/to/clients/python/test_client.py
CIPHER_TEST_SECRET='sk-live-...' node path/to/clients/node/test.mjs
```

`CIPHER_TEST_SECRET` is a secret that really exists in that project. Every response is searched
for it and finding it fails the run. The checks read `app/config.py`; pass `--file <path>` for a
different one. Nothing in either test writes to the project, and both exit non-zero on failure.

Running them the first time found two defects in the server, both now fixed and covered by Rust
tests: an unapproved `write_file` ran and truncated a file, and `rehydrate: true` handed back real
values without recording the exposure. That is the argument for writing the client: integrating
with your own API is the only way to find out what it actually promises.
