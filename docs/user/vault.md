# Vault in the Kartel fork

Vault is an opt-in integration for approved commands. A linked T3 Code machine can search key names, request a named set, or ask Vault to supply selected variables to a tool. The tool runs on the Vault host in its configured directory. Its output stays out of T3 Code.

## Set up the Vault host

Use a dedicated account or container on a trusted host. Approve only tools you trust with every supported argument. Tools have the Vault process's OS access. Use a trusted executable and working directory that agents cannot modify.

1. Put a 32-byte random key in a private file. Set `VAULT_KEY_FILE` to its absolute path. Keep a separate copy for recovery.
2. Give the operator and each machine a distinct high-entropy token. Use the SHA-256 digest of each token in the private inventory JSON.
3. Set `origin` to the HTTPS URL clients will use. Use an explicit reverse proxy to the service's loopback port. Keep both interfaces off the public internet. Local tests can use a literal IPv4 loopback URL.
4. Put the inventory in a mode-0600 file outside the checkout. Seal it, then keep the plaintext input in your trusted credential store or remove it.

```json
{
  "origin": "https://vault.example.com",
  "adminDigest": "<operator token SHA-256>",
  "machines": {
    "<machine token SHA-256>": "Deploy VPS"
  },
  "tools": {
    "wrangler": { "path": "/trusted/bin/wrangler", "cwd": "/trusted/site" }
  },
  "items": {
    "Website/Production/CLOUDFLARE_API_TOKEN": "<secret value>"
  },
  "sets": {
    "Website / Production": ["Website/Production/CLOUDFLARE_API_TOKEN"]
  }
}
```

```sh
node scripts/vault/service.ts seal /private/inventory.json /private/inventory.sealed
node scripts/vault/service.ts serve /private/inventory.sealed /private/receipts.sqlite 8710
```

Keep the sealed inventory, its key, and the receipt database together in your backup plan. Keep the backup key separately protected. To revoke a machine token, remove its digest and restart Vault with the new sealed inventory. Keep the receipt database when you restart or rotate inventory. To rotate a key value, update the sealed inventory and restart the service.

## Connect T3 Code

Set `T3CODE_VAULT_URL` to the service origin in the T3 Code server process. Set `T3CODE_VAULT_TOKEN_FILE` to a private file with the machine token. Restart the T3 Code server. Only configured servers advertise `vault_list` and `vault_run`.

Open **Settings → Secrets → Vault → Open access matrix**. Sign in to Vault with user name `vault` and the operator token. New machines start on **Ask first**. Set the tier for each machine. Select **Save** to apply the change.

Ask an agent in a live full-access thread to use an approved tool with a key or set. Review the machine, thread, tool and keys in Vault. Select **Allow for thread** or **Deny**. The agent retries with the same request ID. A retry after an uncertain response returns the recorded status. If no outcome is known, verify the action before you request another run.

A tier change clears grants and pending requests for that machine. Pending requests expire after five minutes. Thread grants expire when Vault restarts or after eight hours. A tier change does not stop a process that already started.

## Current scope

This first integration uses explicit machine enrollment and one central runner. T3 Code unlink does not revoke a Vault token. Remove that token from inventory when you unlink the machine. The operator manages inventory through the encrypted file. Native T3 Code approval cards, local machine execution, browser sign-in, and `.env` and 1Password imports are outside this slice.
