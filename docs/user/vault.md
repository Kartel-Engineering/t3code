# Vault in the Kartel fork

Vault is an opt-in integration for approved commands. A linked T3 Code machine can search key names, request a named set, or ask Vault to supply selected variables to a tool. The tool runs on the Vault host in its configured directory. Vault discards its standard output and standard error. T3 Code receives status and exit code.

## Set up the Vault host

Use a dedicated account or container on a trusted host. Approve only tools you trust with every supported argument. Tools have the Vault process's OS access. Use a trusted executable and working directory that agents cannot modify.

Run the Vault service in a private Linux PID namespace under a container init. For rootless Podman, use `--pid=private --init --entrypoint node` and pass the Vault script and `serve` arguments as the container command. Vault checks that this is the init's main command. When Vault exits, the init exits and Linux stops every process in that namespace.

Vault supplies selected variables only if the tool lists them in `secretVariables`. If the tool needs a custom runtime path or home directory, use an operator-controlled wrapper with fixed values. Whole-tool approval gives the tool access to the selected values for every supported command.

1. Put a 32-byte random key in a private file. Set `VAULT_KEY_FILE` to its absolute path. Keep a separate copy for recovery.
2. Give the operator and each machine a distinct high-entropy token. Use the SHA-256 digest of each token in the private inventory JSON.
3. Set `origin` to the HTTPS URL clients will use. Run the reverse proxy in the same pod as Vault so it can reach Vault's loopback port. Keep both interfaces off the public internet. Local tests can use a literal IPv4 loopback URL.
4. Put the inventory in a mode-0600 file outside the checkout. Seal it, then keep the plaintext input in your trusted credential store or remove it.

```json
{
  "origin": "https://vault.example.com",
  "adminDigest": "<operator token SHA-256>",
  "machines": {
    "<machine token SHA-256>": "Deploy VPS"
  },
  "tools": {
    "wrangler": {
      "path": "/trusted/bin/wrangler",
      "cwd": "/trusted/site",
      "secretVariables": ["CLOUDFLARE_API_TOKEN"]
    }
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

When you upgrade an existing inventory, add `secretVariables` to each tool before you seal the file again.

## Connect T3 Code

Set `T3CODE_VAULT_URL` to the service origin in the T3 Code controller process. Store the machine token as `vault-machine-token.bin` in the controller's private `secrets` directory. For an existing test setup, move the token from its `T3CODE_VAULT_TOKEN_FILE` location into that directory. Restart T3 Code. Isolated workers can use `vault_list` and `vault_run`.

The T3 Code MCP handler gets the thread ID from the authenticated invocation. Vault trusts the machine token to carry that ID. A full-access agent under the T3 Code server's OS account can access that token and act as the machine.

Use synthetic credentials on shared-account installations. Real credentials require a separate OS account or sandbox that keeps the machine token and broker process outside agent access. The linked machine and Vault runner need separate isolation checks.

Open **Settings → Secrets → Vault → Open access matrix**. Sign in to Vault with user name `vault` and the operator token. New machines start on **Ask first**. Set the tier for each machine. Select **Save** to apply the change.

Ask an agent in a live full-access thread to use an approved tool with a key or set. Review the machine, thread, tool and keys in Vault. Select **Allow for thread** or **Deny**. The agent retries with the same request ID.

If Vault reports `busy`, retry the same request when capacity frees up. `capacity_exhausted` means Vault reached a receipt limit. Keep existing receipts to preserve replay protection and contact the operator.

`unavailable` means T3 Code could not send the request. `failed_to_start` means Vault could not launch the tool. If Vault reports `outcome_unknown`, retry with the same request ID to retrieve its receipt. A legacy receipt can have an uncertain outcome if its named set changed. Verify the action before you use a new request ID.

A tier change clears grants and pending requests for that machine. Pending requests expire after five minutes. Thread grants expire when Vault restarts or after eight hours. A tier change does not stop a process that already started.

## Current scope

This first integration uses explicit machine enrollment and one central runner. T3 Code unlink does not revoke a Vault token. Remove that token from inventory when you unlink the machine. The operator manages inventory through the encrypted file. Native T3 Code approval cards, local machine execution, browser sign-in, and `.env` and 1Password imports are outside this slice.
