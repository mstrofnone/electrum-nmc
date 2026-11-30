# Name/value SPV proofs

Electrum-NMC negotiates Electrum protocol versions **1.4.1 through 1.4.3** independently on every server connection.  Connections that negotiate 1.4.3 use `blockchain.name.get_value_proof(scripthash, checkpoint_height)`; older connections retain the legacy `name_show` history flow.  Peer discovery continues to filter only on the minimum supported version.

A server that negotiated 1.4.3 but explicitly reports `METHOD_NOT_FOUND` receives one logged legacy fallback.  Empty history, malformed responses, unavailable headers, failed Merkle proofs, and invalid name-update chains are different outcomes and never trigger that fallback.

## What is verified

For every confirmed proof entry, including a single-entry response, the client checks:

- strict wire types, bounds, complete transaction consumption, txid, and Merkle inclusion against a header in the local authenticated chain;
- the Namecoin transaction version, exactly one matching `NAME_FIRSTUPDATE`/`NAME_UPDATE` output, identifier, value, and output amount;
- newest-to-oldest unique heights and exactly one input in each newer transaction spending the preceding name outpoint;
- update gaps using Namecoin Core's height-dependent expiration rule (including the 12k-to-36k activation region), and the newest update's expiration, semi-expiration, and confirmation policy;
- an oldest entry that is either `NAME_FIRSTUPDATE` or anchored at/below the configured checkpoint height.  A supplied checkpoint header must equal the corresponding locally accepted header; its untrusted branch/root are not used as a substitute trust anchor.

Checkpoint-region chunks are loaded when needed.  Header verification and result formatting hold the blockchain-interface lock, and a changed chain view fails closed.  `skipmerklecheck` is deliberately ignored for name proofs.

These are SPV guarantees, not full-node guarantees.  In particular, a response does **not** establish the latest value, nonexistence, censorship resistance, complete history before a checkpoint anchor, or selection of the valid chain with the most work.  A single server can omit updates or return an empty history; an empty response is not proof that a name never existed.  The client still relies on its header-chain and checkpoint security model.

The implementation does not add `python-bitcointx` merely to execute `scriptSig` again.  Inclusion of the spending transaction in the locally accepted header chain plus exact previous-name-outpoint linkage supplies the intended SPV-level spend relation.  Re-executing scripts without full UTXO and chain validation would not independently solve SPV's valid-most-work-chain assumption.

## IFA-0001 application boundary

Name values remain opaque to consensus-proof verification.  ElectrumX serves proofs for individual names; it does not traverse IFA imports or claim a server-resolved domain object.

`electrum.ifa.IFAResolver` is the reusable application-layer boundary.  An application injects an async lookup that returns an **already authenticated** domain object or its JSON encoding:

```python
resolver = IFAResolver(authenticated_name_value,
                       max_depth=16, max_nodes=64, max_degree=32)
domain = await resolver.resolve("d/example", selector="www", timeout=5)
```

The resolver performs iterative import/map traversal with memoization, result isolation, cycle detection, depth/node/degree budgets, cancellation, optional timeouts, strict UTF-8/JSON object handling, duplicate-key rejection, direct/import precedence, wildcard and subdomain selection, and immediate-ancestor map handling.  It is not a validator for the semantics of DNS record fields such as IP addresses or TLS records.

`name_show` deliberately retains its existing result shape and does not implicitly traverse imports.  Applications that need IFA resolution must compose this resolver with the authenticated lookup; this avoids a disruptive CLI redesign and keeps untrusted JSON interpretation outside SPV verification.
