# Name/value SPV proofs

Electrum-NMC negotiates Electrum protocol versions **1.4.1 through 1.4.3** independently on every server connection.  Peer discovery continues to filter only on the minimum supported version; pagination does not change `PROTOCOL_MIN`, `PROTOCOL_MAX`, or peer filtering.

`name_show` selects its transport as follows:

- Protocol 1.4.1/1.4.2 retains the legacy history flow.
- Protocol 1.4.3 without the namespaced `server.features` capability `namecoin_name_value_proof_page` uses the unchanged monolithic `blockchain.name.get_value_proof` RPC.
- Protocol 1.4.3 or later with a valid version-1 capability uses `blockchain.name.get_value_proof_page`.  Other feature keys are preserved but not interpreted by this extension.

The capability is fetched, validated, and cached per interface and connection generation.  Its version and cursor version must both be 1, and its advertised limits are bounded by the client's own limits.  If the **first** page request reports `METHOD_NOT_FOUND` despite the cached capability, that capability is disabled for the connection generation and the monolithic proof is attempted once.  Only if that monolithic RPC also reports `METHOD_NOT_FOUND` does the existing logged legacy-history fallback run.  After any accepted page, a disappearing capability or method is an error.  Proof errors, resource limits, timeouts, disconnects, cancellation, malformed responses, unavailable headers, failed Merkle proofs, and invalid update chains never downgrade to a weaker transport or to name absence.

## Pagination, snapshots, and cursors

A page repeats the requested scripthash, checkpoint height, cursor echo, and a snapshot `{height, block_hash}`.  The parser requires exact fields and types, bounded whole entries, and consistent `complete`, `terminal`, and `next_cursor` values.  A nonfinal page has updates and a fresh, nonrepeating cursor.  Empty pages are valid only as the first terminal `history_end` page or a continuation terminal `expired_gap` page; every other empty-page combination is rejected.

Within one page-zero attempt, every page stays on its original interface and connection generation.  Pages cannot be mixed across snapshots, cursor sequences, or interfaces; an allowed restart discards that attempt instead of extending it.  Heights must be non-increasing and at or below the snapshot, duplicate transaction IDs are rejected, and aggregate entry/page/encoded-byte/deadline budgets are shared across the whole operation.  The legacy RPC retains its strict-height response behavior.  The paginated verifier separately authenticates transaction positions with Merkle proofs and then permits correctly linked same-block updates in strictly decreasing `(height, tx_pos)` order.

A disconnect, interface change, or retryable snapshot error makes the aggregate discard all partial entries and restart from page zero at most once.  The restart retains the original monotonic deadline and aggregate budgets.  An iterator never resumes after a disconnect or an early close.  Historical iteration can tolerate extension above its fixed snapshot; a hash mismatch at the snapshot cannot be merged or ignored.

The snapshot is only metadata until its block hash equals the locally authenticated header at that height.  Current-looking `name_show` additionally requires the snapshot to be the current local/server chain view at final use.  A tip change or reorg discards the verified candidate and obtains a fresh history once; a second change fails with `BlockchainChangedDuringNameProof`.  An older but still canonical snapshot is not silently accepted as current.

Only a transport-valid empty first page with `complete=true`, `terminal=history_end`, and `next_cursor=null` follows the legacy `NameNeverExistedError` compatibility path, and only after snapshot authentication/freshness succeeds.  This remains **server-purported absence**, not a proof of nonexistence.  An `expired_gap` or `checkpoint` terminal does not relax the oldest-anchor or update-linkage rules.

## Client API and resource limits

The low-level API is:

```python
await interface.name_get_value_proof_page(
    scripthash, cp_height=checkpoint_height, cursor=None,
    max_entries=100, max_bytes=4 * 1024 * 1024, timeout=None)

async for page in network.iter_name_value_proof_pages(
        scripthash, cp_height=None, max_entries=100,
        max_bytes=4 * 1024 * 1024, page_timeout=30, timeout=120):
    ...  # transport-validated only; close early if no more pages are needed

history = await network.name_get_value_proof_complete(scripthash)
```

`NameProofSnapshot`, `NameProofPage`, and `NameProofHistory` are immutable values.  A history contains its entry tuple, snapshot, and terminal.  Iterator pages and `NameProofHistory` are **transport-complete but not SPV-verified**.  Stopping iteration early establishes neither an oldest anchor nor absence or a current value.  Callers needing authenticated results must verify the entries and snapshot against one local header-chain view; `name_show` performs this step.

Defaults are 100 entries per page, 36,001 aggregate entries, 1,000 aggregate pages, 64 MiB of aggregate encoded-page bytes, a 30-second per-page timeout, and a 120-second total deadline.  Cursors are opaque to callers and limited to 4 KiB locally; the 20 MiB incoming-frame ceiling remains a separate backstop.  Page byte accounting includes the encoded result wrapper, cursor and metadata, raw transactions, Merkle branches, and any checkpoint header.  Server-advertised hard entry/byte/cursor limits can only reduce requested budgets.  Exhausting any budget raises an availability error, never a truncated history or absence result.

Caller cancellation propagates as `asyncio.CancelledError`; it is not converted into timeout, fallback, or absence.  Closing an iterator cancels and awaits its in-flight request task.  No cursor or partial page is cached across top-level calls.

The existing `Interface.name_get_value_proof` and `Network.name_get_value_proof` methods, monolithic response parser, strict-height legacy verifier, and `name_show` result dictionary remain available and unchanged in shape.  The new ordered mode of `verify_name_proof_chain(..., transaction_ordered=True)` is opt-in; legacy callers retain strict-height verification.

## What is verified

For every confirmed proof entry, including a single-entry response, the client checks:

- strict wire types, bounds, complete transaction consumption, txid, and Merkle inclusion against a header in the local authenticated chain;
- the Namecoin transaction version, exactly one matching `NAME_FIRSTUPDATE`/`NAME_UPDATE` output, identifier, value, and output amount;
- newest-to-oldest heights (strictly unique in legacy mode, with authenticated transaction positions breaking same-height ties in paginated mode) and exactly one input in each newer transaction spending the preceding name outpoint;
- update gaps using Namecoin Core's height-dependent expiration rule (including the 12k-to-36k activation region), and the newest update's expiration, semi-expiration, and confirmation policy;
- an oldest entry that is either `NAME_FIRSTUPDATE` or anchored at/below the configured checkpoint height.  A supplied checkpoint header must equal the corresponding locally accepted header; its untrusted branch/root are not used as a substitute trust anchor.

Checkpoint-region chunks are loaded when needed.  Header verification and result formatting hold the blockchain-interface lock, and a changed chain view fails closed.  `skipmerklecheck` is deliberately ignored for name proofs.

For paginated same-block chains, each transaction position is used only after its Merkle proof verifies.  Newer same-block entries must have a greater position than the entry they spend; different-height gaps retain the historical expiration rules.  The `complete` marker means only that server-side selection reached a declared terminal at the snapshot.  It does not prove that the server selected every applicable update.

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
