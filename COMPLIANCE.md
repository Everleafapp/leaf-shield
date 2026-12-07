# Compliance

Research, not deployed. **leaf-shield stays switched off in the Everleaf app until a lawyer has reviewed it.** The
site shows it as "Research" only. This page explains the design choices and why we are cautious; it is not legal
advice.

## Why a privacy pool needs care

Mixers have a hard legal history. The best-known case, Tornado Cash, was sanctioned by the US Treasury (OFAC) in
August 2022; a US appeals court (Fifth Circuit, *Van Loon v. Treasury*, November 2024) later held that its
immutable contracts could not be sanctioned as property, and Treasury removed the listing in March 2025. One of its
developers was nonetheless tried in the US and convicted in 2025 on a charge of conspiring to run an unlicensed
money-transmitting business. In the EU, the Anti-Money-Laundering Regulation (EU) 2024/1624 bars crypto-asset
service providers from keeping anonymous accounts and handling anonymity-enhancing coins, from July 2027. Other
countries differ. Whether and how a pool like this may be offered depends on who runs it, where, and for whom, and
needs a lawyer's opinion before anything is switched on. The dates above are as we understand them on 2026-12-07;
check them.

What we can do in the design is make the pool hard to use for laundering while keeping ordinary users' balances
private from the public. The model is **Privacy Pools** (Buterin, Illum, Nadler, Schär and Soleimani, *Blockchain
Privacy and Regulatory Compliance: Towards a Practical Equilibrium*, 2023), which also has a live implementation
on Ethereum by 0xbow.

## The controls, and where they are in the code

### 1. Association sets (`AssociationSet`, `pool.rs`; label check in `air.rs`)

* Every deposit gets a public **label**. Value from different deposits never mixes: all notes in a transaction share
  one label.
* An **association-set provider** publishes the Merkle root of the deposit labels it approves (for example: not
  from a sanctioned address, not linked to a known hack). Only the configured operator account can publish roots.
* Every normal spend proves that its label is in a published set, without naming which deposit it is (subject to
  the zero-knowledge caveat in the README). A user can show they are not mixing with excluded deposits without
  revealing their own.
* If the provider removes a deposit, its notes cannot move inside the pool any more. They can only **ragequit**:
  leave in public, to the address that deposited them, without fee or relayer. Funds are not frozen, but they stop
  being private.

Who runs the provider and on what policy is a governance and legal question this code does not answer.

### 2. View keys (`ViewKey`, `Pool::audit`)

A user can give an auditor, a card provider or a tax adviser their view key (owner address + nullifier key) and the
openings of their notes. The auditor can confirm each note is in the pool, see its value and deposit label, and
see whether and when it was spent. The view key cannot spend. Delivery of view keys and note openings should use an
encrypted channel (planned: Everleafapp/pq-channel).

### 3. Caps (`PoolConfig`)

* Per deposit: `max_deposit` (research default 500 units, matching the Leaf Vault beta cap).
* Per depositor per UTC day: `max_deposit_per_day`.
* Pool-wide outflow per UTC day: `max_withdraw_per_day`.

Caps bound the damage of a bug and make the pool unattractive for moving large sums.

### 4. No hidden relayers (`allow_relayer: false` by default)

Relayers let a user withdraw without paying gas from a linked account, which hides who withdrew. By default the pool
refuses relayers: the recipient sends the withdrawal and pays its gas. The pool owner can switch relayers on;
whoever sends is then named in the transaction, and the fee is bound into the proof.

### 5. Deposits are public

Who deposited, how much and when is public. The pool computes each deposit's commitment itself, so the deposited
value is exactly the note's value.

## What stays off until the legal review

* No pool contract is deployed on any network with real funds. The research target is a testnet.
* The Everleaf app does not offer deposits or spends. `/shield` on the website shows "Research".
* No association-set provider is operated by us.

## What would need to happen before switching it on

1. A written legal opinion for the jurisdictions involved (operator, users, card partner).
2. A decided association-set policy and a provider (ours or third-party), with an appeal path.
3. A zero-knowledge prover (the current proofs are not zero-knowledge, see README).
4. An external audit of the circuit, the pool contract and the wallet code.
5. Testnet run with public results.
